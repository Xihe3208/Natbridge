from __future__ import annotations

from contextlib import ExitStack
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from natbridge.parser import parse_text
from natbridge.routing import RouteEntry
from natbridge.transaction import ApplyError, Prepared, _backup_successful, commit, reconcile_last_good
from natbridge.validate import ValidationReport


OLD = "1.1.1.1:20000 -> 10.0.0.100:80 protocol:tcp pw:y\n"
NEW = "1.1.1.1:20001 -> 10.0.0.101:88 protocol:tcp pw:y\n"
OLD_DIRECT = "1.1.1.1:20000 -> 10.0.0.100:80 protocol:tcp pw:n\n"
NEW_AUTH = "1.1.1.1:20001 -> 10.0.0.101:88 protocol:tcp pw:y\n"


class TransactionTests(unittest.TestCase):
    def _paths(self, root: Path) -> dict[str, Path]:
        return {
            "CONFIG_PATH": root / "etc" / "rules.conf",
            "ACTIVE_CONFIG_PATH": root / "state" / "active.conf",
            "LAST_GOOD_PATH": root / "state" / "last-good.conf",
            "LAST_GOOD_NFT_PATH": root / "state" / "last-good.nft",
            "GENERATED_NFT_PATH": root / "etc" / "generated.nft",
            "APPLIED_STATE_PATH": root / "state" / "applied.json",
            "IPV4_FORWARDING_STATE_PATH": root / "state" / "ip-forwarding.json",
            "TRANSACTION_PATH": root / "state" / "transaction.json",
            "BACKUP_DIR": root / "state" / "backups",
            "REJECTED_DIR": root / "state" / "rejected",
        }

    def _patch_paths(self, stack: ExitStack, paths: dict[str, Path]) -> None:
        for name, path in paths.items():
            stack.enter_context(patch(f"natbridge.transaction.{name}", path))

    def _initialize(self, paths: dict[str, Path]) -> None:
        for name in ("CONFIG_PATH", "ACTIVE_CONFIG_PATH", "LAST_GOOD_PATH"):
            paths[name].parent.mkdir(parents=True, exist_ok=True)
            paths[name].write_text(OLD)
        paths["LAST_GOOD_NFT_PATH"].write_text("old nft\n")
        paths["APPLIED_STATE_PATH"].write_text(json.dumps({"digest": parse_text(OLD).digest, "routing": []}))

    def test_success_updates_deployed_state_and_backs_up_old(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            paths = self._paths(root)
            self._initialize(paths)
            self._patch_paths(stack, paths)
            staged = root / "candidate.nft"
            staged.write_text("new nft\n")
            candidate = parse_text(NEW)
            prepared = Prepared(candidate, ValidationReport(), [], "new nft\n", staged)
            stack.enter_context(patch("natbridge.transaction.prepare", return_value=prepared))
            stack.enter_context(patch("natbridge.transaction._restart_auth"))
            stack.enter_context(patch("natbridge.transaction.apply_plan"))
            def apply(path: Path) -> None:
                self.assertEqual(path, staged)
                self.assertTrue(path.exists(), "candidate must exist during nft apply")

            stack.enter_context(patch("natbridge.transaction.apply_nft", side_effect=apply))
            stack.enter_context(patch("natbridge.transaction.verify_runtime", return_value=[]))

            commit(candidate, config_already_written=False)

            self.assertEqual(paths["CONFIG_PATH"].read_text(), NEW)
            self.assertEqual(paths["ACTIVE_CONFIG_PATH"].read_text(), NEW)
            self.assertEqual(stat.S_IMODE(paths["ACTIVE_CONFIG_PATH"].stat().st_mode), 0o640)
            self.assertEqual(paths["LAST_GOOD_PATH"].read_text(), NEW)
            backups = list(paths["BACKUP_DIR"].glob("rules.conf.*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(), OLD)
            self.assertFalse(staged.exists(), "candidate must be cleaned after commit")

    def test_auth_service_does_not_own_transaction_runtime_directory(self) -> None:
        unit = Path(__file__).parents[1] / "systemd" / "natbridge-auth.service"
        directives = {
            line.split("=", 1)[0]: line.split("=", 1)[1]
            for line in unit.read_text(encoding="utf-8").splitlines()
            if "=" in line and not line.startswith(("#", ";"))
        }
        self.assertEqual(directives.get("RuntimeDirectory"), "natbridge-auth")
        self.assertNotEqual(directives.get("RuntimeDirectory"), "natbridge")

    def test_forwarding_is_not_unconditionally_enabled_by_service_or_package(self) -> None:
        root = Path(__file__).parents[1]
        service = (root / "systemd" / "natbridge.service").read_text(encoding="utf-8")
        postinst = (root / "debian" / "postinst").read_text(encoding="utf-8")
        install = (root / "debian" / "install").read_text(encoding="utf-8")
        self.assertNotIn("ExecStartPre=/usr/sbin/sysctl -w net.ipv4.ip_forward=1", service)
        self.assertNotIn("/usr/sbin/sysctl -w net.ipv4.ip_forward=1", postinst)
        self.assertNotIn("99-natbridge-ip-forward.conf", install)

    def test_restore_path_reconciles_forwarding_with_last_good_rules(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            paths = self._paths(root)
            self._initialize(paths)
            self._patch_paths(stack, paths)
            candidate = parse_text(
                "1.1.1.1:20001 -> 10.0.0.101:88 protocol:tcp pw:n\n"
            )
            prepared = Prepared(candidate, ValidationReport(), [], "new nft\n", root / "candidate.nft")
            prepared.nft_path.write_text(prepared.nft_text)
            stack.enter_context(patch("natbridge.transaction.prepare", return_value=prepared))
            stack.enter_context(patch("natbridge.transaction._restart_auth"))
            stack.enter_context(patch("natbridge.transaction.apply_plan"))
            stack.enter_context(patch("natbridge.transaction.apply_nft"))
            stack.enter_context(patch("natbridge.transaction.verify_runtime", return_value=[]))
            sync = stack.enter_context(patch("natbridge.transaction.sync_ipv4_forwarding"))

            commit(candidate, config_already_written=False)

            sync.assert_called_once_with(required=True)

    def test_apply_failure_restores_last_good(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            paths = self._paths(root)
            self._initialize(paths)
            self._patch_paths(stack, paths)
            staged = root / "candidate.nft"
            staged.write_text("new nft\n")
            candidate = parse_text(NEW)
            prepared = Prepared(candidate, ValidationReport(), [], "new nft\n", staged)
            stack.enter_context(patch("natbridge.transaction.prepare", return_value=prepared))
            stack.enter_context(patch("natbridge.transaction._restart_auth"))
            stack.enter_context(patch("natbridge.transaction.apply_plan"))
            apply_calls: list[Path] = []

            def apply(path: Path) -> None:
                apply_calls.append(path)
                if path == staged:
                    raise RuntimeError("simulated nft failure")

            stack.enter_context(patch("natbridge.transaction.apply_nft", side_effect=apply))
            stack.enter_context(patch("natbridge.transaction.verify_runtime", return_value=[]))

            with self.assertRaisesRegex(ApplyError, "previous last-good state restored"):
                commit(candidate, config_already_written=False)

            self.assertEqual(paths["CONFIG_PATH"].read_text(), OLD)
            self.assertEqual(paths["ACTIVE_CONFIG_PATH"].read_text(), OLD)
            self.assertEqual(len(list(paths["BACKUP_DIR"].glob("rules.conf.*"))), 0)
            self.assertEqual(len(list(paths["REJECTED_DIR"].glob("*.rejected"))), 1)
            self.assertEqual(apply_calls, [staged, paths["LAST_GOOD_NFT_PATH"]])

    def test_first_apply_failure_cleans_partial_runtime_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            paths = self._paths(root)
            paths["CONFIG_PATH"].parent.mkdir(parents=True, exist_ok=True)
            paths["CONFIG_PATH"].write_text(NEW)
            self._patch_paths(stack, paths)
            staged = root / "candidate.nft"
            staged.write_text("new nft\n")
            candidate = parse_text(NEW)
            prepared = Prepared(candidate, ValidationReport(), [], "new nft\n", staged)
            stack.enter_context(patch("natbridge.transaction.prepare", return_value=prepared))
            stack.enter_context(patch("natbridge.transaction._restart_auth"))
            apply_plan = stack.enter_context(patch("natbridge.transaction.apply_plan"))
            stack.enter_context(patch("natbridge.transaction.apply_nft", side_effect=RuntimeError("nft failed")))
            stack.enter_context(patch("natbridge.transaction.verify_runtime", return_value=[]))
            stack.enter_context(patch("natbridge.transaction.remove_managed_table"))
            stack.enter_context(patch("natbridge.transaction.run"))
            stack.enter_context(patch("natbridge.transaction.sync_ipv4_forwarding"))

            with self.assertRaisesRegex(ApplyError, "failed runtime state cleaned"):
                commit(candidate, config_already_written=True)

            self.assertEqual(paths["CONFIG_PATH"].read_text(), NEW)
            self.assertFalse(paths["ACTIVE_CONFIG_PATH"].exists())
            self.assertFalse(paths["TRANSACTION_PATH"].exists())
            self.assertEqual(apply_plan.call_count, 2)
            self.assertEqual(apply_plan.call_args.args, ([],))

    def test_apply_failure_restores_forwarding_ownership_for_last_good(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            paths = self._paths(root)
            for name in ("CONFIG_PATH", "ACTIVE_CONFIG_PATH", "LAST_GOOD_PATH"):
                paths[name].parent.mkdir(parents=True, exist_ok=True)
                paths[name].write_text(OLD_DIRECT)
            paths["LAST_GOOD_NFT_PATH"].write_text("old nft\n")
            paths["APPLIED_STATE_PATH"].write_text(
                json.dumps({"digest": parse_text(OLD_DIRECT).digest, "routing": []})
            )
            self._patch_paths(stack, paths)
            staged = root / "candidate.nft"
            staged.write_text("new nft\n")
            candidate = parse_text(NEW_AUTH)
            prepared = Prepared(candidate, ValidationReport(), [], "new nft\n", staged)
            stack.enter_context(patch("natbridge.transaction.prepare", return_value=prepared))
            stack.enter_context(patch("natbridge.transaction._restart_auth"))
            stack.enter_context(patch("natbridge.transaction.apply_plan"))
            def fail_candidate(path: Path) -> None:
                if path == staged:
                    raise RuntimeError("nft failed")

            stack.enter_context(patch("natbridge.transaction.apply_nft", side_effect=fail_candidate))
            stack.enter_context(patch("natbridge.transaction.verify_runtime", return_value=[]))
            sync = stack.enter_context(patch("natbridge.transaction.sync_ipv4_forwarding"))

            with self.assertRaisesRegex(ApplyError, "previous last-good state restored"):
                commit(candidate, config_already_written=False)

            self.assertEqual(sync.call_args_list[0].args, ())
            self.assertEqual(sync.call_args_list[0].kwargs, {"required": False})
            self.assertEqual(sync.call_args_list[1].args, ())
            self.assertEqual(sync.call_args_list[1].kwargs, {"required": True})

    def _reconcile_failure(self, failure: str) -> None:
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            paths = self._paths(root)
            old_document = parse_text(OLD_DIRECT)
            old_plan = [RouteEntry("wan0", 0x11111111, 20100, 12000, "192.0.2.1")]
            old_owned_routes = [
                {
                    "dst": "default",
                    "dev": "wan0",
                    "gateway": "192.0.2.1",
                    "table": "20100",
                    "protocol": "201",
                }
            ]
            for name in ("CONFIG_PATH", "ACTIVE_CONFIG_PATH", "LAST_GOOD_PATH"):
                paths[name].parent.mkdir(parents=True, exist_ok=True)
            paths["CONFIG_PATH"].write_text("pending desired rules\n")
            paths["ACTIVE_CONFIG_PATH"].write_text("partially applied rules\n")
            paths["LAST_GOOD_PATH"].write_text(OLD_DIRECT)
            paths["LAST_GOOD_NFT_PATH"].write_text("old nft\n")
            paths["GENERATED_NFT_PATH"].parent.mkdir(parents=True, exist_ok=True)
            paths["GENERATED_NFT_PATH"].write_text("old generated nft\n")
            old_state = {
                "digest": "stale-runtime",
                "routing": [
                    {
                        "interface": old_plan[0].interface,
                        "mark": old_plan[0].mark,
                        "table": old_plan[0].table,
                        "priority": old_plan[0].priority,
                        "gateway": old_plan[0].gateway,
                        "onlink": old_plan[0].onlink,
                    }
                ],
                "owned_routes": old_owned_routes,
            }
            old_state_text = json.dumps(old_state, indent=2) + "\n"
            paths["APPLIED_STATE_PATH"].write_text(old_state_text)
            paths["IPV4_FORWARDING_STATE_PATH"].write_text('{"active": true}\n')
            self._patch_paths(stack, paths)

            staged = root / "run" / "candidate.nft"
            new_plan = [RouteEntry("wan0", 0x22222222, 20100, 12000, "192.0.2.1")]
            prepared = Prepared(old_document, ValidationReport(), new_plan, "new nft\n", staged)
            prepare_calls = 0

            def prepare_candidate(*_args: object, **_kwargs: object) -> Prepared:
                nonlocal prepare_calls
                prepare_calls += 1
                staged.parent.mkdir(parents=True, exist_ok=True)
                staged.write_text(prepared.nft_text)
                return prepared

            sync_calls: list[object] = []

            def sync_forwarding(document: object) -> None:
                if failure == "forwarding" and not sync_calls:
                    sync_calls.append(document)
                    raise RuntimeError("forwarding apply failed")
                sync_calls.append(document)

            restart_calls = 0

            def restart_auth() -> None:
                nonlocal restart_calls
                restart_calls += 1
                if failure == "auth" and restart_calls == 1:
                    raise RuntimeError("auth restart failed")

            routing_calls = 0

            def apply_routing(*_args: object, **_kwargs: object) -> list[dict[str, object]]:
                nonlocal routing_calls
                routing_calls += 1
                if failure == "routing" and routing_calls == 1:
                    raise RuntimeError("policy routing apply failed")
                return old_owned_routes

            nft_calls: list[Path] = []

            def apply_nft_candidate(path: Path) -> None:
                nft_calls.append(path)
                if failure == "nft" and path == staged:
                    raise RuntimeError("nft apply failed")

            verify_calls = 0

            def verify(document: object, plan: object) -> list[str]:
                nonlocal verify_calls
                del document, plan
                verify_calls += 1
                if failure in {"verify", "auth_verify"} and verify_calls == 1:
                    return [
                        "authentication listener unavailable"
                        if failure == "auth_verify"
                        else "simulated final runtime verification failure"
                    ]
                return []

            stack.enter_context(patch("natbridge.transaction.prepare", side_effect=prepare_candidate))
            stack.enter_context(patch("natbridge.transaction._sync_forwarding", side_effect=sync_forwarding))
            stack.enter_context(patch("natbridge.transaction._restart_auth", side_effect=restart_auth))
            stack.enter_context(patch("natbridge.transaction.apply_plan", side_effect=apply_routing))
            stack.enter_context(patch("natbridge.transaction.apply_nft", side_effect=apply_nft_candidate))
            stack.enter_context(patch("natbridge.transaction.verify_runtime", side_effect=verify))

            with self.assertRaisesRegex(ApplyError, "last-good runtime restored"):
                reconcile_last_good()

            self.assertEqual(prepare_calls, 0 if failure == "forwarding" else 1)
            self.assertFalse(staged.exists(), f"candidate must be cleaned after {failure} failure")
            self.assertEqual(paths["CONFIG_PATH"].read_text(), OLD_DIRECT)
            self.assertEqual(paths["ACTIVE_CONFIG_PATH"].read_text(), OLD_DIRECT)
            self.assertEqual(paths["LAST_GOOD_PATH"].read_text(), OLD_DIRECT)
            self.assertEqual(paths["LAST_GOOD_NFT_PATH"].read_text(), "old nft\n")
            self.assertEqual(paths["GENERATED_NFT_PATH"].read_text(), "old generated nft\n")
            self.assertEqual(paths["APPLIED_STATE_PATH"].read_text(), old_state_text)
            self.assertEqual(
                paths["IPV4_FORWARDING_STATE_PATH"].read_text(), '{"active": true}\n'
            )
            self.assertFalse(paths["TRANSACTION_PATH"].exists())
            self.assertGreaterEqual(len(sync_calls), 1)
            self.assertTrue(restart_calls >= 1)
            if failure == "nft":
                self.assertEqual(nft_calls, [staged, paths["LAST_GOOD_NFT_PATH"]])

    def test_reconcile_forwarding_failure_restores_complete_runtime(self) -> None:
        self._reconcile_failure("forwarding")

    def test_reconcile_auth_restart_failure_restores_complete_runtime(self) -> None:
        self._reconcile_failure("auth")

    def test_reconcile_policy_routing_failure_restores_complete_runtime(self) -> None:
        self._reconcile_failure("routing")

    def test_reconcile_nft_failure_restores_complete_runtime(self) -> None:
        self._reconcile_failure("nft")

    def test_reconcile_final_verification_failure_restores_complete_runtime(self) -> None:
        self._reconcile_failure("verify")

    def test_reconcile_auth_verification_failure_restores_complete_runtime(self) -> None:
        self._reconcile_failure("auth_verify")

    def test_successful_backup_history_rotates_to_five(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            backup_dir = Path(temporary) / "backups"
            with patch("natbridge.transaction.BACKUP_DIR", backup_dir):
                for index in range(6):
                    document = parse_text(
                        f"# version {index}\n"
                        f"1.1.1.1:{20000 + index} -> 10.0.0.100:80 protocol:tcp pw:y\n"
                    )
                    _backup_successful(document)
            backups = sorted(backup_dir.glob("rules.conf.*"))
            self.assertEqual(len(backups), 5)
            self.assertFalse(any("version 0" in path.read_text() for path in backups))

    def test_auth_verification_waits_for_listener_after_restart(self) -> None:
        from natbridge.transaction import _verify_auth

        document = parse_text(OLD)
        addresses = {
            "1.1.1.1": type(
                "Address",
                (),
                {"interface": "wan0", "address": "1.1.1.1"},
            )()
        }
        attempts = 0

        class Response:
            status = 401

            @staticmethod
            def read() -> bytes:
                return b""

        class Connection:
            def __init__(self, *_args: object, **_kwargs: object) -> None:
                nonlocal attempts
                attempts += 1
                if attempts < 3:
                    raise ConnectionRefusedError("listener is still starting")

            def request(self, *_args: object, **_kwargs: object) -> None:
                pass

            @staticmethod
            def getresponse() -> Response:
                return Response()

            @staticmethod
            def close() -> None:
                pass

        with patch("natbridge.transaction.http.client.HTTPConnection", Connection):
            self.assertEqual(_verify_auth(document, addresses), [])
        self.assertEqual(attempts, 3)


if __name__ == "__main__":
    unittest.main()
