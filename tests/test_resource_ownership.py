from __future__ import annotations

from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from natbridge.cleanup import _clear_conntrack_state
from natbridge.nft import apply_nft, generate_nft, remove_managed_table
from natbridge.ownership import OwnershipError
from natbridge.parser import parse_text
from natbridge.routing import (
    RouteEntry,
    _table_routes,
    build_plan,
    cleanup_owned,
    serialize_plan,
)
from natbridge.system import CommandError, InterfaceAddress
from natbridge.transaction import _write_state, check_candidate


OWNER = "0123456789abcdef0123456789abcdef"
ADDRESS = InterfaceAddress("wan0", "192.0.2.10", 24, True)


class NftOwnershipTests(unittest.TestCase):
    def test_generated_rules_carry_installation_identity_on_table_and_conntrack(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        generated = generate_nft(
            document,
            {ADDRESS.interface: 0x12345678},
            {ADDRESS.address: ADDRESS},
            OWNER,
        )
        self.assertIn(f'comment "natbridge-owner:{OWNER}:{document.digest}"', generated)
        self.assertIn("ct mark set 0x12345678 ct label set 0", generated)
        self.assertIn("ct label 0 ct mark", generated)
        self.assertIn("destroy table ip natbridge", generated)

    def test_existing_table_is_replaced_with_one_nft_batch(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "candidate.nft"
            path.write_text(
                generate_nft(document, {ADDRESS.interface: 1}, {ADDRESS.address: ADDRESS}, OWNER)
            )
            current = [
                {
                    "table": {
                        "family": "ip",
                        "name": "natbridge",
                        "comment": f"natbridge-owner:{OWNER}:{'0' * 64}",
                    }
                }
            ]
            calls: list[list[str]] = []

            def fake_run(argv, **kwargs):
                calls.append(argv)
                if argv == ["/usr/sbin/nft", "-j", "list", "table", "ip", "natbridge"]:
                    return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"nftables": current}), stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                patch("natbridge.nft.load_owner_id", return_value=OWNER),
                patch("natbridge.nft.run", side_effect=fake_run),
            ):
                apply_nft(path)

            self.assertEqual(
                calls,
                [
                    ["/usr/sbin/nft", "-j", "list", "table", "ip", "natbridge"],
                    ["/usr/sbin/nft", "-j", "list", "table", "ip", "natbridge"],
                    ["/usr/sbin/nft", "-f", str(path)],
                ],
            )

    def test_nft_check_and_apply_use_the_same_candidate_transaction(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "candidate.nft"
            path.write_text(
                generate_nft(document, {ADDRESS.interface: 1}, {ADDRESS.address: ADDRESS}, OWNER)
            )
            checked: list[str] = []
            applied: list[str] = []

            def fake_run(argv, **kwargs):
                if argv == ["/usr/sbin/nft", "-c", "-f", str(path)]:
                    checked.append(path.read_text())
                elif argv == ["/usr/sbin/nft", "-f", str(path)]:
                    self.assertTrue(path.exists())
                    applied.append(path.read_text())
                elif argv == ["/usr/sbin/nft", "-j", "list", "table", "ip", "natbridge"]:
                    return subprocess.CompletedProcess(
                        argv, 1, stdout="", stderr="Error: No such file or directory"
                    )
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                patch("natbridge.nft.load_owner_id", return_value=OWNER),
                patch("natbridge.nft.run", side_effect=fake_run),
            ):
                from natbridge.nft import check_nft

                check_nft(path)
                apply_nft(path)

            self.assertEqual(checked, applied)

    def test_failed_candidate_batch_does_not_delete_existing_table(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "candidate.nft"
            path.write_text(
                generate_nft(document, {ADDRESS.interface: 1}, {ADDRESS.address: ADDRESS}, OWNER)
            )
            current = [
                {
                    "table": {
                        "family": "ip",
                        "name": "natbridge",
                        "comment": f"natbridge-owner:{OWNER}:{'0' * 64}",
                    }
                }
            ]
            calls: list[list[str]] = []

            def fail_apply(argv, **kwargs):
                calls.append(argv)
                if argv == ["/usr/sbin/nft", "-j", "list", "table", "ip", "natbridge"]:
                    return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"nftables": current}), stderr="")
                if argv == ["/usr/sbin/nft", "-f", str(path)]:
                    self.assertTrue(path.exists())
                    raise RuntimeError("simulated candidate apply failure")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                patch("natbridge.nft.load_owner_id", return_value=OWNER),
                patch("natbridge.nft.run", side_effect=fail_apply),
            ):
                with self.assertRaisesRegex(RuntimeError, "simulated candidate apply failure"):
                    apply_nft(path)

            self.assertNotIn(
                ["/usr/sbin/nft", "delete", "table", "ip", "natbridge"],
                calls,
            )
            self.assertTrue(path.exists(), "candidate remains available until its caller cleans it")

    def test_table_inspection_failure_fails_closed_before_candidate_apply(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "candidate.nft"
            path.write_text(
                generate_nft(document, {ADDRESS.interface: 1}, {ADDRESS.address: ADDRESS}, OWNER)
            )
            with (
                patch("natbridge.nft.load_owner_id", return_value=OWNER),
                patch(
                    "natbridge.nft.run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, stdout="", stderr="Operation not permitted"
                    ),
                ) as run,
            ):
                with self.assertRaises(CommandError):
                    apply_nft(path)
            self.assertEqual(run.call_count, 1)

    def test_apply_refuses_same_name_foreign_table_before_running_nft(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "candidate.nft"
            path.write_text(
                generate_nft(document, {ADDRESS.interface: 1}, {ADDRESS.address: ADDRESS}, OWNER)
            )
            foreign = [
                {"table": {"family": "ip", "name": "natbridge", "comment": "owned-by-someone-else"}}
            ]
            with (
                patch("natbridge.nft.load_owner_id", return_value=OWNER),
                patch("natbridge.nft._actual_objects", return_value=foreign),
                patch("natbridge.nft.run") as run,
            ):
                with self.assertRaises(OwnershipError):
                    apply_nft(path)
            run.assert_not_called()

    def test_remove_refuses_foreign_same_name_table(self) -> None:
        foreign = [
            {"table": {"family": "ip", "name": "natbridge", "comment": "foreign"}}
        ]
        with (
            patch("natbridge.nft.load_owner_id", return_value=OWNER),
            patch("natbridge.nft._actual_objects", return_value=foreign),
            patch("natbridge.nft.run") as run,
        ):
            with self.assertRaises(OwnershipError):
                remove_managed_table()
        run.assert_not_called()


class ConntrackOwnershipTests(unittest.TestCase):
    def test_cleanup_selects_owner_label_and_never_mark_range(self) -> None:
        result = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with (
            patch("natbridge.cleanup.load_owner_id", return_value=OWNER),
            patch("natbridge.cleanup.load_label_bit", return_value=37),
            patch("natbridge.cleanup.run", return_value=result) as run,
        ):
            self.assertEqual(_clear_conntrack_state(), [])
        run.assert_called_once_with(
            ["/usr/sbin/conntrack", "-D", "--label", f"nb{OWNER[:16]}"],
            check=False,
        )


class MarkAllocationTests(unittest.TestCase):
    def test_new_mark_avoids_existing_masked_policy_mark(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        with (
            patch("natbridge.routing._policy_mark_constraints", return_value=[(0xABCD0000, 0xFFFF0000)]),
            patch("natbridge.routing.secrets.randbits", side_effect=[0xABCD1234, 0x12345678]),
            patch("natbridge.routing.run") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 0, stdout="[]", stderr="")
            plan = build_plan(document, {ADDRESS.address: ADDRESS})
        self.assertEqual(plan[0].mark, 0x12345678)

    def test_reload_reuses_owner_bound_mark_assignment(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        previous = [RouteEntry("wan0", 0x87654321, 20100, 12000, None)]
        with (
            patch("natbridge.routing._policy_mark_constraints", return_value=[]),
            patch("natbridge.routing.secrets.randbits") as randbits,
            patch("natbridge.routing.run") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 0, stdout="[]", stderr="")
            plan = build_plan(document, {ADDRESS.address: ADDRESS}, previous_plan=previous)
        randbits.assert_not_called()
        self.assertEqual(plan[0].mark, 0x87654321)

    def test_reload_reallocates_mark_when_third_party_uses_exact_mark(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        previous = [RouteEntry("wan0", 0x87654321, 20100, 12000, None)]
        foreign_rule = {
            "priority": 22000,
            "fwmark": "0x87654321",
            "fwmask": "0xffffffff",
            "table": "22000",
            "protocol": "static",
        }

        def fake_run(argv, **kwargs):
            if argv[1:4] == ["-j", "rule", "show"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([foreign_rule]), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")

        with (
            patch("natbridge.routing.secrets.randbits", return_value=0x12345678) as randbits,
            patch("natbridge.routing.run", side_effect=fake_run),
        ):
            plan = build_plan(document, {ADDRESS.address: ADDRESS}, previous_plan=previous)
        randbits.assert_called_once_with(32)
        self.assertEqual(plan[0].mark, 0x12345678)

    def test_reload_reallocates_mark_when_third_party_mask_covers_mark(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        previous = [RouteEntry("wan0", 0xABCD1234, 20100, 12000, None)]
        foreign_rule = {
            "priority": 22000,
            "fwmark": "0xABCD0000",
            "fwmask": "0xFFFF0000",
            "table": "22000",
            "protocol": "static",
        }

        def fake_run(argv, **kwargs):
            if argv[1:4] == ["-j", "rule", "show"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([foreign_rule]), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")

        with (
            patch("natbridge.routing.secrets.randbits", return_value=0x12345678) as randbits,
            patch("natbridge.routing.run", side_effect=fake_run),
        ):
            plan = build_plan(document, {ADDRESS.address: ADDRESS}, previous_plan=previous)
        randbits.assert_called_once_with(32)
        self.assertEqual(plan[0].mark, 0x12345678)

    def test_current_natbridge_rule_is_excluded_from_reuse_conflicts(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        previous = [RouteEntry("wan0", 0x87654321, 20100, 12000, None)]
        own_rule = {
            "priority": 12000,
            "fwmark": "0x87654321",
            "fwmask": "0xffffffff",
            "table": "20100",
            "protocol": "201",
        }

        def fake_run(argv, **kwargs):
            if argv[1:4] == ["-j", "rule", "show"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([own_rule]), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")

        with patch("natbridge.routing.secrets.randbits") as randbits, patch(
            "natbridge.routing.run", side_effect=fake_run
        ):
            plan = build_plan(document, {ADDRESS.address: ADDRESS}, previous_plan=previous)
        randbits.assert_not_called()
        self.assertEqual(plan[0].mark, previous[0].mark)

    def test_reallocated_mark_is_written_to_applied_state(self) -> None:
        document = parse_text(
            "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
        )
        plan = [RouteEntry("wan0", 0x12345678, 20100, 12000, None)]
        with tempfile.TemporaryDirectory() as temporary:
            applied = Path(temporary) / "applied.json"
            with patch("natbridge.transaction.APPLIED_STATE_PATH", applied):
                _write_state(document, plan, OWNER, [])
            payload = json.loads(applied.read_text())
        self.assertEqual(payload["routing"][0]["mark"], 0x12345678)
        self.assertEqual(payload["routing"][0]["interface"], "wan0")

    def test_cleanup_preserves_third_party_rule_and_route_with_same_mark(self) -> None:
        previous = [RouteEntry("wan0", 0x87654321, 20100, 12000, None)]
        owned_route = {
            "dst": "default",
            "dev": "wan0",
            "table": "20100",
            "protocol": "201",
        }
        third_party_route = {
            "dst": "default",
            "dev": "eth0",
            "table": "20100",
            "protocol": "static",
            "gateway": "192.168.1.1",
        }
        rules = [
            {
                "priority": 12000,
                "fwmark": "0x87654321",
                "fwmask": "0xffffffff",
                "table": "20100",
                "protocol": "201",
            },
            {
                "priority": 22000,
                "fwmark": "0x87654321",
                "fwmask": "0xffffffff",
                "table": "20100",
                "protocol": "static",
            },
        ]
        calls: list[list[str]] = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv[1:4] == ["-j", "rule", "show"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rules), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "all"]:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=json.dumps([owned_route, third_party_route]), stderr=""
                )
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with patch("natbridge.routing.run", side_effect=fake_run):
            cleanup_owned(legacy_plan=previous, owned_routes=[owned_route])

        self.assertIn(
            [
                "/usr/sbin/ip", "rule", "del", "pref", "12000", "fwmark",
                "0x87654321/0xffffffff", "lookup", "20100", "protocol", "201",
            ],
            calls,
        )
        self.assertFalse(any(call[1:3] == ["rule", "del"] and "22000" in call for call in calls))
        self.assertFalse(
            any(call[1:4] == ["route", "del", "default"] and "eth0" in call for call in calls)
        )


class RoutingTableTests(unittest.TestCase):
    def test_missing_policy_table_is_treated_as_empty_after_reboot(self) -> None:
        result = subprocess.CompletedProcess(
            [], 2, stdout="", stderr="Error: ipv4: FIB table does not exist.\n"
        )
        with patch("natbridge.routing.run", return_value=result):
            self.assertEqual(_table_routes(20100), [])


class CandidateRoutingCheckTests(unittest.TestCase):
    MARK = 0x87654321
    PLAN = [RouteEntry("wan0", MARK, 20100, 12000, None)]
    DOCUMENT = parse_text(
        "192.0.2.10:20000 -> 192.0.2.20:80 protocol:tcp pw:n\n"
    )

    def _run_check(
        self,
        rules: list[dict[str, object]],
        *,
        state: dict[str, object] | str | None = None,
        randbits_values: list[int] | None = None,
    ) -> tuple[object, list[RouteEntry]]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state_path = root / "applied.json"
            run_dir = root / "run"
            if state is not None:
                state_path.write_text(state if isinstance(state, str) else json.dumps(state))

            def fake_run(argv, **kwargs):
                if argv == ["/usr/sbin/ip", "-j", "rule", "show"]:
                    return subprocess.CompletedProcess(
                        argv, 0, stdout=json.dumps(rules), stderr=""
                    )
                if argv[3:6] == ["route", "show", "default"]:
                    return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")

            random_patch = (
                patch("natbridge.routing.secrets.randbits", side_effect=randbits_values)
                if randbits_values is not None
                else patch("natbridge.routing.secrets.randbits", return_value=0x12345678)
            )
            with ExitStack() as stack:
                stack.enter_context(patch("natbridge.routing.APPLIED_STATE_PATH", state_path))
                stack.enter_context(patch("natbridge.routing.load_owner_id", return_value=OWNER))
                stack.enter_context(patch("natbridge.routing.run", side_effect=fake_run))
                stack.enter_context(patch("natbridge.transaction.load_owner_id", return_value=OWNER))
                stack.enter_context(patch("natbridge.transaction.load_label_bit", return_value=0))
                stack.enter_context(patch("natbridge.transaction.RUN_DIR", run_dir))
                stack.enter_context(patch("natbridge.transaction.check_nft"))
                stack.enter_context(
                    patch(
                        "natbridge.validate.ipv4_interfaces",
                        return_value={ADDRESS.address: ADDRESS},
                    )
                )
                stack.enter_context(random_patch)
                return check_candidate(self.DOCUMENT)

    def _state(self) -> dict[str, object]:
        return {
            "owner_id": OWNER,
            "routing": serialize_plan(self.PLAN),
            "owned_routes": [],
        }

    def test_nat_check_after_dynamic_mark_deployment_reuses_saved_plan(self) -> None:
        own_rule = {
            "priority": 12000,
            "fwmark": hex(self.MARK),
            "fwmask": "0xffffffff",
            "table": "20100",
            "protocol": "201",
        }

        report, plan = self._run_check([own_rule], state=self._state())

        self.assertTrue(report.ok)
        self.assertEqual(plan, self.PLAN)

    def test_foreign_rule_using_reserved_priority_is_rejected(self) -> None:
        foreign_rule = {
            "priority": 12000,
            "fwmark": hex(self.MARK),
            "fwmask": "0xffffffff",
            "table": "20100",
            "protocol": "static",
        }

        with self.assertRaisesRegex(ValueError, "priority 12000 is already used"):
            self._run_check([foreign_rule], state=self._state())

    def test_foreign_rule_using_same_mark_cannot_be_reused(self) -> None:
        foreign_rule = {
            "priority": 22000,
            "fwmark": hex(self.MARK),
            "fwmask": "0xffffffff",
            "table": "22000",
            "protocol": "static",
        }

        with self.assertRaisesRegex(ValueError, "unable to allocate"):
            self._run_check(
                [foreign_rule],
                state=self._state(),
                randbits_values=[self.MARK] * 128,
            )

    def test_foreign_rule_with_covering_mask_cannot_be_reused(self) -> None:
        foreign_rule = {
            "priority": 22000,
            "fwmark": "0x87650000",
            "fwmask": "0xffff0000",
            "table": "22000",
            "protocol": "static",
        }

        with self.assertRaisesRegex(ValueError, "unable to allocate"):
            self._run_check(
                [foreign_rule],
                state=self._state(),
                randbits_values=[self.MARK] * 128,
            )

    def test_foreign_covering_mask_at_owned_slot_is_rejected(self) -> None:
        foreign_rule = {
            "priority": 12000,
            "fwmark": hex(self.MARK),
            "fwmask": "0xffff0000",
            "table": "20100",
            "protocol": "201",
        }

        with self.assertRaisesRegex(ValueError, "priority 12000 is already used"):
            self._run_check([foreign_rule], state=self._state())

    def test_invalid_ownership_state_fails_closed(self) -> None:
        invalid_states = (
            (
                {
                    "owner_id": "f" * 32,
                    "routing": serialize_plan(self.PLAN),
                    "owned_routes": [],
                },
                "belongs to another installation",
            ),
            (
                {
                    "routing": serialize_plan(self.PLAN),
                    "owned_routes": [],
                },
                "owner identity is missing",
            ),
            ("not-json", "Expecting value"),
        )

        for state, detail in invalid_states:
            with self.subTest(detail=detail):
                with self.assertRaisesRegex(OwnershipError, detail):
                    self._run_check([], state=state)

    def test_missing_ownership_state_does_not_claim_dynamic_rule(self) -> None:
        own_rule = {
            "priority": 12000,
            "fwmark": hex(self.MARK),
            "fwmask": "0xffffffff",
            "table": "20100",
            "protocol": "201",
        }

        with self.assertRaisesRegex(ValueError, "priority 12000 is already used"):
            self._run_check([own_rule])


if __name__ == "__main__":
    unittest.main()
