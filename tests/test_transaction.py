from __future__ import annotations

from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from nat_forward.parser import parse_text
from nat_forward.transaction import ApplyError, Prepared, commit
from nat_forward.validate import ValidationReport


OLD = "8.138.210.123:20000 -> 192.168.1.100:80 protocol:tcp pw:y\n"
NEW = "8.138.210.123:20001 -> 192.168.1.101:88 protocol:tcp pw:y\n"


class TransactionTests(unittest.TestCase):
    def _paths(self, root: Path) -> dict[str, Path]:
        return {
            "CONFIG_PATH": root / "etc" / "rules.conf",
            "ACTIVE_CONFIG_PATH": root / "state" / "active.conf",
            "LAST_GOOD_PATH": root / "state" / "last-good.conf",
            "LAST_GOOD_NFT_PATH": root / "state" / "last-good.nft",
            "GENERATED_NFT_PATH": root / "etc" / "generated.nft",
            "APPLIED_STATE_PATH": root / "state" / "applied.json",
            "TRANSACTION_PATH": root / "state" / "transaction.json",
            "BACKUP_DIR": root / "state" / "backups",
            "REJECTED_DIR": root / "state" / "rejected",
        }

    def _patch_paths(self, stack: ExitStack, paths: dict[str, Path]) -> None:
        for name, path in paths.items():
            stack.enter_context(patch(f"nat_forward.transaction.{name}", path))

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
            stack.enter_context(patch("nat_forward.transaction.prepare", return_value=prepared))
            stack.enter_context(patch("nat_forward.transaction._restart_auth"))
            stack.enter_context(patch("nat_forward.transaction.apply_plan"))
            stack.enter_context(patch("nat_forward.transaction.apply_nft"))
            stack.enter_context(patch("nat_forward.transaction.verify_runtime", return_value=[]))

            commit(candidate, config_already_written=False)

            self.assertEqual(paths["CONFIG_PATH"].read_text(), NEW)
            self.assertEqual(paths["ACTIVE_CONFIG_PATH"].read_text(), NEW)
            self.assertEqual(paths["LAST_GOOD_PATH"].read_text(), NEW)
            backups = list(paths["BACKUP_DIR"].glob("rules.conf.*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(), OLD)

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
            stack.enter_context(patch("nat_forward.transaction.prepare", return_value=prepared))
            stack.enter_context(patch("nat_forward.transaction._restart_auth"))
            stack.enter_context(patch("nat_forward.transaction.apply_plan"))

            def apply(path: Path) -> None:
                if path == staged:
                    raise RuntimeError("simulated nft failure")

            stack.enter_context(patch("nat_forward.transaction.apply_nft", side_effect=apply))
            stack.enter_context(patch("nat_forward.transaction.verify_runtime", return_value=[]))

            with self.assertRaisesRegex(ApplyError, "previous last-good state restored"):
                commit(candidate, config_already_written=False)

            self.assertEqual(paths["CONFIG_PATH"].read_text(), OLD)
            self.assertEqual(paths["ACTIVE_CONFIG_PATH"].read_text(), OLD)
            self.assertEqual(len(list(paths["BACKUP_DIR"].glob("rules.conf.*"))), 0)
            self.assertEqual(len(list(paths["REJECTED_DIR"].glob("*.rejected"))), 1)


if __name__ == "__main__":
    unittest.main()
