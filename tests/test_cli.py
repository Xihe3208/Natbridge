from __future__ import annotations

from argparse import Namespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from natbridge.cli import command_add, command_delete, command_passwd
from natbridge.validate import ValidationReport


class CliBatchTests(unittest.TestCase):
    def test_batch_add_commits_valid_rule_when_another_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "rules.conf"
            config.write_text("# rules\n")

            def validate(document):
                rule = document.rules[0]
                return ValidationReport(errors=[] if rule.public_port == 20001 else ["bad rule"])

            args = Namespace(
                rules=[
                    "1.1.1.1:20001 -> 10.0.0.101:88",
                    "1.1.1.1:70000 -> 10.0.0.102:80",
                ],
                yes=True,
            )
            with (
                patch("natbridge.cli.CONFIG_PATH", config),
                patch("natbridge.cli.validate_document", side_effect=validate),
                patch("natbridge.cli.commit", return_value=[]) as commit,
                patch("natbridge.cli._enable_reconcile_after_success"),
            ):
                result = command_add(args)
            self.assertEqual(result, 1)
            candidate = commit.call_args.args[0]
            self.assertEqual([rule.public_port for rule in candidate.rules], [20001])

    def test_delete_skips_invalid_selector_and_keeps_valid_selection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "rules.conf"
            config.write_text(
                "1.1.1.1:20001 -> 10.0.0.101:81 protocol:tcp pw:n\n"
                "1.1.1.1:20002 -> 10.0.0.102:82 protocol:tcp pw:n\n"
                "1.1.1.1:20003 -> 10.0.0.103:83 protocol:tcp pw:n\n"
            )
            args = Namespace(selectors=["1,3,99"], yes=True)
            with (
                patch("natbridge.cli.CONFIG_PATH", config),
                patch("natbridge.cli.commit", return_value=[]) as commit,
                patch("natbridge.cli._enable_reconcile_after_success"),
            ):
                result = command_delete(args)
            self.assertEqual(result, 0)
            candidate = commit.call_args.args[0]
            self.assertEqual([rule.public_port for rule in candidate.rules], [20002])

    def test_conflict_skip_does_not_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "rules.conf"
            config.write_text(
                "1.1.1.1:20001 -> 10.0.0.101:81 protocol:tcp pw:n\n"
            )
            args = Namespace(
                rules=["1.1.1.1:20001 -> 10.0.0.222:82"],
                yes=False,
            )
            with (
                patch("natbridge.cli.CONFIG_PATH", config),
                patch("natbridge.cli.validate_document", return_value=ValidationReport()),
                patch("natbridge.cli._confirm", return_value=False),
                patch("natbridge.cli.commit") as commit,
            ):
                result = command_add(args)
            self.assertEqual(result, 1)
            commit.assert_not_called()

    def test_interactive_passwd_disable_uses_unified_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "rules.conf"
            config.write_text(
                "1.1.1.1:20001 -> 10.0.0.101:81 protocol:tcp pw:y\n"
            )
            args = Namespace(selector=None, state=None, yes=False)
            with (
                patch("natbridge.cli.CONFIG_PATH", config),
                patch("natbridge.cli.ipv4_interfaces", return_value={}),
                patch("builtins.input", side_effect=["1", "2"]),
                patch("natbridge.cli.commit", return_value=[]) as commit,
                patch("natbridge.cli._enable_reconcile_after_success"),
            ):
                result = command_passwd(args)
            self.assertEqual(result, 0)
            self.assertFalse(commit.call_args.args[0].rules[0].password)


if __name__ == "__main__":
    unittest.main()
