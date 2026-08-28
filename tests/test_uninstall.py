from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from natbridge.cli import command_uninstall, main
from natbridge.cleanup import remove_runtime_data, stop_services


class UninstallCliTests(unittest.TestCase):
    def test_cancel_after_keep_selection_has_no_side_effect(self) -> None:
        with (
            patch("builtins.input", side_effect=["1", "n"]),
            patch("natbridge.cli.cleanup_for_uninstall") as cleanup,
            patch("natbridge.cli._remove_package") as remove_package,
        ):
            result = main(["uninstall"])
        self.assertEqual(result, 1)
        cleanup.assert_not_called()
        remove_package.assert_not_called()

    def test_enter_after_complete_selection_has_no_side_effect(self) -> None:
        with (
            patch("builtins.input", side_effect=["2", ""]),
            patch("natbridge.cli.cleanup_for_uninstall") as cleanup,
            patch("natbridge.cli._remove_package") as remove_package,
        ):
            result = main(["uninstall"])
        self.assertEqual(result, 1)
        cleanup.assert_not_called()
        remove_package.assert_not_called()

    def test_confirmed_keep_uninstall_cleans_then_removes_package(self) -> None:
        calls: list[str] = []
        with (
            patch("builtins.input", side_effect=["1", "yes"]),
            patch("natbridge.cli._confirm", return_value=True),
            patch("natbridge.cli.locked"),
            patch("natbridge.cli.cleanup_for_uninstall", side_effect=lambda **_: calls.append("cleanup")),
            patch("natbridge.cli._remove_package", side_effect=lambda **_: calls.append("package")),
        ):
            result = command_uninstall(type("Args", (), {})())
        self.assertEqual(result, 0)
        self.assertEqual(calls, ["cleanup", "package"])

    def test_confirmed_complete_uninstall_cleans_then_removes_package(self) -> None:
        with (
            patch("builtins.input", side_effect=["2", "y"]),
            patch("natbridge.cli._confirm", return_value=True),
            patch("natbridge.cli.locked"),
            patch("natbridge.cli.cleanup_for_uninstall") as cleanup,
            patch("natbridge.cli._remove_package") as remove_package,
        ):
            result = command_uninstall(type("Args", (), {})())
        self.assertEqual(result, 0)
        cleanup.assert_called_once_with(keep_configuration=False)
        remove_package.assert_called_once_with(keep_configuration=False)

    def test_invalid_mode_has_no_side_effect(self) -> None:
        with (
            patch("builtins.input", return_value="3"),
            patch("natbridge.cli.cleanup_for_uninstall") as cleanup,
            patch("natbridge.cli._remove_package") as remove_package,
        ):
            result = main(["uninstall"])
        self.assertEqual(result, 1)
        cleanup.assert_not_called()
        remove_package.assert_not_called()


class RuntimeDataCleanupTests(unittest.TestCase):
    def test_uninstall_cleanup_preserves_ownership_until_postrm(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "var" / "lib" / "natbridge"
            state.mkdir(parents=True)
            owner_id = state / "owner-id"
            label_bit = state / "owner-label-bit"
            owner_id.write_text("owner\n")
            label_bit.write_text("7\n")
            (state / "active.conf").write_text("runtime\n")
            with (
                patch("natbridge.cleanup.CONFIG_DIR", root / "etc" / "natbridge"),
                patch("natbridge.cleanup.STATE_DIR", state),
                patch("natbridge.cleanup.OWNER_ID_PATH", owner_id),
                patch("natbridge.cleanup.OWNER_LABEL_BIT_PATH", label_bit),
                patch("natbridge.cleanup.RUN_DIR", root / "run" / "natbridge"),
                patch("natbridge.cleanup.AUTH_RUNTIME_DIR", root / "run" / "natbridge-auth"),
            ):
                remove_runtime_data(keep_configuration=False, preserve_ownership=True)
            self.assertEqual(owner_id.read_text(), "owner\n")
            self.assertEqual(label_bit.read_text(), "7\n")
            self.assertFalse((state / "active.conf").exists())

    def test_stop_services_disables_reconcile_before_stopping_service(self) -> None:
        calls: list[list[str]] = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        with patch("natbridge.cleanup.run", side_effect=fake_run):
            self.assertEqual(stop_services(), [])

        self.assertEqual(
            calls,
            [
                ["/usr/bin/systemctl", "disable", "natbridge-reconcile.timer"],
                ["/usr/bin/systemctl", "stop", "natbridge-reconcile.timer"],
                ["/usr/bin/systemctl", "stop", "natbridge.service"],
                ["/usr/bin/systemctl", "stop", "natbridge-auth.service"],
                ["/usr/bin/systemctl", "disable", "natbridge-auth.service"],
            ],
        )

    def test_keep_configuration_preserves_only_config_and_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "etc" / "natbridge"
            state = root / "var" / "lib" / "natbridge"
            run_dir = root / "run" / "natbridge"
            auth_run = root / "run" / "natbridge-auth"
            config.mkdir(parents=True)
            (config / "rules.conf").write_text("rules\n")
            (config / "natbridge.conf").write_text("auth\n")
            (state / "auth").mkdir(parents=True)
            (state / "auth" / "secret").write_bytes(b"secret")
            (state / "active.conf").write_text("runtime\n")
            (state / "backups").mkdir()
            (state / "backups" / "old").write_text("old\n")
            run_dir.mkdir(parents=True)
            (run_dir / "transaction.lock").write_text("lock\n")
            auth_run.mkdir(parents=True)
            with (
                patch("natbridge.cleanup.CONFIG_DIR", config),
                patch("natbridge.cleanup.STATE_DIR", state),
                patch("natbridge.cleanup.RUN_DIR", run_dir),
                patch("natbridge.cleanup.AUTH_RUNTIME_DIR", auth_run),
            ):
                remove_runtime_data(keep_configuration=True)
            self.assertEqual((config / "rules.conf").read_text(), "rules\n")
            self.assertEqual((config / "natbridge.conf").read_text(), "auth\n")
            self.assertEqual((state / "auth" / "secret").read_bytes(), b"secret")
            self.assertFalse((state / "active.conf").exists())
            self.assertFalse((state / "backups").exists())
            self.assertFalse(run_dir.exists())
            self.assertFalse(auth_run.exists())

    def test_complete_cleanup_removes_config_and_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "etc" / "natbridge"
            state = root / "var" / "lib" / "natbridge"
            config.mkdir(parents=True)
            state.mkdir(parents=True)
            (config / "rules.conf").write_text("rules\n")
            (state / "applied.json").write_text("{}\n")
            with (
                patch("natbridge.cleanup.CONFIG_DIR", config),
                patch("natbridge.cleanup.STATE_DIR", state),
                patch("natbridge.cleanup.RUN_DIR", root / "run" / "natbridge"),
                patch("natbridge.cleanup.AUTH_RUNTIME_DIR", root / "run" / "natbridge-auth"),
            ):
                remove_runtime_data(keep_configuration=False)
            self.assertFalse(config.exists())
            self.assertFalse(state.exists())


if __name__ == "__main__":
    unittest.main()
