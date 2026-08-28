from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from natbridge.lifecycle import (
    LifecycleError,
    RemovalInProgressError,
    ensure_reload_allowed,
)


class RemovalBarrierTests(unittest.TestCase):
    def _status(self, text: str) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            ["dpkg-query"],
            0,
            stdout=text,
            stderr="",
        )

    def _not_installed(self) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            ["dpkg-query"],
            1,
            stdout="",
            stderr="dpkg-query: no packages found matching natbridge",
        )

    def test_pending_remove_marker_blocks_reload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "natbridge.remove-in-progress"
            marker.write_text("\n")
            with (
                patch("natbridge.lifecycle.REMOVAL_MARKER_PATH", marker),
                patch("natbridge.lifecycle.run", return_value=self._status("deinstall ok installed")),
            ):
                with self.assertRaises(RemovalInProgressError):
                    ensure_reload_allowed()
            self.assertTrue(marker.exists())

    def test_waiting_reload_cannot_apply_after_remove_completed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "natbridge.remove-in-progress"
            marker.write_text("\n")
            with (
                patch("natbridge.lifecycle.REMOVAL_MARKER_PATH", marker),
                patch("natbridge.lifecycle.run", return_value=self._status("deinstall ok config-files")),
            ):
                with self.assertRaises(LifecycleError):
                    ensure_reload_allowed()
            self.assertFalse(marker.exists())

    def test_fully_installed_package_clears_stale_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "natbridge.remove-in-progress"
            marker.write_text("stale\n")
            with (
                patch("natbridge.lifecycle.REMOVAL_MARKER_PATH", marker),
                patch("natbridge.lifecycle.run", return_value=self._status("install ok installed")),
            ):
                ensure_reload_allowed()
            self.assertFalse(marker.exists())

    def test_absent_package_clears_marker_but_rejects_reload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "natbridge.remove-in-progress"
            marker.write_text("stale\n")
            with (
                patch("natbridge.lifecycle.REMOVAL_MARKER_PATH", marker),
                patch("natbridge.lifecycle.run", return_value=self._not_installed()),
            ):
                with self.assertRaises(LifecycleError):
                    ensure_reload_allowed()
            self.assertFalse(marker.exists())

    def test_package_query_failure_fails_closed_and_keeps_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "natbridge.remove-in-progress"
            marker.write_text("active\n")
            result = subprocess.CompletedProcess(
                ["dpkg-query"],
                2,
                stdout="",
                stderr="dpkg database is unavailable",
            )
            with (
                patch("natbridge.lifecycle.REMOVAL_MARKER_PATH", marker),
                patch("natbridge.lifecycle.run", return_value=result),
            ):
                with self.assertRaises(LifecycleError):
                    ensure_reload_allowed()
            self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()
