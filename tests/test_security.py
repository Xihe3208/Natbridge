from __future__ import annotations

from pathlib import Path
import re
import subprocess
import unittest
from unittest.mock import patch

from natbridge.auth.config import default_secret_path


ROOT = Path(__file__).parents[1]


def unit_directives(path: Path) -> dict[str, str]:
    return {
        line.split("=", 1)[0]: line.split("=", 1)[1]
        for line in path.read_text(encoding="utf-8").splitlines()
        if "=" in line and not line.startswith(("#", ";"))
    }


class AuthServiceSecurityTests(unittest.TestCase):
    def test_secret_uses_systemd_credential_directory(self) -> None:
        with patch.dict("os.environ", {"CREDENTIALS_DIRECTORY": "/run/credentials/test"}, clear=True):
            self.assertEqual(
                default_secret_path(),
                Path("/run/credentials/test/auth-secret"),
            )

    def test_auth_service_uses_dedicated_user_without_shared_state_directory(self) -> None:
        directives = unit_directives(ROOT / "systemd" / "natbridge-auth.service")
        self.assertEqual(directives["User"], "natbridge-auth")
        self.assertEqual(directives["Group"], "natbridge-auth")
        self.assertNotIn("StateDirectory", directives)
        self.assertEqual(directives["CapabilityBoundingSet"], "CAP_NET_BIND_SERVICE")
        self.assertEqual(directives["AmbientCapabilities"], "CAP_NET_BIND_SERVICE")
        self.assertEqual(directives["LoadCredential"], "auth-secret:/var/lib/natbridge/auth/secret")
        self.assertNotIn("Environment", directives)

    def test_auth_service_keeps_required_hardening(self) -> None:
        directives = unit_directives(ROOT / "systemd" / "natbridge-auth.service")
        for name in (
            "NoNewPrivileges",
            "PrivateTmp",
            "ProtectHome",
            "ProtectSystem",
            "PrivateDevices",
            "ProtectKernelTunables",
            "ProtectKernelModules",
            "ProtectControlGroups",
            "RestrictNamespaces",
            "RestrictSUIDSGID",
            "RestrictRealtime",
            "LockPersonality",
            "SystemCallArchitectures",
            "RestrictAddressFamilies",
            "UMask",
        ):
            self.assertIn(name, directives)


class DebianPermissionModelTests(unittest.TestCase):
    def test_maintainer_scripts_are_shell_syntax_valid(self) -> None:
        for name in ("postinst", "prerm", "postrm"):
            subprocess.run(["/bin/sh", "-n", str(ROOT / "debian" / name)], check=True)

    def test_postinst_scopes_auth_read_access_to_two_files(self) -> None:
        postinst = (ROOT / "debian" / "postinst").read_text(encoding="utf-8")
        self.assertIn("install -d -o root -g \"$auth_group\" -m 2710 /etc/natbridge", postinst)
        self.assertIn("install -d -o root -g \"$auth_group\" -m 2710 /var/lib/natbridge", postinst)
        self.assertIn('chown root:"$auth_group" /etc/natbridge/natbridge.conf', postinst)
        self.assertIn('chown root:"$auth_group" /var/lib/natbridge/active.conf', postinst)
        self.assertIn('chmod 0600 "$secret"', postinst)
        self.assertIn("adduser --system", postinst)

    def test_postinst_initializes_empty_conntrack_label_map(self) -> None:
        postinst = (ROOT / "debian" / "postinst").read_text(encoding="utf-8")
        self.assertIn('install -m 0644 /dev/null "$label_map"', postinst)

    def test_postinst_reallocates_persisted_bit_when_another_label_owns_it(self) -> None:
        postinst = (ROOT / "debian" / "postinst").read_text(encoding="utf-8")
        self.assertRegex(
            postinst,
            re.compile(
                r"elif \[ -n \"\$label_bit\" \] && awk -v bit=\"\$label_bit\""
                r"\s*'\$1 == bit \{ found=1 \} END \{ exit found \}'"
            ),
        )
        self.assertNotIn('&& ! awk -v bit="$label_bit"', postinst)

    def test_postrm_removes_package_created_service_account(self) -> None:
        postrm = (ROOT / "debian" / "postrm").read_text(encoding="utf-8")
        self.assertIn(".auth-user-created", postrm)
        self.assertIn("deluser --system natbridge-auth", postrm)
        self.assertIn("delgroup --system natbridge-auth", postrm)
        self.assertIn("chown root:root /etc/natbridge", postrm)
        self.assertIn(
            "chown root:root /etc/natbridge/rules.conf /etc/natbridge/natbridge.conf",
            postrm,
        )
        self.assertIn("chown root:root /var/lib/natbridge", postrm)

    def test_remove_barrier_spans_prerm_and_postrm(self) -> None:
        prerm = (ROOT / "debian" / "prerm").read_text(encoding="utf-8")
        postrm = (ROOT / "debian" / "postrm").read_text(encoding="utf-8")
        marker = "/run/lock/natbridge.remove-in-progress"
        self.assertIn(f"removal_marker={marker}", prerm)
        self.assertIn(f"install -m 0600 /dev/null \"$removal_marker\"", prerm)
        self.assertIn("NATBRIDGE_LOCK_HELD=1", prerm)
        self.assertIn(f"removal_marker={marker}", postrm)
        self.assertIn(f"rm -f -- \"$removal_marker\"", postrm)
        self.assertIn("deconfigure)", prerm)
        self.assertIn("let cleanup.py acquire the ordinary global lock", prerm)
        self.assertLess(
            prerm.index('install -m 0600 /dev/null "$removal_marker"'),
            prerm.index("python3 -m natbridge.cleanup"),
        )
        self.assertLess(
            postrm.index("#DEBHELPER#"),
            postrm.rindex('rm -f -- "$removal_marker"'),
        )


if __name__ == "__main__":
    unittest.main()
