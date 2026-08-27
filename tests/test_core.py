from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from nat_forward.io import atomic_write
from nat_forward.nft import generate_nft
from nat_forward.parser import ConfigError, parse_text
from nat_forward.system import InterfaceAddress
from nat_forward.validate import validate_document


ADDRESS = InterfaceAddress("NoFRP0", "8.138.210.123", 24, True)


class ParserTests(unittest.TestCase):
    def test_comments_blank_lines_and_round_trip(self) -> None:
        text = (
            "# heading\n\n"
            "8.138.210.123:20000 -> 192.168.1.100:80 protocol:TCP pw:Y\n"
        )
        document = parse_text(text)
        self.assertEqual(len(document.rules), 1)
        self.assertEqual(document.rules[0].protocol, "tcp")
        self.assertTrue(document.rules[0].password)
        self.assertIn("# heading\n\n", document.render())

    def test_invalid_syntax_has_line_number(self) -> None:
        with self.assertRaisesRegex(ConfigError, "line 2"):
            parse_text("# ok\nnot a rule\n")

    def test_conflict_key_allows_tcp_and_udp(self) -> None:
        document = parse_text(
            "8.138.210.123:20000 -> 192.168.1.100:80 protocol:tcp pw:n\n"
            "8.138.210.123:20000 -> 192.168.1.100:80 protocol:udp pw:n\n"
        )
        with patch("nat_forward.validate.ipv4_interfaces", return_value={ADDRESS.address: ADDRESS}):
            self.assertTrue(validate_document(document).ok)

    def test_duplicate_key_is_rejected(self) -> None:
        document = parse_text(
            "8.138.210.123:20000 -> 192.168.1.100:80 protocol:tcp pw:n\n"
            "8.138.210.123:20000 -> 192.168.1.101:81 protocol:tcp pw:n\n"
        )
        with patch("nat_forward.validate.ipv4_interfaces", return_value={ADDRESS.address: ADDRESS}):
            report = validate_document(document)
        self.assertFalse(report.ok)
        self.assertTrue(any("conflict" in error for error in report.errors))

    def test_udp_password_is_rejected(self) -> None:
        document = parse_text(
            "8.138.210.123:20000 -> 192.168.1.100:80 protocol:udp pw:y\n"
        )
        with patch("nat_forward.validate.ipv4_interfaces", return_value={ADDRESS.address: ADDRESS}):
            report = validate_document(document)
        self.assertFalse(report.ok)
        self.assertTrue(any("UDP" in error for error in report.errors))


class GenerationTests(unittest.TestCase):
    def test_password_rule_is_not_dnat(self) -> None:
        document = parse_text(
            "8.138.210.123:20000 -> 192.168.1.100:80 protocol:tcp pw:y\n"
        )
        generated = generate_nft(document, {}, {ADDRESS.address: ADDRESS})
        self.assertNotIn("dnat to", generated)

    def test_direct_rules_generate_protocol_specific_dnat(self) -> None:
        document = parse_text(
            "8.138.210.123:20001 -> 192.168.1.101:88 protocol:tcp pw:n\n"
            "8.138.210.123:20002 -> 192.168.1.102:53 protocol:udp pw:n\n"
        )
        generated = generate_nft(
            document,
            {ADDRESS.interface: 0x4E00},
            {ADDRESS.address: ADDRESS},
        )
        self.assertIn("tcp dport 20001", generated)
        self.assertIn("udp dport 20002", generated)
        self.assertIn("ct mark { 0x4e00 } masquerade", generated)


class AtomicWriteTests(unittest.TestCase):
    def test_atomic_write_replaces_content(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "rules.conf"
            atomic_write(path, "old\n")
            atomic_write(path, "new\n")
            self.assertEqual(path.read_text(), "new\n")


if __name__ == "__main__":
    unittest.main()
