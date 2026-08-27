from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from natbridge.cli import _compress_ports, _rule_from_text, _split_values
from natbridge.io import atomic_write, locked
from natbridge.nft import generate_nft, runtime_rule_errors
from natbridge.parser import ConfigError, parse_text
from natbridge.system import InterfaceAddress, ensure_ipv4_forwarding
from natbridge.validate import validate_document


ADDRESS = InterfaceAddress("TestWAN", "1.1.1.1", 24, True)


class ParserTests(unittest.TestCase):
    def test_comments_blank_lines_and_round_trip(self) -> None:
        text = (
            "# heading\n\n"
            "1.1.1.1:20000 -> 10.0.0.100:80 protocol:TCP pw:Y\n"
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
            "1.1.1.1:20000 -> 10.0.0.100:80 protocol:tcp pw:n\n"
            "1.1.1.1:20000 -> 10.0.0.100:80 protocol:udp pw:n\n"
        )
        with patch("natbridge.validate.ipv4_interfaces", return_value={ADDRESS.address: ADDRESS}):
            self.assertTrue(validate_document(document).ok)

    def test_duplicate_key_is_rejected(self) -> None:
        document = parse_text(
            "1.1.1.1:20000 -> 10.0.0.100:80 protocol:tcp pw:n\n"
            "1.1.1.1:20000 -> 10.0.0.101:81 protocol:tcp pw:n\n"
        )
        with patch("natbridge.validate.ipv4_interfaces", return_value={ADDRESS.address: ADDRESS}):
            report = validate_document(document)
        self.assertFalse(report.ok)
        self.assertTrue(any("conflict" in error for error in report.errors))

    def test_udp_password_is_rejected(self) -> None:
        document = parse_text(
            "1.1.1.1:20000 -> 10.0.0.100:80 protocol:udp pw:y\n"
        )
        with patch("natbridge.validate.ipv4_interfaces", return_value={ADDRESS.address: ADDRESS}):
            report = validate_document(document)
        self.assertFalse(report.ok)
        self.assertTrue(any("UDP" in error for error in report.errors))

    def test_shorthand_defaults_to_tcp_without_password(self) -> None:
        rule = _rule_from_text("1.1.1.1:20001 -> 10.0.0.101:88")
        self.assertEqual(rule.protocol, "tcp")
        self.assertFalse(rule.password)

    def test_invalid_port_protocol_and_missing_interface(self) -> None:
        document = parse_text(
            "1.1.1.1:70000 -> 10.0.0.100:0 protocol:sctp pw:n\n"
        )
        with patch("natbridge.validate.ipv4_interfaces", return_value={}):
            report = validate_document(document)
        self.assertGreaterEqual(len(report.errors), 4)
        self.assertTrue(any("not assigned" in error for error in report.errors))

    def test_batch_split_and_port_ranges(self) -> None:
        self.assertEqual(_split_values(["1,3", "5"]), ["1", "3", "5"])
        self.assertEqual(_compress_ports([20005, 20001, 20002, 20004]), "20001-20002, 20004-20005")


class ForwardingTests(unittest.TestCase):
    def test_enables_forwarding_when_kernel_setting_is_off(self) -> None:
        with (
            patch(
                "natbridge.system.IPV4_FORWARDING_PATH",
                type("FakePath", (), {"read_text": staticmethod(lambda **_: next(values))})(),
            ),
            patch("natbridge.system.run") as run,
        ):
            values = iter(["0\n", "1\n"])
            ensure_ipv4_forwarding()
        run.assert_called_once_with(["/usr/sbin/sysctl", "-w", "net.ipv4.ip_forward=1"])

    def test_does_not_touch_forwarding_when_already_enabled(self) -> None:
        with (
            patch(
                "natbridge.system.IPV4_FORWARDING_PATH",
                type("FakePath", (), {"read_text": staticmethod(lambda **_: "1\n")})(),
            ),
            patch("natbridge.system.run") as run,
        ):
            ensure_ipv4_forwarding()
        run.assert_not_called()


class GenerationTests(unittest.TestCase):
    def test_password_rule_is_not_dnat(self) -> None:
        document = parse_text(
            "1.1.1.1:20000 -> 10.0.0.100:80 protocol:tcp pw:y\n"
        )
        generated = generate_nft(document, {}, {ADDRESS.address: ADDRESS})
        self.assertNotIn("dnat to", generated)

    def test_direct_rules_generate_protocol_specific_dnat(self) -> None:
        document = parse_text(
            "1.1.1.1:20001 -> 10.0.0.101:88 protocol:tcp pw:n\n"
            "1.1.1.1:20002 -> 10.0.0.102:53 protocol:udp pw:n\n"
        )
        generated = generate_nft(
            document,
            {ADDRESS.interface: 0x4E00},
            {ADDRESS.address: ADDRESS},
        )
        self.assertIn("tcp dport 20001", generated)
        self.assertIn("udp dport 20002", generated)
        self.assertIn("ct mark { 0x4e00 } masquerade", generated)
        self.assertIn("ct direction reply", generated)

    def test_runtime_drift_detects_same_count_different_target(self) -> None:
        document = parse_text(
            "1.1.1.1:20001 -> 10.0.0.101:88 protocol:tcp pw:n\n"
        )
        rule = document.rules[0]
        objects = [
            {"table": {"family": "ip", "name": "natbridge", "comment": f"natbridge:{document.digest}"}},
            {"chain": {"family": "ip", "table": "natbridge", "name": "restore_mark"}},
            {"chain": {"family": "ip", "table": "natbridge", "name": "prerouting"}},
            {"chain": {"family": "ip", "table": "natbridge", "name": "postrouting"}},
            {
                "rule": {
                    "family": "ip",
                    "table": "natbridge",
                    "chain": "prerouting",
                    "comment": f"natbridge:{rule.rule_id}",
                    "expr": [
                        {"match": {"left": {"payload": {"protocol": "ip", "field": "daddr"}}, "op": "==", "right": rule.public_ip}},
                        {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "op": "==", "right": rule.public_port}},
                        {"mangle": {"key": {"ct key": "mark"}, "value": 0x4E00}},
                        {"dnat": {"addr": "10.0.0.222", "port": rule.target_port}},
                    ],
                }
            },
            {"rule": {"family": "ip", "table": "natbridge", "chain": "restore_mark", "comment": "natbridge:restore-mark", "expr": []}},
            {"rule": {"family": "ip", "table": "natbridge", "chain": "postrouting", "comment": "natbridge:masquerade", "expr": []}},
        ]
        with patch("natbridge.nft._actual_objects", return_value=objects):
            errors = runtime_rule_errors(
                document,
                {ADDRESS.interface: 0x4E00},
                {ADDRESS.address: ADDRESS},
            )
        self.assertTrue(any("content differs" in error for error in errors))


class AtomicWriteTests(unittest.TestCase):
    def test_atomic_write_replaces_content(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "rules.conf"
            atomic_write(path, "old\n")
            atomic_write(path, "new\n")
            self.assertEqual(path.read_text(), "new\n")

    def test_exclusive_lock_times_out_for_second_writer(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            lock_path = Path(temporary) / "nat.lock"
            with patch("natbridge.io.LOCK_PATH", lock_path):
                with locked(exclusive=True):
                    with self.assertRaises(TimeoutError):
                        with locked(exclusive=True, timeout=0.01):
                            pass


if __name__ == "__main__":
    unittest.main()
