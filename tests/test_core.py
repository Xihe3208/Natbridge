from __future__ import annotations

from pathlib import Path
import multiprocessing
import tempfile
import time
import unittest
from unittest.mock import patch
import json
import subprocess

from natbridge.cli import _compress_ports, _rule_from_text, _split_selectors, _split_values
from natbridge.io import atomic_write, locked
from natbridge.paths import LOCK_PATH, RUN_DIR
from natbridge.nft import generate_nft, runtime_rule_errors
from natbridge.parser import ConfigError, parse_text
from natbridge.paths import ROUTING_PROTOCOL
from natbridge.routing import RouteEntry, apply_plan, build_plan, cleanup_owned, marks
from natbridge.transaction import _forwarding_required
from natbridge.system import (
    CommandError,
    InterfaceAddress,
    ensure_ipv4_forwarding,
    ipv4_interfaces,
    sync_ipv4_forwarding,
    validate_ip_text,
)
from natbridge.auth.config import load_auth_config, load_gateway_configs
from natbridge.validate import validate_document


ADDRESS = InterfaceAddress("TestWAN", "1.1.1.1", 24, True)
LAN = InterfaceAddress("ens18", "192.168.1.99", 24, True)
SECOND = InterfaceAddress("ens19", "10.20.30.40", 24, True)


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

    def test_private_entry_ip_is_allowed_when_assigned_locally(self) -> None:
        document = parse_text(
            "192.168.1.99:20000 -> 10.0.0.100:80 protocol:tcp pw:n\n"
        )
        with patch("natbridge.validate.ipv4_interfaces", return_value={LAN.address: LAN}):
            self.assertTrue(validate_document(document).ok)

    def test_invalid_entry_categories_are_rejected(self) -> None:
        for address, expected in (
            ("127.0.0.1", "loopback"),
            ("169.254.10.20", "link-local"),
            ("0.0.0.0", "unspecified"),
        ):
            self.assertIn(expected, validate_ip_text(address, public=True) or "")
        document = parse_text(
            "192.168.1.88:20000 -> 10.0.0.100:80 protocol:tcp pw:n\n"
        )
        with patch("natbridge.validate.ipv4_interfaces", return_value={LAN.address: LAN}):
            report = validate_document(document)
        self.assertFalse(report.ok)
        self.assertTrue(any("usable local interface" in error for error in report.errors))

    def test_all_interfaces_overlaps_explicit_rule(self) -> None:
        document = parse_text(
            "*:20000 -> 10.0.0.100:80 protocol:tcp pw:n\n"
            "192.168.1.99:20000 -> 10.0.0.101:81 protocol:tcp pw:n\n"
        )
        with patch("natbridge.validate.ipv4_interfaces", return_value={LAN.address: LAN}):
            report = validate_document(document)
        self.assertFalse(report.ok)
        self.assertTrue(any("conflict" in error for error in report.errors))

    def test_batch_split_and_port_ranges(self) -> None:
        self.assertEqual(_split_values(["1,3", "5"]), ["1", "3", "5"])
        for value in ("1 2", "1,2", "1, 2", "1  2", "1 2 5", "1,2,5", "1, 2, 5"):
            self.assertEqual(_split_selectors([value]), value.replace(",", " ").split(), value)
        with self.assertRaisesRegex(ValueError, "empty selector"):
            _split_selectors(["1,,2"])
        self.assertEqual(_compress_ports([20005, 20001, 20002, 20004]), "20001-20002, 20004-20005")


class AuthConfigTests(unittest.TestCase):
    def test_legacy_upstream_timeout_remains_connect_timeout(self) -> None:
        path = Path(tempfile.mkdtemp()) / "natbridge.conf"
        path.write_text(
            "[auth]\n"
            "cookie_name = cookie\n"
            "login_path = /login\n"
            "static_prefix = /static/\n"
            "server_version = test\n"
            "upstream_timeout = 7\n"
            "upstream_read_timeout = 0\n",
            encoding="utf-8",
        )
        config = load_auth_config(path)
        self.assertEqual(config.connect_timeout, 7)
        self.assertIsNone(config.upstream_read_timeout)

    def test_explicit_connect_and_read_timeouts_are_independent(self) -> None:
        path = Path(tempfile.mkdtemp()) / "natbridge.conf"
        path.write_text(
            "[auth]\n"
            "cookie_name = cookie\n"
            "login_path = /login\n"
            "static_prefix = /static/\n"
            "server_version = test\n"
            "upstream_timeout = 7\n"
            "upstream_connect_timeout = 2.5\n"
            "upstream_read_timeout = 1.25\n",
            encoding="utf-8",
        )
        config = load_auth_config(path)
        self.assertEqual(config.connect_timeout, 2.5)
        self.assertEqual(config.upstream_read_timeout, 1.25)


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

    def test_dynamic_rule_lifecycle_tracks_only_direct_mappings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            proc = root / "ip_forward"
            config = root / "etc" / "sysctl.d" / "99-natbridge-ip-forward.conf"
            state = root / "var" / "lib" / "natbridge" / "ip-forwarding.json"
            proc.write_text("0\n")

            def fake_run(argv, **kwargs):
                if argv[:2] == ["/usr/sbin/sysctl", "-w"]:
                    proc.write_text(argv[2].rsplit("=", 1)[1] + "\n")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                patch("natbridge.system.IPV4_FORWARDING_PATH", proc),
                patch("natbridge.system.IPV4_FORWARDING_CONFIG_PATH", config),
                patch("natbridge.system.IPV4_FORWARDING_STATE_PATH", state),
                patch("natbridge.system.run", side_effect=fake_run),
            ):
                # no pw:n -> pw:n -> add pw:y -> delete pw:n -> pw:n -> no rules
                documents = (
                    parse_text("\n"),
                    parse_text("1.1.1.1:20000 -> 10.0.0.10:80 protocol:tcp pw:n\n"),
                    parse_text(
                        "1.1.1.1:20000 -> 10.0.0.10:80 protocol:tcp pw:n\n"
                        "1.1.1.1:20001 -> 10.0.0.11:80 protocol:tcp pw:y\n"
                    ),
                    parse_text("1.1.1.1:20001 -> 10.0.0.11:80 protocol:tcp pw:y\n"),
                    parse_text("1.1.1.1:20002 -> 10.0.0.12:80 protocol:tcp pw:n\n"),
                    parse_text("\n"),
                )
                for document, expected in zip(documents, ("0", "1", "1", "0", "1", "0")):
                    required = _forwarding_required(document)
                    sync_ipv4_forwarding(required=required)
                    self.assertEqual(proc.read_text().strip(), expected)
                    self.assertEqual(config.exists(), required)
                self.assertFalse(state.exists())

    def test_preexisting_forwarding_is_never_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            proc = root / "ip_forward"
            config = root / "etc" / "sysctl.d" / "99-natbridge-ip-forward.conf"
            state = root / "var" / "lib" / "natbridge" / "ip-forwarding.json"
            proc.write_text("1\n")
            calls: list[list[str]] = []

            def fake_run(argv, **kwargs):
                calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                patch("natbridge.system.IPV4_FORWARDING_PATH", proc),
                patch("natbridge.system.IPV4_FORWARDING_CONFIG_PATH", config),
                patch("natbridge.system.IPV4_FORWARDING_STATE_PATH", state),
                patch("natbridge.system.run", side_effect=fake_run),
            ):
                sync_ipv4_forwarding(required=True)
                sync_ipv4_forwarding(required=False)
            self.assertEqual(proc.read_text().strip(), "1")
            self.assertEqual(calls, [])
            self.assertFalse(config.exists())

    def test_existing_other_sysctl_file_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            proc = root / "ip_forward"
            config = root / "etc" / "sysctl.d" / "99-natbridge-ip-forward.conf"
            state = root / "var" / "lib" / "natbridge" / "ip-forwarding.json"
            proc.write_text("0\n")
            config.parent.mkdir(parents=True)
            config.write_text("# managed by another program\nnet.ipv4.ip_forward = 0\n")

            def fake_run(argv, **kwargs):
                proc.write_text(argv[2].rsplit("=", 1)[1] + "\n")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (
                patch("natbridge.system.IPV4_FORWARDING_PATH", proc),
                patch("natbridge.system.IPV4_FORWARDING_CONFIG_PATH", config),
                patch("natbridge.system.IPV4_FORWARDING_STATE_PATH", state),
                patch("natbridge.system.run", side_effect=fake_run),
            ):
                sync_ipv4_forwarding(required=True)
                sync_ipv4_forwarding(required=False)
            self.assertEqual(proc.read_text().strip(), "0")
            self.assertTrue(config.exists())
            self.assertIn("managed by another program", config.read_text())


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

    def test_all_interfaces_generates_one_dnat_per_local_address(self) -> None:
        addresses = {LAN.address: LAN, SECOND.address: SECOND}
        document = parse_text(
            "*:20000 -> 192.168.1.100:80 protocol:tcp pw:n\n"
        )
        generated = generate_nft(document, {"ens18": 0x4E00, "ens19": 0x4E01}, addresses)
        self.assertEqual(generated.count("dnat to 192.168.1.100:80"), 2)
        self.assertIn("ip daddr 192.168.1.99 tcp dport 20000", generated)
        self.assertIn("ip daddr 10.20.30.40 tcp dport 20000", generated)
        self.assertNotIn("ip daddr 0.0.0.0", generated)

    def test_multi_interface_same_port_has_distinct_marks(self) -> None:
        addresses = {LAN.address: LAN, SECOND.address: SECOND}
        document = parse_text(
            "192.168.1.99:20000 -> 10.0.0.100:80 protocol:tcp pw:n\n"
            "10.20.30.40:20000 -> 192.168.1.100:80 protocol:tcp pw:n\n"
        )
        with patch("natbridge.validate.ipv4_interfaces", return_value=addresses):
            self.assertTrue(validate_document(document).ok)
        generated = generate_nft(document, {"ens18": 0x4E00, "ens19": 0x4E01}, addresses)
        self.assertIn("ip daddr 192.168.1.99 tcp dport 20000 ct mark set 0x4e00", generated)
        self.assertIn("ip daddr 10.20.30.40 tcp dport 20000 ct mark set 0x4e01", generated)

    def test_generated_nft_passes_nft_check(self) -> None:
        document = parse_text(
            "*:20000 -> 192.168.1.100:80 protocol:tcp pw:n\n"
        )
        addresses = {LAN.address: LAN, SECOND.address: SECOND}
        generated = generate_nft(document, {"ens18": 0x4E00, "ens19": 0x4E01}, addresses)
        path = Path(tempfile.mkdtemp()) / "candidate.nft"
        path.write_text(generated)
        try:
            from natbridge.nft import check_nft

            check_nft(path)
        finally:
            path.unlink(missing_ok=True)
            path.parent.rmdir()


class InterfaceDiscoveryTests(unittest.TestCase):
    def test_discovers_only_up_non_loopback_usable_addresses(self) -> None:
        payload = [
            {"ifname": "lo", "flags": ["LOOPBACK", "UP"], "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
            {"ifname": "down0", "flags": [], "addr_info": [{"family": "inet", "local": "10.0.0.2", "prefixlen": 24}]},
            {"ifname": "ens18", "flags": ["UP"], "addr_info": [
                {"family": "inet", "local": "192.168.1.99", "prefixlen": 24},
                {"family": "inet", "local": "169.254.1.2", "prefixlen": 16},
            ]},
        ]
        result = subprocess.CompletedProcess([], 0, stdout=json.dumps(payload), stderr="")
        with patch("natbridge.system.run", return_value=result):
            addresses = ipv4_interfaces()
        self.assertEqual(set(addresses), {"192.168.1.99"})

    def test_auth_gateway_expands_all_interfaces_to_concrete_listeners(self) -> None:
        addresses = {LAN.address: LAN, SECOND.address: SECOND}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "active.conf"
            path.write_text("*:20000 -> 192.168.1.100:80 protocol:tcp pw:y\n")
            with patch("natbridge.auth.config.ipv4_interfaces", return_value=addresses):
                configs = load_gateway_configs(path)
        self.assertEqual(
            [(config.listen_address, config.listen_port) for config in configs],
            [("10.20.30.40", 20000), ("192.168.1.99", 20000)],
        )


class RoutingTests(unittest.TestCase):
    def test_plan_contains_all_entry_interfaces(self) -> None:
        addresses = {LAN.address: LAN, SECOND.address: SECOND}
        document = parse_text(
            "192.168.1.99:20000 -> 10.0.0.100:80 protocol:tcp pw:n\n"
            "10.20.30.40:20000 -> 192.168.1.100:80 protocol:tcp pw:n\n"
        )

        def fake_run(argv, **kwargs):
            if argv[3:6] == ["route", "show", "default"]:
                interface = argv[-1]
                gateway = "192.168.1.1" if interface == "ens18" else "10.20.30.1"
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([{"gateway": gateway}]), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")

        with patch("natbridge.routing.run", side_effect=fake_run):
            plan = build_plan(document, addresses)
        self.assertEqual([entry.interface for entry in plan], ["ens18", "ens19"])

    def test_apply_plan_copies_main_networks_and_preserves_onlink_gateway(self) -> None:
        calls: list[list[str]] = []
        main_routes = [
            {"dst": "192.168.1.0/24", "dev": "ens18", "scope": "link", "prefsrc": "192.168.1.99"},
            {"dst": "10.20.30.0/24", "dev": "ens19", "scope": "link", "prefsrc": "10.20.30.40"},
            {"dst": "default", "gateway": "192.168.1.1", "dev": "ens18", "flags": ["onlink"]},
        ]

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv[1:3] == ["rule", "del"]:
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "main"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(main_routes), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "all"]:
                return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "20100"]:
                return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        plan = [RouteEntry("ens18", 0x4E00, 20100, 12000, "192.168.1.1", True)]
        with patch("natbridge.routing.run", side_effect=fake_run):
            apply_plan(plan)
        self.assertIn(
            [
                "/usr/sbin/ip", "route", "add", "10.20.30.0/24", "dev", "ens19",
                "src", "10.20.30.40", "scope", "link", "table", "20100",
                "proto", str(ROUTING_PROTOCOL),
            ],
            calls,
        )
        self.assertIn(
            [
                "/usr/sbin/ip", "route", "add", "default", "via", "192.168.1.1",
                "onlink", "dev", "ens18", "table", "20100", "proto", str(ROUTING_PROTOCOL),
            ],
            calls,
        )

    def test_cleanup_deletes_owned_objects_without_flushing_reserved_table(self) -> None:
        calls: list[list[str]] = []
        routes = [
            {
                "dst": "10.20.30.0/24",
                "dev": "ens19",
                "table": "20100",
                "protocol": str(ROUTING_PROTOCOL),
                "scope": "link",
            },
            {
                "dst": "198.51.100.0/24",
                "dev": "ens18",
                "table": "20100",
                "protocol": "static",
                "scope": "link",
            },
        ]
        rules = [
            {
                "priority": 12000,
                "fwmark": "0x4e00",
                "table": "20100",
                "protocol": str(ROUTING_PROTOCOL),
            }
        ]

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv[1:4] == ["-j", "rule", "show"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rules), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "all"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(routes), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with patch("natbridge.routing.run", side_effect=fake_run):
            cleanup_owned(
                legacy_plan=[RouteEntry("ens19", 0x4E00, 20100, 12000, None)],
                owned_routes=[routes[0]],
            )

        self.assertFalse(any(call[1:4] == ["route", "flush", "table"] for call in calls))
        self.assertIn(
            [
                "/usr/sbin/ip", "route", "del", "10.20.30.0/24", "dev", "ens19",
                "scope", "link", "table", "20100", "proto", str(ROUTING_PROTOCOL),
            ],
            calls,
        )
        self.assertNotIn(
            [
                "/usr/sbin/ip", "route", "del", "198.51.100.0/24", "dev", "ens18",
                "scope", "link", "table", "20100", "proto", "static",
            ],
            calls,
        )
        self.assertIn(
            [
                "/usr/sbin/ip", "rule", "del", "pref", "12000", "fwmark",
                "0x4e00/0xffffffff", "lookup", "20100", "protocol", str(ROUTING_PROTOCOL),
            ],
            calls,
        )

    def test_apply_plan_preserves_third_party_route_in_shared_table(self) -> None:
        calls: list[list[str]] = []
        third_party = {
            "dst": "198.51.100.0/24",
            "dev": "ens18",
            "table": "20100",
            "protocol": "static",
            "scope": "link",
        }
        main_routes = [
            {"dst": "192.168.1.0/24", "dev": "ens18", "scope": "link", "prefsrc": "192.168.1.99"},
            {"dst": "default", "gateway": "192.168.1.1", "dev": "ens18", "flags": ["onlink"]},
        ]

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv[1:4] == ["-j", "rule", "show"]:
                return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "main"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(main_routes), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "all"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([third_party]), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "20100"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([third_party]), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with patch("natbridge.routing.run", side_effect=fake_run):
            apply_plan([RouteEntry("ens18", 0x4E00, 20100, 12000, "192.168.1.1", True)])

        self.assertFalse(any(call[1:3] == ["route", "replace"] for call in calls))
        self.assertTrue(any(call[1:3] == ["route", "add"] for call in calls))

    def test_apply_plan_rejects_conflicting_third_party_destination(self) -> None:
        calls: list[list[str]] = []
        third_party_default = {
            "dst": "default",
            "dev": "ens18",
            "gateway": "192.168.1.254",
            "table": "20100",
            "protocol": "static",
            "flags": ["onlink"],
        }

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv[1:4] == ["-j", "rule", "show"]:
                return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "main"]:
                main = [{"dst": "default", "gateway": "192.168.1.1", "dev": "ens18", "flags": ["onlink"]}]
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(main), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "all"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([third_party_default]), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "20100"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([third_party_default]), stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with patch("natbridge.routing.run", side_effect=fake_run):
            with self.assertRaisesRegex(CommandError, "policy route conflict"):
                apply_plan([RouteEntry("ens18", 0x4E00, 20100, 12000, "192.168.1.1", True)])

        self.assertFalse(any(call[1:3] == ["route", "replace"] for call in calls))
        self.assertFalse(any(call[1:3] == ["route", "add"] for call in calls))

    def test_legacy_cleanup_matches_kernel_default_scope(self) -> None:
        calls: list[list[str]] = []
        legacy_plan = [RouteEntry("NoFRP0", 0x4E00, 20100, 12000, None)]
        legacy_default = {
            "dst": "default",
            "dev": "NoFRP0",
            "table": "20100",
            "scope": "link",
            "flags": [],
        }
        third_party = {
            "dst": "198.51.100.0/24",
            "dev": "eth0",
            "table": "20100",
            "protocol": "static",
            "scope": "link",
            "flags": [],
        }

        def fake_run(argv, **kwargs):
            calls.append(argv)
            if argv[1:4] == ["-j", "rule", "show"]:
                rules = [{"priority": 12000, "fwmark": "0x4e00", "table": "20100"}]
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rules), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "all"]:
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps([legacy_default, third_party]), stderr="")
            if argv[1:7] == ["-j", "-4", "route", "show", "table", "main"]:
                return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with patch("natbridge.routing.run", side_effect=fake_run):
            cleanup_owned(legacy_plan=legacy_plan, owned_routes=None)

        self.assertIn(
            [
                "/usr/sbin/ip", "route", "del", "default", "dev", "NoFRP0", "scope", "link",
                "table", "20100",
            ],
            calls,
        )
        self.assertFalse(any("198.51.100.0/24" in call for call in calls))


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
                    self.assertEqual(lock_path.stat().st_mode & 0o777, 0o600)
                    with self.assertRaises(TimeoutError):
                        with locked(exclusive=True, timeout=0.01):
                            pass

    def test_global_lock_is_not_inside_runtime_directory(self) -> None:
        self.assertEqual(LOCK_PATH, Path("/run/lock/natbridge.lock"))
        self.assertNotEqual(LOCK_PATH.parent, RUN_DIR)

    def test_separate_processes_never_enter_transaction_region_together(self) -> None:
        context = multiprocessing.get_context("fork")
        with tempfile.TemporaryDirectory() as temporary:
            lock_path = Path(temporary) / "natbridge.lock"
            started = context.Event()
            active = context.Value("i", 0)
            maximum = context.Value("i", 0)
            entered = context.Queue()
            processes = [
                context.Process(
                    target=_lock_transaction_worker,
                    args=(str(lock_path), started, active, maximum, entered),
                )
                for _ in range(2)
            ]
            for process in processes:
                process.start()
            started.set()
            for process in processes:
                process.join(5)

            self.assertTrue(all(process.exitcode == 0 for process in processes))
            self.assertEqual([entered.get(timeout=1) for _ in processes], [True, True])
            self.assertEqual(maximum.value, 1)


def _lock_transaction_worker(
    lock_path: str,
    started: multiprocessing.synchronize.Event,
    active: multiprocessing.sharedctypes.Synchronized,
    maximum: multiprocessing.sharedctypes.Synchronized,
    entered: multiprocessing.queues.Queue,
) -> None:
    import natbridge.io as io

    io.LOCK_PATH = Path(lock_path)
    started.wait(2)
    with io.locked(exclusive=True, timeout=2):
        with active.get_lock():
            active.value += 1
            maximum.value = max(maximum.value, active.value)
        entered.put(True)
        time.sleep(0.2)
        with active.get_lock():
            active.value -= 1


if __name__ == "__main__":
    unittest.main()
