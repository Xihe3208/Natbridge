from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .model import expand_rule
from .parser import Document
from .paths import NFT_TABLE
from .system import CommandError, run


def _quoted(value: str) -> str:
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def generate_nft(document: Document, interface_marks: dict[str, int], ip_interfaces: dict[str, object]) -> str:
    owned_marks = sorted(set(interface_marks.values()))
    lines = [
        "#!/usr/sbin/nft -f",
        "",
        "# Generated from /etc/natbridge/rules.conf. Do not edit.",
        f"destroy table ip {NFT_TABLE}",
        f"table ip {NFT_TABLE} {{",
        f"    comment {_quoted('natbridge:' + document.digest)}",
        "    chain restore_mark {",
        "        type filter hook prerouting priority mangle; policy accept;",
    ]
    if owned_marks:
        mark_set = ", ".join(hex(mark) for mark in owned_marks)
        lines.append(
            f"        ct direction reply ct mark {{ {mark_set} }} meta mark set ct mark "
            f"comment {_quoted('natbridge:restore-mark')}"
        )
    lines.extend(
        [
            "    }",
            "    chain prerouting {",
            "        type nat hook prerouting priority dstnat - 10; policy accept;",
        ]
    )
    for configured in document.rules:
        for rule in expand_rule(configured, ip_interfaces):
            if rule.password:
                continue
            interface = ip_interfaces[rule.public_ip].interface
            mark = interface_marks[interface]
            lines.append(
                "        "
                f"ip daddr {rule.public_ip} {rule.protocol} dport {rule.public_port} "
                f"ct mark set {hex(mark)} dnat to {rule.target_ip}:{rule.target_port} "
                f"comment {_quoted('natbridge:' + rule.rule_id)}"
            )
    lines.extend(
        [
            "    }",
            "    chain postrouting {",
            "        type nat hook postrouting priority srcnat + 10; policy accept;",
        ]
    )
    if owned_marks:
        mark_set = ", ".join(hex(mark) for mark in owned_marks)
        lines.append(
            f"        ct mark {{ {mark_set} }} masquerade "
            f"comment {_quoted('natbridge:masquerade')}"
        )
    lines.extend(["    }", "}", ""])
    return "\n".join(lines)


def check_nft(path: Path) -> None:
    run(["/usr/sbin/nft", "-c", "-f", str(path)])


def apply_nft(path: Path) -> None:
    run(["/usr/sbin/nft", "-f", str(path)])


def remove_managed_table() -> None:
    result = run(["/usr/sbin/nft", "delete", "table", "ip", NFT_TABLE], check=False)
    if result.returncode and "No such file" not in result.stderr:
        raise CommandError(result.stderr.strip())


def actual_digest() -> str | None:
    objects = _actual_objects()
    if objects is None:
        return None
    prefix = "natbridge:"
    for item in objects:
        table = item.get("table")
        if table and table.get("name") == NFT_TABLE:
            comment = table.get("comment", "")
            if comment.startswith(prefix):
                return comment.removeprefix(prefix)
    return None


def _actual_objects() -> list[dict[str, Any]] | None:
    result = run(["/usr/sbin/nft", "-j", "list", "table", "ip", NFT_TABLE], check=False)
    if result.returncode:
        return None
    try:
        return json.loads(result.stdout).get("nftables", [])
    except json.JSONDecodeError:
        return None


def _match_value(expressions: list[dict[str, Any]], protocol: str, field: str) -> Any:
    for expression in expressions:
        match = expression.get("match", {})
        left = match.get("left", {})
        payload = left.get("payload", {})
        if payload.get("protocol") == protocol and payload.get("field") == field:
            return match.get("right")
    return None


def _ct_mark_value(expressions: list[dict[str, Any]]) -> Any:
    for expression in expressions:
        mangle = expression.get("mangle", {})
        key = mangle.get("key", {})
        if key.get("ct key") == "mark" or key.get("ct", {}).get("key") == "mark":
            return mangle.get("value")
    return None


def runtime_rule_errors(document: Document, interface_marks: dict[str, int], ip_interfaces: dict[str, object]) -> list[str]:
    objects = _actual_objects()
    if objects is None:
        return [f"managed nftables table ip {NFT_TABLE} is missing"]
    errors: list[str] = []
    if actual_digest() != document.digest:
        errors.append("managed nftables table configuration digest differs")

    chains = {
        item["chain"].get("name")
        for item in objects
        if "chain" in item and item["chain"].get("table") == NFT_TABLE
    }
    required_chains = {"restore_mark", "prerouting", "postrouting"}
    if chains != required_chains:
        errors.append(f"managed nftables chains differ: expected {sorted(required_chains)}, got {sorted(chains)}")

    actual_rules = [
        item["rule"]
        for item in objects
        if "rule" in item and item["rule"].get("table") == NFT_TABLE
    ]
    direct_actual = [rule for rule in actual_rules if rule.get("chain") == "prerouting"]
    expected_direct = [
        rule
        for configured in document.rules
        for rule in expand_rule(configured, ip_interfaces)
        if not rule.password
    ]
    if len(direct_actual) != len(expected_direct):
        errors.append(
            f"managed DNAT rule count differs: expected {len(expected_direct)}, got {len(direct_actual)}"
        )
    by_comment = {rule.get("comment"): rule for rule in direct_actual}
    for expected in expected_direct:
        comment = f"natbridge:{expected.rule_id}"
        actual = by_comment.get(comment)
        if actual is None:
            errors.append(f"managed DNAT rule missing: {expected.key_text}")
            continue
        expressions = actual.get("expr", [])
        interface = ip_interfaces.get(expected.public_ip)
        expected_mark = interface_marks.get(interface.interface) if interface else None
        dnat = next((item.get("dnat") for item in expressions if "dnat" in item), None)
        signature = (
            _match_value(expressions, "ip", "daddr"),
            _match_value(expressions, expected.protocol, "dport"),
            _ct_mark_value(expressions),
            dnat.get("addr") if dnat else None,
            dnat.get("port") if dnat else None,
        )
        expected_signature = (
            expected.public_ip,
            expected.public_port,
            expected_mark,
            expected.target_ip,
            expected.target_port,
        )
        if signature != expected_signature:
            errors.append(f"managed DNAT rule content differs: {expected.key_text}")

    required_support_comments = (
        {"natbridge:restore-mark", "natbridge:masquerade"} if expected_direct else set()
    )
    actual_support_comments = {
        rule.get("comment")
        for rule in actual_rules
        if rule.get("chain") in {"restore_mark", "postrouting"}
    }
    if actual_support_comments != required_support_comments:
        errors.append("managed mark/masquerade support rules differ")
    return errors
