from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .model import expand_rule
from .parser import Document
from .paths import NFT_TABLE
from .ownership import OwnershipError, load_owner_id, validate_owner_id
from .system import CommandError, run


def _quoted(value: str) -> str:
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


DEFAULT_OWNER_ID = "0" * 32
TABLE_OWNER_PREFIX = "natbridge-owner:"
_TABLE_COMMENT_RE = re.compile(
    rf"\A{re.escape(TABLE_OWNER_PREFIX)}([0-9a-f]{{32}}):([0-9a-f]{{64}})\Z"
)


def _table_comment(owner_id: str, digest: str) -> str:
    return f"{TABLE_OWNER_PREFIX}{validate_owner_id(owner_id)}:{digest}"


def _owner_and_digest(comment: object) -> tuple[str, str] | None:
    if not isinstance(comment, str):
        return None
    match = _TABLE_COMMENT_RE.fullmatch(comment)
    return (match.group(1), match.group(2)) if match else None


def _actual_table(objects: list[dict[str, Any]]) -> dict[str, Any] | None:
    for item in objects:
        table = item.get("table")
        if table and table.get("family") == "ip" and table.get("name") == NFT_TABLE:
            return table
    return None


def actual_owner_id() -> str | None:
    objects = _actual_objects()
    if objects is None:
        return None
    owner = _owner_and_digest((_actual_table(objects) or {}).get("comment"))
    return owner[0] if owner else None


def _assert_table_available(owner_id: str) -> None:
    objects = _actual_objects()
    if objects is None:
        return
    table = _actual_table(objects)
    if table is None:
        return
    actual = _owner_and_digest(table.get("comment"))
    if actual is None or actual[0] != validate_owner_id(owner_id):
        raise OwnershipError(
            f"nftables table ip {NFT_TABLE} exists but is not owned by this NATBridge installation"
        )


def _path_owner_id(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise CommandError(f"cannot read nftables candidate {path}: {error}") from error
    match = re.search(r'comment\s+"([^"]+)"', text)
    owner = _owner_and_digest(match.group(1) if match else None)
    return owner[0] if owner else None


def generate_nft(
    document: Document,
    interface_marks: dict[str, int],
    ip_interfaces: dict[str, object],
    owner_id: str = DEFAULT_OWNER_ID,
    label_bit: int | None = None,
) -> str:
    owner_id = validate_owner_id(owner_id)
    if label_bit is None:
        label_bit = 0
    if not 0 <= label_bit < 128:
        raise OwnershipError(f"invalid conntrack label bit {label_bit}")
    # nft's numeric ct-label syntax takes the bit index (0..127), while
    # conntrack-tools resolves the installation-local name to that bit.
    label = str(label_bit)
    owned_marks = sorted(set(interface_marks.values()))
    lines = [
        "#!/usr/sbin/nft -f",
        "",
        "# Generated from /etc/natbridge/rules.conf. Do not edit.",
        f"destroy table ip {NFT_TABLE}",
        f"table ip {NFT_TABLE} {{",
        f"    comment {_quoted(_table_comment(owner_id, document.digest))}",
        "    chain restore_mark {",
        "        type filter hook prerouting priority mangle; policy accept;",
    ]
    if owned_marks:
        mark_set = ", ".join(hex(mark) for mark in owned_marks)
        lines.append(
            f"        ct direction reply ct label {label} ct mark {{ {mark_set} }} meta mark set ct mark "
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
                f"ct mark set {hex(mark)} ct label set {label} dnat to {rule.target_ip}:{rule.target_port} "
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
            f"        ct label {label} ct mark {{ {mark_set} }} masquerade "
            f"comment {_quoted('natbridge:masquerade')}"
        )
    lines.extend(["    }", "}", ""])
    return "\n".join(lines)


def check_nft(path: Path) -> None:
    run(["/usr/sbin/nft", "-c", "-f", str(path)])


def apply_nft(path: Path) -> None:
    owner_id = load_owner_id()
    candidate_owner = _path_owner_id(path)
    if candidate_owner != owner_id:
        raise OwnershipError(
            f"nftables candidate {path} does not carry this NATBridge installation identity"
        )
    objects = _actual_objects()
    if objects is not None and _actual_table(objects) is not None:
        _assert_table_available(owner_id)
    run(["/usr/sbin/nft", "-f", str(path)])


def remove_managed_table() -> None:
    try:
        owner_id = load_owner_id()
    except OwnershipError:
        # Without the installation identity, deleting by table name would be
        # unsafe. Leave the table untouched for an administrator to inspect.
        return
    objects = _actual_objects()
    if objects is None or _actual_table(objects) is None:
        return
    _assert_table_available(owner_id)
    result = run(["/usr/sbin/nft", "delete", "table", "ip", NFT_TABLE], check=False)
    if result.returncode and "No such file" not in result.stderr:
        raise CommandError(result.stderr.strip())


def actual_digest(owner_id: str | None = None) -> str | None:
    objects = _actual_objects()
    if objects is None:
        return None
    for item in objects:
        table = item.get("table")
        if table and table.get("family") == "ip" and table.get("name") == NFT_TABLE:
            owner = _owner_and_digest(table.get("comment"))
            if owner and (owner_id is None or owner[0] == validate_owner_id(owner_id)):
                return owner[1]
    return None


def _actual_objects() -> list[dict[str, Any]] | None:
    result = run(["/usr/sbin/nft", "-j", "list", "table", "ip", NFT_TABLE], check=False)
    if result.returncode:
        detail = f"{result.stderr}\n{result.stdout}".lower()
        if "no such file" in detail:
            return None
        raise CommandError(
            result.stderr.strip() or result.stdout.strip() or "cannot inspect NATBridge nftables table"
        )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise CommandError("cannot parse NATBridge nftables table inspection") from error
    if not isinstance(payload, dict):
        raise CommandError("invalid NATBridge nftables table inspection")
    objects = payload.get("nftables", [])
    if not isinstance(objects, list):
        raise CommandError("invalid NATBridge nftables table inspection")
    return objects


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


def runtime_rule_errors(
    document: Document,
    interface_marks: dict[str, int],
    ip_interfaces: dict[str, object],
    owner_id: str = DEFAULT_OWNER_ID,
) -> list[str]:
    owner_id = validate_owner_id(owner_id)
    objects = _actual_objects()
    if objects is None:
        return [f"managed nftables table ip {NFT_TABLE} is missing"]
    errors: list[str] = []
    if actual_owner_id() != owner_id:
        errors.append("nftables table ownership marker is missing or belongs to another installation")
    if actual_digest(owner_id) != document.digest:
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
