from __future__ import annotations

import json
from pathlib import Path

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
        "# Generated from /etc/nat-forward/rules.conf. Do not edit.",
        f"destroy table ip {NFT_TABLE}",
        f"table ip {NFT_TABLE} {{",
        f"    comment {_quoted('nat-forward:' + document.digest)}",
        "    chain restore_mark {",
        "        type filter hook prerouting priority mangle; policy accept;",
    ]
    if owned_marks:
        mark_set = ", ".join(hex(mark) for mark in owned_marks)
        lines.append(f"        ct mark {{ {mark_set} }} meta mark set ct mark")
    lines.extend(
        [
            "    }",
            "    chain prerouting {",
            "        type nat hook prerouting priority dstnat - 10; policy accept;",
        ]
    )
    for rule in document.rules:
        if rule.password:
            continue
        interface = ip_interfaces[rule.public_ip].interface
        mark = interface_marks[interface]
        lines.append(
            "        "
            f"ip daddr {rule.public_ip} {rule.protocol} dport {rule.public_port} "
            f"ct mark set {hex(mark)} dnat to {rule.target_ip}:{rule.target_port} "
            f"comment {_quoted('nat-forward:' + rule.rule_id)}"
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
        lines.append(f"        ct mark {{ {mark_set} }} masquerade")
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
    result = run(["/usr/sbin/nft", "-j", "list", "table", "ip", NFT_TABLE], check=False)
    if result.returncode:
        return None
    try:
        objects = json.loads(result.stdout).get("nftables", [])
    except json.JSONDecodeError:
        return None
    prefix = "nat-forward:"
    for item in objects:
        table = item.get("table")
        if table and table.get("name") == NFT_TABLE:
            comment = table.get("comment", "")
            if comment.startswith(prefix):
                return comment.removeprefix(prefix)
    return None
