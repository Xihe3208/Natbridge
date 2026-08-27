from __future__ import annotations

from dataclasses import dataclass, field

from .model import Rule
from .parser import Document
from .system import InterfaceAddress, ipv4_interfaces, validate_ip_text


@dataclass(slots=True)
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    interfaces: dict[str, InterfaceAddress] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors


def validate_document(document: Document, *, require_interfaces: bool = True) -> ValidationReport:
    report = ValidationReport()
    try:
        report.interfaces = ipv4_interfaces()
    except Exception as error:
        report.errors.append(f"cannot inspect local interfaces: {error}")
        return report

    seen: dict[tuple[str, str, int], Rule] = {}
    for rule in document.rules:
        prefix = f"line {rule.line_number}: " if rule.line_number else ""
        problem = validate_ip_text(rule.public_ip, public=True)
        if problem:
            report.errors.append(f"{prefix}public IP {rule.public_ip}: {problem}")
        problem = validate_ip_text(rule.target_ip, public=False)
        if problem:
            report.errors.append(f"{prefix}target IP {rule.target_ip}: {problem}")
        if not 1 <= rule.public_port <= 65535:
            report.errors.append(f"{prefix}public port must be 1-65535")
        if not 1 <= rule.target_port <= 65535:
            report.errors.append(f"{prefix}target port must be 1-65535")
        if rule.protocol not in {"tcp", "udp"}:
            report.errors.append(f"{prefix}protocol must be tcp or udp")
        if rule.protocol == "udp" and rule.password:
            report.errors.append(f"{prefix}UDP cannot use the HTTP password gateway")
        if rule.protocol == "tcp" and rule.password:
            report.warnings.append(
                f"{prefix}{rule.key_text}: pw:y is valid only when the target speaks HTTP"
            )
        previous = seen.get(rule.key)
        if previous:
            report.errors.append(
                f"{prefix}conflict with line {previous.line_number}: {rule.key_text}"
            )
        else:
            seen[rule.key] = rule
        interface = report.interfaces.get(rule.public_ip)
        if require_interfaces and interface is None:
            report.errors.append(
                f"{prefix}public IP {rule.public_ip} is not assigned to a local interface"
            )
        elif require_interfaces and not interface.up:
            report.errors.append(
                f"{prefix}interface {interface.interface} for {rule.public_ip} is down"
            )
    return report
