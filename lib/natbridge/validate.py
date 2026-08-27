from __future__ import annotations

from dataclasses import dataclass, field

from .model import ALL_INTERFACES, Rule, expand_rule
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

    seen: list[Rule] = []
    for rule in document.rules:
        prefix = f"line {rule.line_number}: " if rule.line_number else ""
        if rule.public_ip != ALL_INTERFACES:
            problem = validate_ip_text(rule.public_ip, public=True)
            if problem:
                report.errors.append(f"{prefix}entry IP {rule.public_ip}: {problem}")
        elif require_interfaces and not report.interfaces:
            report.errors.append(
                f"{prefix}no usable local interface/IP is currently available"
            )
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
        previous = next(
            (
                old
                for old in seen
                if old.protocol == rule.protocol
                and old.public_port == rule.public_port
                and (
                    old.public_ip == rule.public_ip
                    or old.public_ip == ALL_INTERFACES
                    or rule.public_ip == ALL_INTERFACES
                )
            ),
            None,
        )
        if previous:
            report.errors.append(
                f"{prefix}conflict with line {previous.line_number}: {rule.key_text}"
            )
        else:
            seen.append(rule)
        if rule.public_ip != ALL_INTERFACES:
            interface = report.interfaces.get(rule.public_ip)
            if require_interfaces and interface is None:
                report.errors.append(
                    f"{prefix}entry IP {rule.public_ip} is not assigned to a usable local interface"
                )
            elif require_interfaces and not interface.up:
                report.errors.append(
                    f"{prefix}interface {interface.interface} for {rule.public_ip} is down"
                )
        elif require_interfaces:
            # Validate the wildcard against the same concrete rule set used by
            # routing, nftables, and the authentication gateway.
            for expanded in expand_rule(rule, report.interfaces):
                if expanded.public_ip not in report.interfaces:
                    report.errors.append(
                        f"{prefix}entry IP {expanded.public_ip} is not assigned to a usable local interface"
                    )
    return report
