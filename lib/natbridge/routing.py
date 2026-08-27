from __future__ import annotations

from dataclasses import asdict, dataclass
import json

from .parser import Document
from .paths import MARK_BASE, MAX_INTERFACES, ROUTE_TABLE_BASE, RULE_PRIORITY_BASE
from .system import InterfaceAddress, run


@dataclass(frozen=True, slots=True)
class RouteEntry:
    interface: str
    mark: int
    table: int
    priority: int
    gateway: str | None


def build_plan(document: Document, addresses: dict[str, InterfaceAddress]) -> list[RouteEntry]:
    interfaces = sorted(
        {
            addresses[rule.public_ip].interface
            for rule in document.rules
            if not rule.password
        }
    )
    if len(interfaces) > MAX_INTERFACES:
        raise ValueError(f"at most {MAX_INTERFACES} forwarding interfaces are supported")
    plan: list[RouteEntry] = []
    for index, interface in enumerate(interfaces):
        routes = run(
            ["/usr/sbin/ip", "-j", "-4", "route", "show", "default", "dev", interface],
            check=False,
        )
        gateway = None
        if routes.returncode == 0 and routes.stdout.strip():
            parsed = json.loads(routes.stdout)
            if parsed:
                gateway = parsed[0].get("gateway")
        plan.append(
            RouteEntry(
                interface=interface,
                mark=MARK_BASE + index,
                table=ROUTE_TABLE_BASE + index,
                priority=RULE_PRIORITY_BASE + index,
                gateway=gateway,
            )
        )
    _prevalidate_reserved_slots()
    return plan


def _prevalidate_reserved_slots() -> None:
    result = run(["/usr/sbin/ip", "-j", "rule", "show"])
    rules = json.loads(result.stdout)
    for rule in rules:
        priority = rule.get("priority")
        if not isinstance(priority, int) or not RULE_PRIORITY_BASE <= priority < RULE_PRIORITY_BASE + MAX_INTERFACES:
            continue
        index = priority - RULE_PRIORITY_BASE
        expected_table = str(ROUTE_TABLE_BASE + index)
        expected_mark = hex(MARK_BASE + index)
        if str(rule.get("table")) != expected_table or rule.get("fwmark") != expected_mark:
            raise ValueError(f"policy rule priority {priority} is already used by another owner")


def marks(plan: list[RouteEntry]) -> dict[str, int]:
    return {entry.interface: entry.mark for entry in plan}


def cleanup_owned() -> None:
    for index in range(MAX_INTERFACES):
        priority = RULE_PRIORITY_BASE + index
        table = ROUTE_TABLE_BASE + index
        mark = MARK_BASE + index
        while run(
            [
                "/usr/sbin/ip",
                "rule",
                "del",
                "pref",
                str(priority),
                "fwmark",
                f"{hex(mark)}/0xffffffff",
                "lookup",
                str(table),
            ],
            check=False,
        ).returncode == 0:
            pass
        run(
            ["/usr/sbin/ip", "route", "flush", "table", str(table)],
            check=False,
        )


def apply_plan(plan: list[RouteEntry]) -> None:
    cleanup_owned()
    try:
        for entry in plan:
            command = ["/usr/sbin/ip", "route", "replace", "default"]
            if entry.gateway:
                command.extend(["via", entry.gateway])
            command.extend(["dev", entry.interface, "table", str(entry.table)])
            run(command)
            run(
                [
                    "/usr/sbin/ip",
                    "rule",
                    "add",
                    "pref",
                    str(entry.priority),
                    "fwmark",
                    f"{hex(entry.mark)}/0xffffffff",
                    "lookup",
                    str(entry.table),
                ]
            )
    except Exception:
        cleanup_owned()
        raise


def verify_plan(plan: list[RouteEntry]) -> list[str]:
    errors: list[str] = []
    rules = json.loads(run(["/usr/sbin/ip", "-j", "rule", "show"]).stdout)
    routes = json.loads(run(["/usr/sbin/ip", "-j", "route", "show", "table", "all"]).stdout)
    for entry in plan:
        matching_rule = next(
            (
                rule
                for rule in rules
                if rule.get("priority") == entry.priority
                and str(rule.get("table")) == str(entry.table)
                and rule.get("fwmark") == hex(entry.mark)
            ),
            None,
        )
        if matching_rule is None:
            errors.append(f"policy rule missing for {entry.interface}")
        matching_route = next(
            (
                route
                for route in routes
                if route.get("dst") == "default"
                and str(route.get("table")) == str(entry.table)
                and route.get("dev") == entry.interface
                and route.get("gateway") == entry.gateway
            ),
            None,
        )
        if matching_route is None:
            errors.append(f"policy route missing for {entry.interface}")
    return errors


def serialize_plan(plan: list[RouteEntry]) -> list[dict[str, object]]:
    return [asdict(entry) for entry in plan]


def deserialize_plan(data: list[dict[str, object]]) -> list[RouteEntry]:
    return [RouteEntry(**entry) for entry in data]
