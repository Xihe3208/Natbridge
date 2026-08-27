from __future__ import annotations

from dataclasses import asdict, dataclass
import json

from .model import expand_rule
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
    onlink: bool = False


def build_plan(document: Document, addresses: dict[str, InterfaceAddress]) -> list[RouteEntry]:
    interfaces = sorted(
        {
            addresses[rule.public_ip].interface
            for configured in document.rules
            for rule in expand_rule(configured, addresses)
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
        onlink = False
        if routes.returncode == 0 and routes.stdout.strip():
            parsed = json.loads(routes.stdout)
            if parsed:
                gateway = parsed[0].get("gateway")
                onlink = "onlink" in parsed[0].get("flags", [])
        plan.append(
            RouteEntry(
                interface=interface,
                mark=MARK_BASE + index,
                table=ROUTE_TABLE_BASE + index,
                priority=RULE_PRIORITY_BASE + index,
                gateway=gateway,
                onlink=onlink,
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
        main_routes = _main_routes()
        for entry in plan:
            # A mark-specific table must contain the connected and static
            # routes from the main table before its ingress-interface default.
            # Otherwise a DNAT target on another local network would be sent
            # back out of the interface on which the client entered.
            for route in main_routes:
                if route.get("dst") == "default" or not route.get("dev"):
                    continue
                run(_route_command(route, entry.table))
            onlink = entry.onlink or any(
                route.get("dst") == "default"
                and route.get("dev") == entry.interface
                and route.get("gateway") == entry.gateway
                and "onlink" in route.get("flags", [])
                for route in main_routes
            )
            command = ["/usr/sbin/ip", "route", "replace", "default"]
            if entry.gateway:
                command.extend(["via", entry.gateway])
                if onlink:
                    command.append("onlink")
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


def _main_routes() -> list[dict[str, object]]:
    result = run(["/usr/sbin/ip", "-j", "-4", "route", "show", "table", "main"])
    parsed = json.loads(result.stdout)
    return [route for route in parsed if isinstance(route, dict)]


def _route_command(route: dict[str, object], table: int) -> list[str]:
    destination = str(route.get("dst", "default"))
    command = ["/usr/sbin/ip", "route", "replace", destination]
    gateway = route.get("gateway")
    if gateway:
        command.extend(["via", str(gateway)])
        if "onlink" in route.get("flags", []):
            command.append("onlink")
    dev = route.get("dev")
    if dev:
        command.extend(["dev", str(dev)])
    source = route.get("prefsrc")
    if source:
        command.extend(["src", str(source)])
    scope = route.get("scope")
    if scope and not gateway:
        command.extend(["scope", str(scope)])
    metric = route.get("metric")
    if metric is not None:
        command.extend(["metric", str(metric)])
    command.extend(["table", str(table)])
    return command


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
