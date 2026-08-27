from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import secrets

from .model import expand_rule
from .parser import Document
from .ownership import OwnershipError, load_owner_id
from .paths import APPLIED_STATE_PATH, MARK_BASE, MARK_MASK, MAX_INTERFACES, ROUTE_TABLE_BASE, RULE_PRIORITY_BASE
from .system import InterfaceAddress, run


@dataclass(frozen=True, slots=True)
class RouteEntry:
    interface: str
    mark: int
    table: int
    priority: int
    gateway: str | None
    onlink: bool = False


def _number(value: object) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def _policy_mark_constraints() -> list[tuple[int, int]]:
    rules = json.loads(run(["/usr/sbin/ip", "-j", "rule", "show"]).stdout)
    constraints: list[tuple[int, int]] = []
    for rule in rules:
        mark = _number(rule.get("fwmark"))
        if mark is None:
            continue
        mask = _number(rule.get("fwmask"))
        constraints.append((mark, MARK_MASK if mask is None else mask))
    return constraints


def _mark_is_available(mark: int, constraints: list[tuple[int, int]]) -> bool:
    return mark != 0 and all((mark & mask) != (used & mask) for used, mask in constraints)


def _allocate_mark(used: set[int], constraints: list[tuple[int, int]]) -> int:
    # A random full-width mark makes accidental overlap with another policy
    # owner extremely unlikely.  Existing policy rules are still checked for
    # masked overlaps before a mark is accepted.
    for _ in range(128):
        candidate = secrets.randbits(32)
        if candidate not in used and _mark_is_available(candidate, constraints):
            return candidate
    raise ValueError("unable to allocate an unused conntrack mark")


def build_plan(
    document: Document,
    addresses: dict[str, InterfaceAddress],
    previous_plan: list[RouteEntry] | None = None,
) -> list[RouteEntry]:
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
    previous_marks = {
        entry.interface: entry.mark
        for entry in (previous_plan or [])
        if entry.mark != 0
    }
    constraints = _policy_mark_constraints()
    used: set[int] = set()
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
                mark=(
                    previous_marks[interface]
                    if interface in previous_marks
                    and previous_marks[interface] not in used
                    else _allocate_mark(used, constraints)
                ),
                table=ROUTE_TABLE_BASE + index,
                priority=RULE_PRIORITY_BASE + index,
                gateway=gateway,
                onlink=onlink,
            )
        )
        used.add(plan[-1].mark)
    _prevalidate_reserved_slots(previous_plan)
    return plan


def _prevalidate_reserved_slots(previous_plan: list[RouteEntry] | None = None) -> None:
    result = run(["/usr/sbin/ip", "-j", "rule", "show"])
    rules = json.loads(result.stdout)
    previous_by_priority = {
        entry.priority: (entry.mark, entry.table)
        for entry in (previous_plan or [])
    }
    for rule in rules:
        priority = rule.get("priority")
        if not isinstance(priority, int) or not RULE_PRIORITY_BASE <= priority < RULE_PRIORITY_BASE + MAX_INTERFACES:
            continue
        index = priority - RULE_PRIORITY_BASE
        expected_table = str(ROUTE_TABLE_BASE + index)
        expected = previous_by_priority.get(priority)
        expected_mark = hex(expected[0]) if expected else hex(MARK_BASE + index)
        expected_table = str(expected[1]) if expected else expected_table
        if str(rule.get("table")) != expected_table or rule.get("fwmark") != expected_mark:
            raise ValueError(f"policy rule priority {priority} is already used by another owner")


def marks(plan: list[RouteEntry]) -> dict[str, int]:
    return {entry.interface: entry.mark for entry in plan}


def _saved_plan() -> list[RouteEntry] | None:
    try:
        state = json.loads(APPLIED_STATE_PATH.read_text(encoding="utf-8"))
        owner_id = load_owner_id()
    except (FileNotFoundError, json.JSONDecodeError, OSError, OwnershipError):
        return None
    if state.get("owner_id") != owner_id or not isinstance(state.get("routing"), list):
        return None
    try:
        return deserialize_plan(state["routing"])
    except (TypeError, KeyError):
        return None


def cleanup_owned(plan: list[RouteEntry] | None = None) -> None:
    entries = plan
    if entries is None:
        entries = _saved_plan()
    if entries is None:
        # Compatibility path for installations created before dynamic mark
        # ownership existed. It is used only when no owner-bound plan exists.
        entries = [
            RouteEntry(
                interface="",
                mark=MARK_BASE + index,
                table=ROUTE_TABLE_BASE + index,
                priority=RULE_PRIORITY_BASE + index,
                gateway=None,
            )
            for index in range(MAX_INTERFACES)
        ]
    for entry in entries:
        while run(
            [
                "/usr/sbin/ip",
                "rule",
                "del",
                "pref",
                str(entry.priority),
                "fwmark",
                f"{hex(entry.mark)}/0xffffffff",
                "lookup",
                str(entry.table),
            ],
            check=False,
        ).returncode == 0:
            pass
        run(
            ["/usr/sbin/ip", "route", "flush", "table", str(entry.table)],
            check=False,
        )


def apply_plan(plan: list[RouteEntry], previous_plan: list[RouteEntry] | None = None) -> None:
    cleanup_owned(previous_plan)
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
        cleanup_owned(plan)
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
