from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import secrets
from typing import Any

from .model import expand_rule
from .ownership import OwnershipError, load_owner_id
from .parser import Document
from .paths import (
    APPLIED_STATE_PATH,
    MARK_BASE,
    MARK_MASK,
    MAX_INTERFACES,
    ROUTE_TABLE_BASE,
    ROUTING_PROTOCOL,
    RULE_PRIORITY_BASE,
)
from .system import CommandError, InterfaceAddress, run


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


def _rule_mask(rule: dict[str, object]) -> int:
    mask = _number(rule.get("fwmask"))
    return MARK_MASK if mask is None else mask


def _policy_mark_constraints(
    owned_plan: list[RouteEntry] | None = None,
) -> list[tuple[int, int]]:
    rules = json.loads(run(["/usr/sbin/ip", "-j", "rule", "show"]).stdout)
    constraints: list[tuple[int, int]] = []
    for rule in rules:
        if owned_plan and _is_owned_rule(rule, owned_plan):
            continue
        mark = _number(rule.get("fwmark"))
        if mark is None:
            continue
        constraints.append((mark, _rule_mask(rule)))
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
    constraints = _policy_mark_constraints(previous_plan)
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
                    and _mark_is_available(previous_marks[interface], constraints)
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
    rules = _json_list(result.stdout)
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
        expected_mark = expected[0] if expected else MARK_BASE + index
        expected_table = str(expected[1]) if expected else expected_table
        if (
            str(rule.get("table")) != expected_table
            or _number(rule.get("fwmark")) != expected_mark
            or _rule_mask(rule) != MARK_MASK
        ):
            raise ValueError(f"policy rule priority {priority} is already used by another owner")
        protocol = rule.get("protocol")
        if protocol is not None and str(protocol) != str(ROUTING_PROTOCOL):
            raise ValueError(f"policy rule priority {priority} is already used by another owner")


def marks(plan: list[RouteEntry]) -> dict[str, int]:
    return {entry.interface: entry.mark for entry in plan}


def cleanup_owned(
    *,
    legacy_plan: list[RouteEntry] | None = None,
    owned_routes: list[dict[str, object]] | None = None,
) -> None:
    """Delete only individually identified NATBridge policy objects.

    New objects carry ``ROUTING_PROTOCOL`` in both the route and rule kernel
    records.  A legacy plan/routes argument is used during migration for
    state written before protocol ownership was introduced; those objects are
    deleted only when the saved state and the current route/rule match
    exactly.  In particular, this function never flushes a whole route table.
    """
    rules = _rules()
    # Rules have no route snapshot, so retain the per-installation plan in
    # applied.json and require both that dynamic mark and our protocol tag.
    for rule in rules:
        if legacy_plan and _is_owned_rule(rule, legacy_plan):
            _delete_owned_rule(rule)

    # A plan without an ownership snapshot is from the pre-protocol format.
    # Once the snapshot exists, an unmarked rule is no longer identifiable as
    # NATBridge-owned and must be left alone.
    if legacy_plan and owned_routes is None:
        for rule in rules:
            if _matches_legacy_rule(rule, legacy_plan):
                _delete_legacy_rule(rule)

    routes = _all_routes()
    # Routes are removed only when they exactly match the snapshot written at
    # creation time.  The protocol is an extra kernel-visible discriminator;
    # neither a table number nor a route destination alone establishes owner.
    if owned_routes is not None:
        for route in routes:
            if (
                _is_owned_route(route)
                and any(_route_matches(route, saved) for saved in owned_routes)
            ):
                _delete_route(route, protocol=ROUTING_PROTOCOL)

    if legacy_plan and owned_routes is None:
        _cleanup_legacy_routes(legacy_plan, routes)


def saved_routing_state(
    *, strict: bool = False,
) -> tuple[list[RouteEntry], list[dict[str, object]] | None]:
    """Read persisted routing ownership.

    Cleanup keeps the historical tolerant behavior so it never guesses at
    ownership.  Candidate checks use ``strict=True`` to reject a present but
    damaged or foreign state file instead of silently allocating around it.
    """
    try:
        payload = json.loads(APPLIED_STATE_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], None
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        if strict:
            raise _invalid_routing_state(str(error)) from error
        return [], None
    if not isinstance(payload, dict):
        if strict:
            raise _invalid_routing_state("state is not a JSON object")
        return [], None
    # New state is bound to the same installation identity as nftables and
    # conntrack.  A pre-identity state remains available only for the narrow
    # legacy migration path below.
    if "owner_id" in payload:
        try:
            if payload["owner_id"] != load_owner_id():
                if strict:
                    raise _invalid_routing_state("state belongs to another installation")
                return [], []
        except OwnershipError as error:
            if strict:
                raise _invalid_routing_state(str(error)) from error
            return [], []
    elif strict:
        raise _invalid_routing_state("owner identity is missing")
    routing = payload.get("routing", [])
    if strict and not isinstance(routing, list):
        raise _invalid_routing_state("routing plan is missing or not a list")
    try:
        plan = deserialize_plan(routing) if isinstance(routing, list) else []
        if strict:
            _validate_saved_plan(plan)
    except (TypeError, ValueError, KeyError) as error:
        if strict:
            raise _invalid_routing_state(f"invalid routing plan: {error}") from error
        raise
    owned_routes = payload.get("owned_routes")
    if strict and owned_routes is not None and (
        not isinstance(owned_routes, list)
        or any(not isinstance(route, dict) for route in owned_routes)
    ):
        raise _invalid_routing_state("owned route snapshot is invalid")
    if not isinstance(owned_routes, list):
        return plan, None
    return plan, [route for route in owned_routes if isinstance(route, dict)]


def _invalid_routing_state(detail: str) -> OwnershipError:
    return OwnershipError(
        f"invalid NATBridge routing ownership state in {APPLIED_STATE_PATH}: {detail}"
    )


def _validate_saved_plan(plan: list[RouteEntry]) -> None:
    if len(plan) > MAX_INTERFACES:
        raise ValueError(f"at most {MAX_INTERFACES} routing entries are supported")
    interfaces: set[str] = set()
    marks_seen: set[int] = set()
    slots_seen: set[tuple[int, int]] = set()
    for entry in plan:
        if not isinstance(entry.interface, str) or not entry.interface:
            raise ValueError("interface is invalid")
        if entry.interface in interfaces:
            raise ValueError(f"duplicate interface {entry.interface}")
        interfaces.add(entry.interface)
        if type(entry.mark) is not int or not 0 < entry.mark <= MARK_MASK:
            raise ValueError(f"mark for {entry.interface} is invalid")
        if entry.mark in marks_seen:
            raise ValueError(f"duplicate mark for {entry.interface}")
        marks_seen.add(entry.mark)
        if type(entry.table) is not int or not ROUTE_TABLE_BASE <= entry.table < ROUTE_TABLE_BASE + MAX_INTERFACES:
            raise ValueError(f"route table for {entry.interface} is invalid")
        if type(entry.priority) is not int or not RULE_PRIORITY_BASE <= entry.priority < RULE_PRIORITY_BASE + MAX_INTERFACES:
            raise ValueError(f"priority for {entry.interface} is invalid")
        if entry.priority - RULE_PRIORITY_BASE != entry.table - ROUTE_TABLE_BASE:
            raise ValueError(f"route table and priority for {entry.interface} do not match")
        slot = (entry.table, entry.priority)
        if slot in slots_seen:
            raise ValueError(f"duplicate routing slot for {entry.interface}")
        slots_seen.add(slot)
        if entry.gateway is not None and not isinstance(entry.gateway, str):
            raise ValueError(f"gateway for {entry.interface} is invalid")
        if type(entry.onlink) is not bool:
            raise ValueError(f"onlink value for {entry.interface} is invalid")


def apply_plan(
    plan: list[RouteEntry],
    *,
    legacy_plan: list[RouteEntry] | None = None,
    owned_routes: list[dict[str, object]] | None = None,
) -> list[dict[str, object]]:
    cleanup_owned(legacy_plan=legacy_plan, owned_routes=owned_routes)
    created_routes: list[dict[str, object]] = []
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
                desired = _desired_route(route, entry.table)
                if _ensure_route(desired):
                    created_routes.append(desired)
            onlink = entry.onlink or any(
                route.get("dst") == "default"
                and route.get("dev") == entry.interface
                and route.get("gateway") == entry.gateway
                and "onlink" in route.get("flags", [])
                for route in main_routes
            )
            command = ["/usr/sbin/ip", "route", "add", "default"]
            if entry.gateway:
                command.extend(["via", entry.gateway])
                if onlink:
                    command.append("onlink")
            command.extend(
                [
                    "dev",
                    entry.interface,
                    "table",
                    str(entry.table),
                    "proto",
                    str(ROUTING_PROTOCOL),
                ]
            )
            desired = {
                "dst": "default",
                "dev": entry.interface,
                "table": str(entry.table),
                "protocol": str(ROUTING_PROTOCOL),
            }
            if entry.gateway:
                desired["gateway"] = entry.gateway
            if onlink:
                desired["flags"] = ["onlink"]
            if _ensure_route(desired, command=command):
                created_routes.append(desired)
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
                    "protocol",
                    str(ROUTING_PROTOCOL),
                ]
            )
        if not created_routes:
            return []
        actual_routes = _all_routes()
        return [
            route
            for desired in created_routes
            for route in actual_routes
            if _is_owned_route(route) and _route_matches(route, desired)
        ]
    except Exception:
        cleanup_owned(legacy_plan=plan, owned_routes=created_routes)
        raise


def _main_routes() -> list[dict[str, object]]:
    result = run(["/usr/sbin/ip", "-j", "-4", "route", "show", "table", "main"])
    return _json_list(result.stdout)


def _route_command(route: dict[str, object], table: int) -> list[str]:
    return _route_command_for("replace", route, table, protocol=None)


def _route_command_for(
    operation: str,
    route: dict[str, object],
    table: int,
    *,
    protocol: object | None,
) -> list[str]:
    destination = str(route.get("dst", "default"))
    command = ["/usr/sbin/ip", "route", operation]
    route_type = route.get("type")
    if route_type and route_type != "unicast":
        command.append(str(route_type))
    command.append(destination)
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
    if protocol is not None:
        command.extend(["proto", str(protocol)])
    return command


def _desired_route(route: dict[str, object], table: int) -> dict[str, object]:
    desired = dict(route)
    desired["table"] = str(table)
    desired["protocol"] = str(ROUTING_PROTOCOL)
    return desired


def _ensure_route(
    desired: dict[str, object],
    *,
    command: list[str] | None = None,
) -> bool:
    """Ensure one route exists without replacing a third-party route.

    Returns whether NATBridge created the route.  An exact route with another
    protocol is external state and is deliberately left untouched.  A route
    with the same destination/metric but different attributes is a hard
    conflict: ``ip route replace`` would otherwise destroy its owner.
    """
    table = int(str(desired.get("table")))
    existing = _table_routes(table)
    same_key = [route for route in existing if _route_key(route) == _route_key(desired)]
    if same_key:
        if any(_route_semantically_matches(route, desired) for route in same_key):
            return False
        raise CommandError(
            f"policy route conflict in table {table} for {desired.get('dst', 'default')}"
        )
    run(command or _route_command_for("add", desired, table, protocol=ROUTING_PROTOCOL))
    return True


def verify_plan(plan: list[RouteEntry]) -> list[str]:
    errors: list[str] = []
    rules = _json_list(run(["/usr/sbin/ip", "-j", "rule", "show"]).stdout)
    routes = _json_list(run(["/usr/sbin/ip", "-j", "route", "show", "table", "all"]).stdout)
    for entry in plan:
        matching_rule = next(
            (
                rule
                for rule in rules
                if rule.get("priority") == entry.priority
                and str(rule.get("table")) == str(entry.table)
                and rule.get("fwmark") == hex(entry.mark)
                and str(rule.get("protocol")) == str(ROUTING_PROTOCOL)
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
                and str(route.get("protocol")) == str(ROUTING_PROTOCOL)
            ),
            None,
        )
        if matching_route is None:
            errors.append(f"policy route missing for {entry.interface}")
    return errors


def _rules() -> list[dict[str, object]]:
    result = run(["/usr/sbin/ip", "-j", "rule", "show"])
    return _json_list(result.stdout)


def _table_routes(table: int) -> list[dict[str, object]]:
    result = run(
        ["/usr/sbin/ip", "-j", "-4", "route", "show", "table", str(table)],
        check=False,
    )
    if result.returncode:
        detail = f"{result.stderr}\n{result.stdout}".lower()
        if "fib table does not exist" in detail or "table does not exist" in detail:
            return []
        raise CommandError(
            result.stderr.strip() or result.stdout.strip() or "cannot inspect policy route table"
        )
    return _json_list(result.stdout)


def _all_routes() -> list[dict[str, object]]:
    result = run(["/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all"])
    return _json_list(result.stdout)


def _is_owned_route(route: dict[str, object]) -> bool:
    table = route.get("table")
    return (
        ROUTE_TABLE_BASE <= _as_int(table, -1) < ROUTE_TABLE_BASE + MAX_INTERFACES
        and str(route.get("protocol")) == str(ROUTING_PROTOCOL)
    )


def _is_owned_rule(rule: dict[str, object], plan: list[RouteEntry]) -> bool:
    """Match a protocol-tagged rule against this installation's dynamic marks."""
    if str(rule.get("protocol")) != str(ROUTING_PROTOCOL):
        return False
    return any(
        rule.get("priority") == entry.priority
        and str(rule.get("table")) == str(entry.table)
        and _number(rule.get("fwmark")) == entry.mark
        and _rule_mask(rule) == MARK_MASK
        for entry in plan
    )


def _matches_legacy_rule(rule: dict[str, object], plan: list[RouteEntry]) -> bool:
    if rule.get("protocol") is not None:
        return False
    return any(
        rule.get("priority") == entry.priority
        and str(rule.get("table")) == str(entry.table)
        and _number(rule.get("fwmark")) == entry.mark
        and _rule_mask(rule) == MARK_MASK
        for entry in plan
    )


def _delete_owned_rule(rule: dict[str, object]) -> None:
    run(
        [
            "/usr/sbin/ip",
            "rule",
            "del",
            "pref",
            str(rule["priority"]),
            "fwmark",
            f"{rule['fwmark']}/0xffffffff",
            "lookup",
            str(rule["table"]),
            "protocol",
            str(ROUTING_PROTOCOL),
        ]
    )


def _delete_legacy_rule(rule: dict[str, object]) -> None:
    run(
        [
            "/usr/sbin/ip",
            "rule",
            "del",
            "pref",
            str(rule["priority"]),
            "fwmark",
            f"{rule['fwmark']}/0xffffffff",
            "lookup",
            str(rule["table"]),
        ],
        check=False,
    )


def _delete_route(route: dict[str, object], *, protocol: object | None) -> None:
    table = _as_int(route.get("table"), -1)
    if table < 0:
        return
    run(_route_command_for("del", route, table, protocol=protocol), check=False)


def _cleanup_legacy_routes(plan: list[RouteEntry], current_routes: list[dict[str, object]]) -> None:
    """Best-effort migration for pre-protocol state without a route snapshot.

    Only exact routes NATBridge could have generated from the current main
    table are considered.  Unrelated routes in the reserved table are never
    selected, and no table-wide operation is used.
    """
    main_routes = _main_routes()
    for entry in plan:
        expected = [
            _desired_route(route, entry.table)
            for route in main_routes
            if route.get("dst") != "default" and route.get("dev")
        ]
        expected.append(
            {
                "dst": "default",
                "dev": entry.interface,
                "gateway": entry.gateway,
                "table": str(entry.table),
            }
        )
        for route in current_routes:
            if _as_int(route.get("table"), -1) != entry.table or _is_owned_route(route):
                continue
            if any(_route_semantically_matches(route, candidate) for candidate in expected):
                _delete_route(route, protocol=route.get("protocol"))


def _route_key(route: dict[str, object]) -> tuple[object, ...]:
    return (
        route.get("type", "unicast"),
        route.get("dst", "default"),
        route.get("tos"),
        route.get("metric"),
    )


def _route_semantically_matches(left: dict[str, object], right: dict[str, object]) -> bool:
    return all(
        _normal_route_value(left, field) == _normal_route_value(right, field)
        for field in ("type", "dst", "tos", "metric", "gateway", "dev", "prefsrc", "scope", "flags")
    )


def _route_matches(left: dict[str, object], right: dict[str, object]) -> bool:
    return _route_semantically_matches(left, right) and (
        str(left.get("table")) == str(right.get("table"))
    )


def _normal_route_value(route: dict[str, object], field: str) -> object:
    value = route.get(field)
    if field == "type" and value is None:
        return "unicast"
    if field == "dst" and value is None:
        return "default"
    # ``ip route add default dev IFACE`` leaves the scope implicit in the
    # command, while the kernel reports it as ``scope link``.  Treat those
    # representations as equal so legacy routes can be migrated safely.
    if field == "scope" and value is None:
        if route.get("dst", "default") == "default" and not route.get("gateway"):
            return "link"
    if field == "flags":
        return tuple(sorted(value or []))
    return value


def _as_int(value: Any, default: int) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return default


def _json_list(text: str) -> list[dict[str, object]]:
    if not text.strip():
        return []
    parsed = json.loads(text)
    return [item for item in parsed if isinstance(item, dict)]


def serialize_plan(plan: list[RouteEntry]) -> list[dict[str, object]]:
    return [asdict(entry) for entry in plan]


def deserialize_plan(data: list[dict[str, object]]) -> list[RouteEntry]:
    return [RouteEntry(**entry) for entry in data]
