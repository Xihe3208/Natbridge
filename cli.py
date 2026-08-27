from __future__ import annotations

import argparse
import copy
import json
import sys

from .io import locked
from .model import Rule
from .parser import ConfigError, Document, parse_file, parse_text
from .paths import APPLIED_STATE_PATH, BACKUP_DIR, CONFIG_PATH, LAST_GOOD_PATH
from .system import CommandError, ipv4_interfaces, run
from .transaction import ApplyError, commit, reconcile_last_good, reject_raw_and_restore, verify_runtime
from .routing import deserialize_plan
from .validate import validate_document


def _rule_from_text(text: str) -> Rule:
    document = parse_text(text.strip() + "\n")
    if len(document.rules) != 1:
        raise ConfigError(["exactly one rule is required"])
    return document.rules[0].without_line_number()


def _confirm(prompt: str, *, assume_yes: bool = False) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return False
    return input(f"{prompt} [y/N]: ").strip().lower() in {"y", "yes"}


def _select(document: Document, selector: str) -> int:
    if selector.isdigit():
        index = int(selector) - 1
        if 0 <= index < len(document.rules):
            return index
    for index, rule in enumerate(document.rules):
        if selector == rule.key_text:
            return index
    raise ValueError(f"rule selector not found: {selector}")


def _print_rules(document: Document) -> None:
    addresses = ipv4_interfaces()
    if not document.rules:
        print("No configured mappings.")
        return
    groups: dict[tuple[str, str], list[tuple[int, Rule]]] = {}
    for index, rule in enumerate(document.rules, 1):
        interface = addresses.get(rule.public_ip)
        name = interface.interface if interface else "interface missing"
        groups.setdefault((name, rule.public_ip), []).append((index, rule))
    for (interface, address), rules in groups.items():
        availability = "available" if address in addresses else "unavailable"
        print(f"{interface} ({address}, {availability})")
        for index, rule in rules:
            pw = "password" if rule.password else "direct"
            print(
                f"  [{index}] {rule.public_ip}:{rule.public_port}/{rule.protocol}"
                f" -> {rule.target_ip}:{rule.target_port} [{pw}]"
            )


def command_list(_: argparse.Namespace) -> int:
    with locked(exclusive=False):
        _print_rules(parse_file(CONFIG_PATH))
    return 0


def _warn_http(rule: Rule, assume_yes: bool) -> bool:
    if not rule.password:
        return True
    print(f"Warning: {rule.key_text} pw:y works only for an HTTP target.", file=sys.stderr)
    return _confirm("Confirm that this target is HTTP", assume_yes=assume_yes)


def command_add(args: argparse.Namespace) -> int:
    raw = args.rules
    if not raw:
        raw = [part.strip() for part in input("Add rules: ").split(",") if part.strip()]
    successes: list[str] = []
    failures: list[str] = []
    with locked(exclusive=True):
        document = parse_file(CONFIG_PATH)
        original_text = CONFIG_PATH.read_text(encoding="utf-8")
        candidate = copy.deepcopy(document)
        for text in raw:
            try:
                rule = _rule_from_text(text)
                report = validate_document(parse_text(rule.canonical()))
                if not report.ok:
                    raise ValueError("; ".join(report.errors))
                if not _warn_http(rule, args.yes):
                    failures.append(f"{rule.canonical()} (HTTP confirmation declined)")
                    continue
                conflict = next((i for i, old in enumerate(candidate.rules) if old.key == rule.key), None)
                if conflict is not None:
                    old = candidate.rules[conflict]
                    print(f"Conflict: {old.canonical()}")
                    if not _confirm(f"Overwrite with {rule.canonical()}?", assume_yes=args.yes):
                        failures.append(f"{rule.canonical()} (conflict not overwritten)")
                        continue
                    candidate.replace_rule(conflict, rule)
                else:
                    candidate.append_rule(rule)
                successes.append(rule.canonical())
            except Exception as error:
                failures.append(f"{text} ({error})")
        if successes:
            warnings = commit(
                candidate,
                config_already_written=False,
                expected_config_text=original_text,
            )
            for warning in warnings:
                print(f"Warning: {warning}", file=sys.stderr)
    for item in successes:
        print(f"Succeed: {item}")
    for item in failures:
        print(f"Failed: {item}")
    return 0 if successes and not failures else 1


def command_edit(args: argparse.Namespace) -> int:
    with locked(exclusive=True):
        document = parse_file(CONFIG_PATH)
        original_text = CONFIG_PATH.read_text(encoding="utf-8")
        if not args.selector:
            _print_rules(document)
            args.selector = input("Rule number or IP:port/protocol: ").strip()
        index = _select(document, args.selector)
        old = document.rules[index]
        replacement_text = args.rule or input(f"Replacement [{old.canonical()}]: ").strip()
        if not replacement_text:
            raise ValueError("replacement rule is required")
        replacement = _rule_from_text(replacement_text)
        report = validate_document(parse_text(replacement.canonical()))
        if not report.ok:
            raise ValueError("; ".join(report.errors))
        if not _warn_http(replacement, args.yes):
            print("Cancelled.")
            return 1
        conflict = next(
            (i for i, rule in enumerate(document.rules) if i != index and rule.key == replacement.key),
            None,
        )
        if conflict is not None:
            print(f"Conflict: {document.rules[conflict].canonical()}")
            if not _confirm("Overwrite the conflicting rule?", assume_yes=args.yes):
                print("Cancelled.")
                return 1
            for delete_index in sorted({index, conflict}, reverse=True):
                document.delete_rule(delete_index)
            document.append_rule(replacement)
        else:
            document.replace_rule(index, replacement)
        warnings = commit(
            document,
            config_already_written=False,
            expected_config_text=original_text,
        )
        for warning in warnings:
            print(f"Warning: {warning}", file=sys.stderr)
    print(f"Updated: {replacement.canonical()}")
    return 0


def command_delete(args: argparse.Namespace) -> int:
    with locked(exclusive=True):
        document = parse_file(CONFIG_PATH)
        original_text = CONFIG_PATH.read_text(encoding="utf-8")
        selectors = args.selectors
        if not selectors:
            _print_rules(document)
            selectors = [part.strip() for part in input("Delete rules: ").split(",") if part.strip()]
        indices = sorted({_select(document, selector) for selector in selectors})
        chosen = [document.rules[index] for index in indices]
        print("Will delete:")
        for rule in chosen:
            print(f"  {rule.canonical()}")
        if not _confirm("Confirm deletion", assume_yes=args.yes):
            print("Cancelled.")
            return 1
        for index in reversed(indices):
            document.delete_rule(index)
        commit(
            document,
            config_already_written=False,
            expected_config_text=original_text,
        )
    print(f"Deleted {len(chosen)} rule(s).")
    return 0


def command_passwd(args: argparse.Namespace) -> int:
    with locked(exclusive=True):
        document = parse_file(CONFIG_PATH)
        original_text = CONFIG_PATH.read_text(encoding="utf-8")
        if args.selector in {"on", "off"} and args.state is None:
            args.state = args.selector
            args.selector = None
        if not args.selector:
            _print_rules(document)
            args.selector = input("Rule number or IP:port/protocol: ").strip()
        if args.state is None:
            args.state = input("Password state [on/off]: ").strip().lower()
        if args.state not in {"on", "off"}:
            raise ValueError("password state must be on or off")
        index = _select(document, args.selector)
        old = document.rules[index]
        enable = args.state == "on"
        replacement = Rule(
            old.public_ip,
            old.public_port,
            old.target_ip,
            old.target_port,
            old.protocol,
            enable,
        )
        if enable and old.protocol != "tcp":
            raise ValueError("UDP cannot use the HTTP password gateway")
        if not _warn_http(replacement, args.yes):
            print("Cancelled.")
            return 1
        document.replace_rule(index, replacement)
        commit(
            document,
            config_already_written=False,
            expected_config_text=original_text,
        )
    print(f"Password {'enabled' if enable else 'disabled'}: {replacement.canonical()}")
    return 0


def _applied_state() -> dict[str, object]:
    try:
        return json.loads(APPLIED_STATE_PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def command_check(_: argparse.Namespace) -> int:
    with locked(exclusive=False):
        document = parse_file(CONFIG_PATH)
        report = validate_document(document, require_interfaces=True)
        for warning in report.warnings:
            print(f"WARNING: {warning}")
        for error in report.errors:
            print(f"ERROR: {error}")
        applied = _applied_state()
        applied_digest = applied.get("digest")
        if applied_digest != document.digest:
            print("PENDING: rules.conf has not been successfully reloaded")
        expected_runtime = applied_digest
        runtime_errors: list[str] = []
        if expected_runtime and LAST_GOOD_PATH.exists():
            last_good = parse_file(LAST_GOOD_PATH)
            routing = applied.get("routing", [])
            plan = deserialize_plan(routing) if isinstance(routing, list) else []
            runtime_errors = verify_runtime(last_good, plan)
        for error in runtime_errors:
            print(f"OUT OF SYNC: {error}")
        if expected_runtime and not runtime_errors:
            print("Runtime matches last-good.")
        if report.ok:
            print("Configuration syntax and ownership checks passed.")
        return 0 if report.ok and not runtime_errors else 2


def command_status(_: argparse.Namespace) -> int:
    with locked(exclusive=False):
        document = parse_file(CONFIG_PATH)
        addresses = ipv4_interfaces()
        applied = _applied_state()
        applied_digest = applied.get("digest")
        pending = applied_digest != document.digest
        runtime_errors: list[str] = []
        if applied_digest and LAST_GOOD_PATH.exists():
            last_good = parse_file(LAST_GOOD_PATH)
            routing = applied.get("routing", [])
            plan = deserialize_plan(routing) if isinstance(routing, list) else []
            runtime_errors = verify_runtime(last_good, plan)
        runtime_ok = bool(applied_digest) and not runtime_errors
        services = {}
        for name in (
            "nofrp0-auth-gateway.service",
            "nat-forward.service",
            "nat.service",
            "nat-console.service",
            "IP.service",
        ):
            result = run(["/usr/bin/systemctl", "is-active", name], check=False)
            services[name] = result.stdout.strip() or "unknown"
        print(f"Config: {'PENDING' if pending else 'APPLIED'} ({document.digest[:12]})")
        print(f"Runtime: {'IN SYNC' if runtime_ok else 'OUT OF SYNC'}")
        print(f"Rules: {len(document.rules)}")
        print(f"Last applied: {applied.get('applied_at', 'never')}")
        print(f"Backups: {len(list(BACKUP_DIR.glob('rules.conf.*')))}")
        for error in runtime_errors:
            print(f"Runtime issue: {error}")
        for name, state in services.items():
            print(f"Service {name}: {state}")
        if services.get("nat.service") == "active" or services.get("nat-console.service") == "active":
            print("Migration: legacy NAT writers are still active")
        for rule in document.rules:
            interface = addresses.get(rule.public_ip)
            if interface:
                print(f"Interface {rule.public_ip}: {interface.interface} ({'up' if interface.up else 'down'})")
            else:
                print(f"Interface {rule.public_ip}: unavailable / interface missing")
    return 0 if not pending and runtime_ok else 2


def command_reload(_: argparse.Namespace) -> int:
    with locked(exclusive=True):
        try:
            document = parse_file(CONFIG_PATH)
        except ConfigError as error:
            raw = CONFIG_PATH.read_text(encoding="utf-8") if CONFIG_PATH.exists() else ""
            rejected = reject_raw_and_restore(raw, str(error))
            raise ApplyError(
                f"invalid candidate restored to last-good; rejected candidate: {rejected}"
            ) from error
        warnings = commit(document, config_already_written=True)
        for warning in warnings:
            print(f"Warning: {warning}", file=sys.stderr)
    print(f"Reload successful: {document.digest[:12]}")
    return 0


def command_reconcile(_: argparse.Namespace) -> int:
    with locked(exclusive=True):
        digest = reconcile_last_good()
    print(f"Restored last-good runtime: {digest[:12]}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nat", description="Configuration-driven NAT manager")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="list configured mappings").set_defaults(func=command_list)

    add = commands.add_parser("add", help="add one or more mappings")
    add.add_argument("rules", nargs="*")
    add.add_argument("-y", "--yes", action="store_true")
    add.set_defaults(func=command_add)

    edit = commands.add_parser("edit", help="edit a mapping")
    edit.add_argument("selector", nargs="?")
    edit.add_argument("rule", nargs="?")
    edit.add_argument("-y", "--yes", action="store_true")
    edit.set_defaults(func=command_edit)

    delete = commands.add_parser("del", help="delete mappings")
    delete.add_argument("selectors", nargs="*")
    delete.add_argument("-y", "--yes", action="store_true")
    delete.set_defaults(func=command_delete)

    passwd = commands.add_parser("passwd", help="toggle HTTP password protection")
    passwd.add_argument("selector", nargs="?")
    passwd.add_argument("state", nargs="?", choices=("on", "off"))
    passwd.add_argument("-y", "--yes", action="store_true")
    passwd.set_defaults(func=command_passwd)

    commands.add_parser("reload", help="explicitly apply rules.conf").set_defaults(func=command_reload)
    commands.add_parser("check", help="validate configuration and runtime").set_defaults(func=command_check)
    commands.add_parser("status", help="show configuration and runtime status").set_defaults(func=command_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        effective_argv = sys.argv[1:] if argv is None else argv
        if effective_argv == ["--reconcile-last-good"]:
            return command_reconcile(argparse.Namespace())
        args = build_parser().parse_args(effective_argv)
        return int(args.func(args))
    except (ApplyError, CommandError, ConfigError, TimeoutError, ValueError, OSError) as error:
        print(f"nat: {error}", file=sys.stderr)
        return 1
