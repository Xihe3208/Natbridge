from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import sys

from .io import locked
from .cleanup import CleanupError
from .lifecycle import LifecycleError, ensure_reload_allowed
from .model import ALL_INTERFACES, Rule, expand_rule
from .parser import ConfigError, Document, parse_file, parse_text
from .paths import (
    ACTIVE_CONFIG_PATH,
    APPLIED_STATE_PATH,
    BACKUP_DIR,
    CONFIG_PATH,
    LAST_GOOD_PATH,
    LOCK_HELD_ENV,
    REJECTED_DIR,
)
from .system import (
    CommandError,
    forwarding_state_error,
    ipv4_interfaces,
    read_ipv4_forwarding,
    run,
)
from .transaction import (
    ApplyError,
    check_candidate,
    commit,
    reconcile_last_good,
    reject_raw_and_restore,
    verify_runtime,
)
from .routing import saved_routing_state
from .validate import validate_document


VERSION_PATH = Path("/opt/natbridge/VERSION")
PACKAGE_NAME = "natbridge"


def _version_text() -> str:
    try:
        version = VERSION_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        version = "unknown"
    return f"NATBridge {version}"


def _rule_from_text(text: str) -> Rule:
    expanded = text.strip()
    if "protocol:" not in expanded.lower():
        expanded += " protocol:tcp"
    if "pw:" not in expanded.lower():
        expanded += " pw:n"
    document = parse_text(expanded + "\n")
    if len(document.rules) != 1:
        raise ConfigError(["exactly one rule is required"])
    return document.rules[0].without_line_number()


def _confirm(prompt: str, *, assume_yes: bool = False, suffix: str = " (y/n): ") -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return False
    return input(f"{prompt}{suffix}").strip().lower() in {"y", "yes"}


def _select(document: Document, selector: str) -> int:
    if selector.isdigit():
        index = int(selector) - 1
        if 0 <= index < len(document.rules):
            return index
    for index, rule in enumerate(document.rules):
        if selector == rule.key_text:
            return index
    raise ValueError(f"rule selector not found: {selector}")


def _rules_conflict(left: Rule, right: Rule) -> bool:
    return (
        left.protocol == right.protocol
        and left.public_port == right.public_port
        and (
            left.public_ip == right.public_ip
            or left.public_ip == ALL_INTERFACES
            or right.public_ip == ALL_INTERFACES
        )
    )


def _print_rules(document: Document) -> None:
    addresses = ipv4_interfaces()
    if not document.rules:
        print("No configured mappings.")
        return
    groups: dict[str, dict[str, list[tuple[int, Rule]]]] = {}
    for index, rule in enumerate(document.rules, 1):
        interface = addresses.get(rule.public_ip)
        name = (
            "all usable interfaces"
            if rule.public_ip == ALL_INTERFACES
            else interface.interface if interface else "interface missing"
        )
        groups.setdefault(name, {}).setdefault(rule.public_ip, []).append((index, rule))
    for interface, ip_groups in groups.items():
        print(interface)
        ip_items = list(ip_groups.items())
        for ip_index, (address, rules) in enumerate(ip_items):
            last_ip = ip_index == len(ip_items) - 1
            availability = "" if address in addresses else " (unavailable, interface missing)"
            print(f"{'└─' if last_ip else '├─'} {address}{availability}")
            for rule_index, (index, rule) in enumerate(rules):
                branch = "└─" if rule_index == len(rules) - 1 else "├─"
                indent = "   " if last_ip else "│  "
                print(
                    f"{indent}{branch} [{index}] {rule.protocol.upper()} :{rule.public_port}"
                    f" -> {rule.target_ip}:{rule.target_port}     pw:{'y' if rule.password else 'n'}"
                )


def _compress_ports(ports: list[int]) -> str:
    if not ports:
        return "none"
    ordered = sorted(set(ports))
    ranges: list[str] = []
    start = previous = ordered[0]
    for port in ordered[1:]:
        if port == previous + 1:
            previous = port
            continue
        ranges.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = port
    ranges.append(str(start) if start == previous else f"{start}-{previous}")
    return ", ".join(ranges)


def _print_available(document: Document) -> None:
    addresses = ipv4_interfaces()
    print("Available:\n")
    print("  Use *:<port> to create one mapping for every usable local IPv4 address.")
    eligible = list(addresses.values())
    if not eligible:
        print("  No usable local interface/IP is currently available.")
    effective_rules = [
        rule
        for configured in document.rules
        for rule in expand_rule(configured, addresses)
    ]
    for address in sorted(eligible, key=lambda item: (item.interface, item.address)):
        tcp = [r.public_port for r in effective_rules if r.public_ip == address.address and r.protocol == "tcp"]
        udp = [r.public_port for r in effective_rules if r.public_ip == address.address and r.protocol == "udp"]
        print(address.interface)
        print(f"└─ {address.address}")
        print(f"   Used TCP: {_compress_ports(tcp)}")
        print(f"   Used UDP: {_compress_ports(udp)}")
    missing = sorted(
        {
            rule.public_ip
            for rule in document.rules
            if rule.public_ip != ALL_INTERFACES and rule.public_ip not in addresses
        }
    )
    for address in missing:
        tcp = [r.public_port for r in effective_rules if r.public_ip == address and r.protocol == "tcp"]
        udp = [r.public_port for r in effective_rules if r.public_ip == address and r.protocol == "udp"]
        print("interface missing")
        print(f"└─ {address} (unavailable)")
        print(f"   Used TCP: {_compress_ports(tcp)}")
        print(f"   Used UDP: {_compress_ports(udp)}")


def _split_values(values: list[str]) -> list[str]:
    return [part.strip() for value in values for part in value.split(",") if part.strip()]


def _split_selectors(values: list[str]) -> list[str]:
    """Split rule selectors on commas and whitespace without accepting empty items."""
    selectors: list[str] = []
    for value in values:
        text = value.strip()
        if not text:
            continue
        comma_parts = text.split(",")
        if len(comma_parts) > 1 and any(not part.strip() for part in comma_parts):
            raise ValueError("invalid selector list: empty selector")
        for part in comma_parts:
            selectors.extend(part.split())
    if not selectors:
        raise ValueError("at least one rule selector is required")
    return selectors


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
    raw = _split_values(args.rules)
    successes: list[str] = []
    failures: list[str] = []
    with locked(exclusive=True):
        document = parse_file(CONFIG_PATH)
        if not raw:
            _print_available(document)
            raw = _split_values([input("\nAdd rules: ")])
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
                conflict = next(
                    (i for i, old in enumerate(candidate.rules) if _rules_conflict(old, rule)),
                    None,
                )
                if conflict is not None:
                    old = candidate.rules[conflict]
                    print(f"Conflict: {old.canonical()}")
                    if not _confirm("Overwrite?", assume_yes=args.yes):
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
            _enable_reconcile_after_success()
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
        print(f"Current:\n{old.canonical()}\n")
        replacement_text = args.rule or input("New:\n").strip()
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
            (i for i, rule in enumerate(document.rules) if i != index and _rules_conflict(rule, replacement)),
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
        _enable_reconcile_after_success()
    print(f"Updated: {replacement.canonical()}")
    return 0


def command_delete(args: argparse.Namespace) -> int:
    with locked(exclusive=True):
        document = parse_file(CONFIG_PATH)
        original_text = CONFIG_PATH.read_text(encoding="utf-8")
        selectors = _split_values(args.selectors)
        if not selectors:
            _print_rules(document)
            selectors = _split_values([input("Delete rules: ")])
        indices: list[int] = []
        invalid: list[str] = []
        for selector in selectors:
            try:
                indices.append(_select(document, selector))
            except ValueError:
                invalid.append(selector)
        indices = sorted(set(indices))
        for selector in invalid:
            print(f"Invalid selector, skipped: {selector}")
        if not indices:
            print("No valid rules selected.")
            return 1
        chosen = [document.rules[index] for index in indices]
        print("The following rules will be deleted:")
        for rule in chosen:
            print(f"  {rule.canonical()}")
        if not _confirm("Continue?", assume_yes=args.yes):
            print("Cancelled.")
            return 1
        for index in reversed(indices):
            document.delete_rule(index)
        commit(
            document,
            config_already_written=False,
            expected_config_text=original_text,
        )
        _enable_reconcile_after_success()
    print(f"Deleted {len(chosen)} rule(s).")
    return 0


def command_passwd(args: argparse.Namespace) -> int:
    with locked(exclusive=True):
        document = parse_file(CONFIG_PATH)
        original_text = CONFIG_PATH.read_text(encoding="utf-8")
        selector_input = args.selector
        state_input = args.state
        if selector_input in {"on", "off"} and state_input is None:
            state_input = selector_input
            selector_input = None
        if not selector_input:
            _print_rules(document)
            selector_input = input("Rule number or IP:port/protocol: ").strip()

        selectors = _split_selectors([selector_input])
        indices: list[int] = []
        invalid: list[str] = []
        for selector in selectors:
            try:
                indices.append(_select(document, selector))
            except ValueError:
                invalid.append(selector)
        if invalid:
            details = "; ".join(f"rule selector not found: {selector}" for selector in invalid)
            raise ValueError(details)
        indices = list(dict.fromkeys(indices))

        if state_input is None:
            print("[1] Enable\n[2] Disable")
            state_input = input("Select: ").strip().lower()
        state_aliases = {"1": "on", "enable": "on", "2": "off", "disable": "off"}
        state = state_aliases.get(state_input, state_input)
        if state not in {"on", "off"}:
            raise ValueError("password state must be 1/enable/on or 2/disable/off")

        enable = state == "on"
        replacements: list[tuple[int, Rule]] = []
        for index in indices:
            old = document.rules[index]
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
            replacements.append((index, replacement))

        http_replacements = [replacement for _, replacement in replacements if replacement.password]
        if http_replacements:
            for replacement in http_replacements:
                print(
                    f"Warning: {replacement.key_text} pw:y works only for an HTTP target.",
                    file=sys.stderr,
                )
            if not _confirm(
                "Confirm that all selected targets are HTTP",
                assume_yes=args.yes,
            ):
                print("Cancelled.")
                return 1

        for index, replacement in replacements:
            document.replace_rule(index, replacement)
        commit(
            document,
            config_already_written=False,
            expected_config_text=original_text,
        )
        _enable_reconcile_after_success()
    for _, replacement in replacements:
        print(f"Password {'enabled' if enable else 'disabled'}: {replacement.canonical()}")
    return 0


def _applied_state() -> dict[str, object]:
    try:
        payload = json.loads(APPLIED_STATE_PATH.read_text(encoding="utf-8"))
        return payload if isinstance(payload, dict) else {}
    except (FileNotFoundError, OSError, UnicodeError, json.JSONDecodeError):
        return {}


def _optional_document(path: Path) -> Document | None:
    try:
        return parse_file(path)
    except ConfigError:
        return None


def _service_state(name: str) -> str:
    result = run(["/usr/bin/systemctl", "is-active", name], check=False)
    return result.stdout.strip() or "unknown"


def _enable_reconcile_after_success() -> None:
    result = run(
        ["/usr/bin/systemctl", "enable", "--now", "natbridge-reconcile.timer"],
        check=False,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or "unknown systemd error"
        print(f"WARNING: configuration committed but reconcile timer was not enabled: {detail}", file=sys.stderr)


def command_check(_: argparse.Namespace) -> int:
    with locked(exclusive=False):
        document = parse_file(CONFIG_PATH)
        report = validate_document(document, require_interfaces=True)
        errors = list(report.errors)
        for warning in report.warnings:
            print(f"WARNING: {warning}")
        for error in errors:
            print(f"ERROR: {error}")
        if report.ok:
            try:
                check_candidate(document)
                print("Candidate auth/routing preflight and nft -c passed.")
            except Exception as error:
                errors.append(str(error))
                print(f"ERROR: candidate preflight: {error}")

        forwarding_required = any(not rule.password for rule in document.rules)
        forwarding_read_error: str | None = None
        try:
            forwarding = read_ipv4_forwarding()
        except (CommandError, OSError) as error:
            forwarding = "unknown"
            forwarding_read_error = f"cannot read IPv4 forwarding state: {error}"
            errors.append(forwarding_read_error)
        forwarding_error = (
            forwarding_read_error
            if forwarding_read_error
            else forwarding_state_error(required=forwarding_required)
        )
        if forwarding_error:
            errors.append(forwarding_error)
            print(f"ERROR: {forwarding_error}")
        elif forwarding_required:
            print("IPv4 forwarding: enabled (required by direct pw:n mappings)")
        else:
            print(f"IPv4 forwarding: {forwarding} (not required by current rules)")

        auth_state = _service_state("natbridge-auth.service")
        print(f"Authentication service: {auth_state}")
        if auth_state != "active":
            errors.append(f"authentication service is {auth_state}")

        active = _optional_document(ACTIVE_CONFIG_PATH)
        last_good = _optional_document(LAST_GOOD_PATH)
        applied = _applied_state()
        applied_digest = applied.get("digest")
        if active is None or active.digest != document.digest:
            print("PENDING: desired rules.conf differs from active.conf")
        else:
            print("Desired and active configuration: SYNCHRONIZED")
        if active is None or last_good is None or active.digest != last_good.digest:
            errors.append("active.conf and last-good.conf differ or are missing")
            print("OUT OF SYNC: active.conf and last-good.conf differ or are missing")

        runtime_errors: list[str] = []
        if applied_digest and last_good is not None:
            try:
                plan, _ = saved_routing_state(strict=True)
            except Exception as error:
                runtime_errors.append(str(error))
            else:
                runtime_errors = verify_runtime(last_good, plan)
        else:
            runtime_errors.append("no successfully applied NAT Manager runtime state")
        for error in runtime_errors:
            print(f"OUT OF SYNC: {error}")
        if applied_digest and not runtime_errors:
            print("Runtime matches last-good.")
        if report.ok and not errors:
            print("Configuration syntax and ownership checks passed.")
        return 0 if report.ok and not errors and not runtime_errors else 2


def command_status(_: argparse.Namespace) -> int:
    with locked(exclusive=False):
        desired = parse_file(CONFIG_PATH)
        active = _optional_document(ACTIVE_CONFIG_PATH)
        last_good = _optional_document(LAST_GOOD_PATH)
        addresses = ipv4_interfaces()
        applied = _applied_state()
        applied_digest = applied.get("digest")
        pending = active is None or desired.digest != active.digest
        deployment_consistent = (
            active is not None and last_good is not None and active.digest == last_good.digest
        )
        runtime_errors: list[str] = []
        if applied_digest and last_good is not None:
            try:
                plan, _ = saved_routing_state(strict=True)
            except Exception as error:
                runtime_errors.append(str(error))
            else:
                runtime_errors = verify_runtime(last_good, plan)
        runtime_ready = bool(applied_digest)
        runtime_ok = runtime_ready and deployment_consistent and not runtime_errors
        if pending:
            overall = "PENDING"
        elif not runtime_ready:
            overall = "NOT READY"
        elif not runtime_ok:
            overall = "OUT OF SYNC"
        else:
            overall = "OK"

        services: dict[str, str] = {}
        for name in (
            "natbridge-auth.service",
            "natbridge.service",
            "natbridge-reconcile.timer",
            "IP.service",
        ):
            services[name] = _service_state(name)
        print(f"Overall: {overall}")
        print(
            f"Desired: {'PENDING' if pending else 'SYNCHRONIZED'} "
            f"({desired.digest[:12]}, {CONFIG_PATH})"
        )
        active_label = active.digest[:12] if active else "missing/invalid"
        last_good_label = last_good.digest[:12] if last_good else "missing/invalid"
        print(f"Active: {active_label} ({ACTIVE_CONFIG_PATH})")
        print(f"Last-good: {last_good_label} ({LAST_GOOD_PATH})")
        print(f"Runtime: {'OK' if runtime_ok else ('NOT READY' if not runtime_ready else 'OUT OF SYNC')}")
        print(f"Rules: desired={len(desired.rules)} active={len(active.rules) if active else 0}")
        print(f"Last applied: {applied.get('applied_at', 'never')}")
        print(f"Backups: {len(list(BACKUP_DIR.glob('rules.conf.*')))}")
        print(f"Rejected: {len(list(REJECTED_DIR.glob('*.rejected')))}")
        for error in runtime_errors:
            print(f"Runtime issue: {error}")
        for name, state in services.items():
            print(f"Service {name}: {state}")
        for rule in desired.rules:
            if rule.public_ip == ALL_INTERFACES:
                available = ", ".join(
                    f"{item.interface}:{item.address}"
                    for item in sorted(addresses.values(), key=lambda item: (item.interface, item.address))
                ) or "none"
                print(f"Interface *: all usable local interface IPs ({available})")
                continue
            interface = addresses.get(rule.public_ip)
            if interface:
                print(f"Interface {rule.public_ip}: {interface.interface} (up)")
            else:
                print(f"Interface {rule.public_ip}: unavailable / usable interface missing")
    return 0 if overall == "OK" else 2


def command_reload(_: argparse.Namespace) -> int:
    with locked(exclusive=True):
        ensure_reload_allowed()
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
        _enable_reconcile_after_success()
    print(f"Reload successful: {document.digest[:12]}")
    return 0


def command_reconcile(_: argparse.Namespace) -> int:
    with locked(exclusive=True):
        ensure_reload_allowed()
        digest = reconcile_last_good()
    print(f"Restored last-good runtime: {digest[:12]}")
    return 0


def _uninstall_confirmation(*, keep_configuration: bool) -> bool:
    print("\nYou are about to uninstall NATBridge.")
    if keep_configuration:
        print(
            "Persistent configuration and the authentication secret will be kept.\n"
            "All NATBridge services and active networking state (nftables, DNAT,\n"
            "marks, policy routing, routes, and listeners) will be removed immediately."
        )
    else:
        print(
            "WARNING: This will completely remove NATBridge and all NATBridge-owned data.\n"
            "Configuration, rules, persistent state, authentication secrets, and\n"
            "runtime data will be permanently deleted. Active networking state\n"
            "will also be removed immediately. This action cannot be undone."
        )
    return _confirm("Continue?", assume_yes=False, suffix=" [y/N]: ")


def _package_is_installed() -> bool:
    result = run(
        ["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}", PACKAGE_NAME],
        check=False,
    )
    return result.returncode == 0 and result.stdout.strip() == "installed"


def _remove_package(*, keep_configuration: bool) -> None:
    if not _package_is_installed():
        return
    environment = os.environ.copy()
    environment["NATBRIDGE_REMOVE_KEEP_CONFIG"] = "1" if keep_configuration else "0"
    # Keep the transaction lock while dpkg executes prerm/postrm. The
    # maintainer scripts use this marker to avoid reacquiring the same lock.
    environment[LOCK_HELD_ENV] = "1"
    result = run(
        ["/usr/bin/dpkg", "--remove", PACKAGE_NAME],
        check=False,
        env=environment,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise CommandError(f"package removal failed: {detail}")


def command_uninstall(_: argparse.Namespace) -> int:
    print("[1] Uninstall NATBridge but keep configuration")
    print("[2] Completely remove NATBridge and all data")
    selection = input("Select: ").strip()
    if selection not in {"1", "2"}:
        print("Uninstall cancelled.")
        return 1
    keep_configuration = selection == "1"
    if not _uninstall_confirmation(keep_configuration=keep_configuration):
        print("Uninstall cancelled.")
        return 1

    # Do not touch NATBridge state before dpkg has accepted the removal. If
    # dpkg is locked or otherwise fails before running prerm, the installed
    # package and all of its state remain intact.
    with locked(exclusive=True):
        _remove_package(keep_configuration=keep_configuration)
    print("NATBridge uninstalled; configuration kept." if keep_configuration else "NATBridge completely removed.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nat", description="NATBridge configuration-driven NAT manager")
    parser.add_argument("--version", action="version", version=_version_text())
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
    passwd.add_argument("state", nargs="?")
    passwd.add_argument("-y", "--yes", action="store_true")
    passwd.set_defaults(func=command_passwd)

    commands.add_parser("reload", help="explicitly apply rules.conf").set_defaults(func=command_reload)
    commands.add_parser("check", help="validate configuration and runtime").set_defaults(func=command_check)
    commands.add_parser("status", help="show configuration and runtime status").set_defaults(func=command_status)
    commands.add_parser("uninstall", help="stop, clean up, and uninstall NATBridge").set_defaults(func=command_uninstall)
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        effective_argv = sys.argv[1:] if argv is None else argv
        if effective_argv == ["--reconcile-last-good"]:
            return command_reconcile(argparse.Namespace())
        args = build_parser().parse_args(effective_argv)
        return int(args.func(args))
    except (
        ApplyError,
        CleanupError,
        CommandError,
        ConfigError,
        LifecycleError,
        TimeoutError,
        ValueError,
        OSError,
    ) as error:
        print(f"nat: {error}", file=sys.stderr)
        return 1
