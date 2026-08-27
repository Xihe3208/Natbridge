"""Shared NATBridge service, networking, and runtime-data cleanup."""

from __future__ import annotations

import argparse
import os
import shutil
from pathlib import Path

from .io import locked
from .nft import remove_managed_table
from .ownership import OwnershipError, label_name, load_label_bit, load_owner_id
from .paths import (
    AUTH_RUNTIME_DIR,
    CONFIG_DIR,
    OWNER_ID_PATH,
    OWNER_LABEL_BIT_PATH,
    LOCK_HELD_ENV,
    RUN_DIR,
    STATE_DIR,
)
from .routing import cleanup_owned, saved_routing_state
from .system import run, sync_ipv4_forwarding


SERVICE_UNITS = (
    "natbridge-auth.service",
    "natbridge-reconcile.timer",
    "natbridge.service",
)
CONNTRACK_PATH = "/usr/sbin/conntrack"
class CleanupError(RuntimeError):
    pass


def _missing_unit(result: object) -> bool:
    stderr = getattr(result, "stderr", "")
    stdout = getattr(result, "stdout", "")
    detail = f"{stderr}\n{stdout}".lower()
    return any(
        phrase in detail
        for phrase in (
            "not loaded",
            "not found",
            "not-found",
            "no such file",
            "not installed",
            "does not exist",
        )
    )


def stop_services() -> list[str]:
    """Stop and disable NATBridge units, ignoring already absent units."""
    errors: list[str] = []
    # Disable the reconcile timer before stopping the service it can trigger.
    # Otherwise a timer event already queued while cleanup starts can restore
    # runtime state after the networking cleanup has completed.
    for unit in ("natbridge-reconcile.timer",):
        try:
            result = run(["/usr/bin/systemctl", "disable", unit], check=False)
        except OSError as error:
            errors.append(f"disable {unit}: {error}")
            continue
        if result.returncode and not _missing_unit(result):
            errors.append(f"disable {unit}: {result.stderr.strip() or result.stdout.strip()}")

    for unit in ("natbridge-reconcile.timer", "natbridge.service", "natbridge-auth.service"):
        try:
            result = run(["/usr/bin/systemctl", "stop", unit], check=False)
        except OSError as error:
            errors.append(f"stop {unit}: {error}")
            continue
        if result.returncode and not _missing_unit(result):
            errors.append(f"stop {unit}: {result.stderr.strip() or result.stdout.strip()}")

    for unit in ("natbridge-auth.service",):
        try:
            result = run(["/usr/bin/systemctl", "disable", unit], check=False)
        except OSError as error:
            errors.append(f"disable {unit}: {error}")
            continue
        if result.returncode and not _missing_unit(result):
            errors.append(f"disable {unit}: {result.stderr.strip() or result.stdout.strip()}")
    return errors


def _clear_conntrack_state() -> list[str]:
    """Delete only entries carrying this installation's conntrack label."""
    errors: list[str] = []
    try:
        owner_id = load_owner_id()
        load_label_bit()
    except OwnershipError:
        # A pre-ownership installation has no safe way to identify its old
        # conntrack entries. Never fall back to matching the legacy marks.
        return errors
    try:
        result = run(
            [CONNTRACK_PATH, "-D", "--label", label_name(owner_id)],
            check=False,
        )
    except FileNotFoundError:
        # Older/manual installations may not have conntrack-tools. The
        # nftables table and policy state are still cleaned below.
        return errors
    except OSError as error:
        errors.append(f"clear NATBridge conntrack state: {error}")
        return errors
    if result.returncode and result.stderr.strip() and "0 flow entries" not in result.stderr.lower():
        errors.append(f"clear NATBridge conntrack state: {result.stderr.strip()}")
    return errors


def cleanup_network() -> list[str]:
    """Remove only the nftables table and policy-routing resources owned by NATBridge."""
    errors: list[str] = []
    try:
        errors.extend(_clear_conntrack_state())
    except Exception as error:
        errors.append(f"clear NATBridge conntrack state: {error}")
    try:
        remove_managed_table()
    except Exception as error:
        errors.append(f"remove NATBridge nftables table: {error}")
    try:
        legacy_plan, legacy_routes = saved_routing_state()
        cleanup_owned(legacy_plan=legacy_plan, owned_routes=legacy_routes)
    except Exception as error:
        errors.append(f"remove NATBridge policy routing: {error}")
    try:
        # This releases only a forwarding change recorded as NATBridge-owned;
        # it never forces an administrator's pre-existing 1 back to 0.
        sync_ipv4_forwarding(required=False)
    except Exception as error:
        errors.append(f"remove NATBridge IPv4 forwarding state: {error}")
    return errors


def _remove_children_except(directory: Path, preserved: set[Path]) -> None:
    if not directory.exists():
        return
    for child in directory.iterdir():
        if child in preserved:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink(missing_ok=True)


def remove_runtime_data(*, keep_configuration: bool, preserve_ownership: bool = False) -> None:
    """Remove generated/transaction/runtime data, optionally preserving config and secret."""
    if RUN_DIR.exists():
        shutil.rmtree(RUN_DIR)
    if AUTH_RUNTIME_DIR.exists():
        shutil.rmtree(AUTH_RUNTIME_DIR)

    if not keep_configuration:
        if CONFIG_DIR.exists():
            shutil.rmtree(CONFIG_DIR)
        if STATE_DIR.exists():
            if preserve_ownership:
                for child in list(STATE_DIR.iterdir()):
                    if child not in {OWNER_ID_PATH, OWNER_LABEL_BIT_PATH}:
                        if child.is_dir() and not child.is_symlink():
                            shutil.rmtree(child)
                        else:
                            child.unlink(missing_ok=True)
            else:
                shutil.rmtree(STATE_DIR)
        return

    # rules.conf and natbridge.conf are the only persistent configuration
    # under /etc/natbridge. The auth secret is long-lived configuration; all
    # active/last-good/generated/backup/rejected/applied files are runtime state.
    secret = STATE_DIR / "auth" / "secret"
    if STATE_DIR.exists():
        auth_dir = secret.parent
        _remove_children_except(auth_dir, {secret})
        for child in list(STATE_DIR.iterdir()):
            if child != auth_dir and not (
                preserve_ownership and child in {OWNER_ID_PATH, OWNER_LABEL_BIT_PATH}
            ):
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink(missing_ok=True)
    if secret.exists():
        secret.chmod(0o600)


def cleanup_for_uninstall(*, keep_configuration: bool) -> None:
    """Stop services and clear all NATBridge runtime state before package removal."""
    errors = stop_services()
    errors.extend(cleanup_network())
    if errors:
        raise CleanupError("NATBridge cleanup failed:\n" + "\n".join(errors))
    # Keep the owner identity until the package's postrm removes its
    # conntrack-label map entry. This also lets dpkg invoke prerm cleanup a
    # second time without losing the identity needed for ownership checks.
    remove_runtime_data(keep_configuration=keep_configuration, preserve_ownership=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Clean NATBridge runtime state")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--keep-config", action="store_true")
    mode.add_argument("--remove-all", action="store_true")
    args = parser.parse_args(argv)
    keep_configuration = args.keep_config
    if os.environ.get(LOCK_HELD_ENV) == "1":
        cleanup_for_uninstall(keep_configuration=keep_configuration)
    else:
        with locked(exclusive=True):
            cleanup_for_uninstall(keep_configuration=keep_configuration)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
