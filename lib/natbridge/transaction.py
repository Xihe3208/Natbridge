from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import http.client
import json
from pathlib import Path
import time

from .io import atomic_write, stage_file
from .model import expand_rule
from .nft import DEFAULT_OWNER_ID, apply_nft, check_nft, generate_nft, remove_managed_table, runtime_rule_errors
from .ownership import OwnershipError, load_label_bit, load_owner_id
from .parser import Document, parse_file
from .paths import (
    ACTIVE_CONFIG_PATH,
    APPLIED_STATE_PATH,
    BACKUP_DIR,
    CONFIG_PATH,
    GENERATED_NFT_PATH,
    IPV4_FORWARDING_STATE_PATH,
    LAST_GOOD_NFT_PATH,
    LAST_GOOD_PATH,
    REJECTED_DIR,
    RUN_DIR,
    TRANSACTION_PATH,
)
from .routing import (
    RouteEntry,
    apply_plan,
    build_plan,
    deserialize_plan,
    marks,
    saved_routing_state,
    serialize_plan,
    verify_plan,
)
from .system import forwarding_state_error, run, sync_ipv4_forwarding
from .validate import ValidationReport, validate_document


class ApplyError(RuntimeError):
    pass


@dataclass(slots=True)
class Prepared:
    document: Document
    validation: ValidationReport
    plan: list[RouteEntry]
    nft_text: str
    nft_path: Path
    owner_id: str = DEFAULT_OWNER_ID


@dataclass(frozen=True, slots=True)
class _RuntimeSnapshot:
    """Persisted runtime files to put back if an apply fails."""

    applied_state: str | None
    generated_nft: str | None
    last_good_nft: str | None
    forwarding_state: str | None


def _snapshot_file(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None


def _snapshot_runtime() -> _RuntimeSnapshot:
    return _RuntimeSnapshot(
        applied_state=_snapshot_file(APPLIED_STATE_PATH),
        generated_nft=_snapshot_file(GENERATED_NFT_PATH),
        last_good_nft=_snapshot_file(LAST_GOOD_NFT_PATH),
        forwarding_state=_snapshot_file(IPV4_FORWARDING_STATE_PATH),
    )


def _restore_file(path: Path, content: str | None, *, mode: int) -> None:
    if content is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write(path, content, mode=mode)


def prepare(document: Document, previous_plan: list[RouteEntry] | None = None) -> Prepared:
    owner_id = load_owner_id()
    validation = validate_document(document, require_interfaces=True)
    if not validation.ok:
        raise ApplyError("validation failed:\n" + "\n".join(validation.errors))
    _prevalidate_auth_listeners(document, validation.interfaces)
    plan = build_plan(document, validation.interfaces, previous_plan=previous_plan)
    nft_text = generate_nft(
        document,
        marks(plan),
        validation.interfaces,
        owner_id,
        load_label_bit(),
    )
    nft_path = stage_file(RUN_DIR, "candidate.nft", nft_text)
    try:
        check_nft(nft_path)
    except Exception:
        nft_path.unlink(missing_ok=True)
        raise
    return Prepared(document, validation, plan, nft_text, nft_path, owner_id)


def check_candidate(document: Document) -> tuple[ValidationReport, list[RouteEntry]]:
    """Perform all non-mutating candidate checks, including nft syntax validation."""
    previous_plan, _ = saved_routing_state(strict=True)
    prepared = prepare(document, previous_plan=previous_plan)
    try:
        return prepared.validation, prepared.plan
    finally:
        prepared.nft_path.unlink(missing_ok=True)


def _prevalidate_auth_listeners(document: Document, addresses: dict[str, object]) -> None:
    protected = {
        (rule.public_ip, rule.public_port)
        for configured in document.rules
        for rule in expand_rule(configured, addresses)
        if rule.password
    }
    if not protected:
        return
    pid_result = run(
        ["/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "natbridge-auth.service"],
        check=False,
    )
    current_pid = pid_result.stdout.strip()
    sockets = run(["/usr/bin/ss", "-H", "-ltnp"]).stdout.splitlines()
    conflicts: list[str] = []
    for line in sockets:
        fields = line.split()
        if len(fields) < 4:
            continue
        local = fields[3]
        try:
            address, port_text = local.rsplit(":", 1)
            port = int(port_text)
        except ValueError:
            continue
        address = address.strip("[]")
        process = " ".join(fields[5:])
        owned_by_current_auth = current_pid and f"pid={current_pid}," in process
        for public_ip, public_port in protected:
            wildcard = address in {"0.0.0.0", "::", "*"}
            if port == public_port and (address == public_ip or wildcard) and not owned_by_current_auth:
                conflicts.append(f"{public_ip}:{public_port} is already listened on by {process or 'another process'}")
    if conflicts:
        raise ApplyError("authentication listener preflight failed:\n" + "\n".join(conflicts))


def _forwarding_required(document: Document) -> bool:
    return any(not rule.password for rule in document.rules)


def _sync_forwarding(document: Document) -> None:
    sync_ipv4_forwarding(required=_forwarding_required(document))


def _state() -> dict[str, object]:
    try:
        payload = json.loads(APPLIED_STATE_PATH.read_text(encoding="utf-8"))
        return payload if isinstance(payload, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _write_state(
    document: Document,
    plan: list[RouteEntry],
    owner_id: str | None = None,
    owned_routes: list[dict[str, object]] | None = None,
) -> None:
    payload = {
        "owner_id": owner_id if owner_id is not None else load_owner_id(),
        "digest": document.digest,
        "applied_at": datetime.now(timezone.utc).isoformat(),
        "routing": serialize_plan(plan),
        "owned_routes": owned_routes or [],
    }
    atomic_write(APPLIED_STATE_PATH, json.dumps(payload, indent=2) + "\n", mode=0o600)


def _restart_auth() -> None:
    run(["/usr/bin/systemctl", "restart", "natbridge-auth.service"])
    active = run(
        ["/usr/bin/systemctl", "is-active", "natbridge-auth.service"],
        check=False,
    )
    if active.stdout.strip() != "active":
        raise ApplyError("authentication gateway did not become active")


def _verify_auth(document: Document, addresses: dict[str, object]) -> list[str]:
    errors: list[str] = []
    for configured in document.rules:
        for rule in expand_rule(configured, addresses):
            if not rule.password:
                continue
            deadline = time.monotonic() + 5
            while True:
                connection: http.client.HTTPConnection | None = None
                try:
                    connection = http.client.HTTPConnection(rule.public_ip, rule.public_port, timeout=2)
                    connection.request("GET", "/")
                    response = connection.getresponse()
                    response.read()
                    if response.status != 401:
                        errors.append(f"{rule.key_text}: expected auth HTTP 401, got {response.status}")
                    break
                except OSError as error:
                    if time.monotonic() >= deadline:
                        errors.append(f"{rule.key_text}: auth listener unavailable: {error}")
                        break
                    time.sleep(0.05)
                finally:
                    if connection is not None:
                        connection.close()
    return errors


def verify_runtime(document: Document, plan: list[RouteEntry]) -> list[str]:
    errors: list[str] = []
    validation = validate_document(document, require_interfaces=True)
    if not validation.ok:
        errors.extend(validation.errors)
    else:
        try:
            owner_id = load_owner_id()
        except OwnershipError as error:
            errors.append(str(error))
        else:
            errors.extend(runtime_rule_errors(document, marks(plan), validation.interfaces, owner_id))
    errors.extend(verify_plan(plan))
    errors.extend(_verify_auth(document, validation.interfaces))
    forwarding_error = forwarding_state_error(required=_forwarding_required(document))
    if forwarding_error:
        errors.append(forwarding_error)
    return errors


def _backup_successful(document: Document | None) -> Path | None:
    if document is None:
        return None
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    existing = sorted(BACKUP_DIR.glob("rules.conf.*"))
    if existing:
        try:
            if parse_file(existing[-1]).digest == document.digest:
                return
        except Exception:
            pass
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = BACKUP_DIR / f"rules.conf.{stamp}.{document.digest[:8]}"
    atomic_write(target, document.render(), mode=0o600)
    existing = sorted(BACKUP_DIR.glob("rules.conf.*"))
    for old in existing[:-5]:
        old.unlink()
    return target


def _save_rejected(document: Document, reason: str) -> Path:
    REJECTED_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = REJECTED_DIR / f"rules.conf.{stamp}.{document.digest[:8]}.rejected"
    atomic_write(path, document.render() + f"# rejected: {reason}\n", mode=0o600)
    return path


def reject_raw_and_restore(raw: str, reason: str) -> Path:
    REJECTED_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = REJECTED_DIR / f"rules.conf.{stamp}.invalid.rejected"
    suffix = "" if raw.endswith("\n") else "\n"
    atomic_write(path, raw + suffix + f"# rejected: {reason.replace(chr(10), '; ')}\n", mode=0o600)
    if LAST_GOOD_PATH.exists():
        atomic_write(CONFIG_PATH, LAST_GOOD_PATH.read_text(encoding="utf-8"))
    return path


def _routing_state() -> tuple[list[RouteEntry], list[dict[str, object]] | None]:
    return saved_routing_state()


def _restore_old(
    old_document: Document | None,
    old_plan: list[RouteEntry],
    failed_plan: list[RouteEntry] | None = None,
    old_owned_routes: list[dict[str, object]] | None = None,
    failed_owned_routes: list[dict[str, object]] | None = None,
    runtime_snapshot: _RuntimeSnapshot | None = None,
) -> list[str]:
    errors: list[str] = []
    if old_document is None:
        # A first deployment has no last-good snapshot to restore, but any
        # resources created before the failure still need to be removed.  Do
        # not leave an orphaned policy rule, route, nftables table, listener,
        # or active.conf behind just because there is no rollback target.
        try:
            run(["/usr/bin/systemctl", "stop", "natbridge-auth.service"], check=False)
        except Exception as error:
            errors.append(f"stop authentication gateway: {error}")
        try:
            remove_managed_table()
        except Exception as error:
            errors.append(f"clear failed nftables state: {error}")
        try:
            apply_plan(
                [],
                legacy_plan=failed_plan,
                owned_routes=failed_owned_routes,
            )
        except Exception as error:
            errors.append(f"clear failed policy routing state: {error}")
        try:
            ACTIVE_CONFIG_PATH.unlink(missing_ok=True)
        except Exception as error:
            errors.append(f"clear active configuration: {error}")
        try:
            sync_ipv4_forwarding(required=False)
        except Exception as error:
            errors.append(f"clear IPv4 forwarding state: {error}")
        return errors
    try:
        atomic_write(CONFIG_PATH, old_document.render())
        atomic_write(ACTIVE_CONFIG_PATH, old_document.render(), mode=0o640)
    except Exception as error:
        errors.append(f"restore configuration: {error}")
    try:
        _restart_auth()
    except Exception as error:
        errors.append(f"restore authentication gateway: {error}")
    try:
        rollback_cleanup_plan = list(old_plan)
        rollback_cleanup_plan.extend(failed_plan or [])
        if old_owned_routes is None:
            rollback_owned_routes = None
        else:
            rollback_owned_routes = list(old_owned_routes)
            rollback_owned_routes.extend(failed_owned_routes or [])
        apply_plan(
            old_plan,
            legacy_plan=rollback_cleanup_plan,
            owned_routes=rollback_owned_routes,
        )
    except Exception as error:
        errors.append(f"restore policy routing: {error}")
    if runtime_snapshot is not None:
        try:
            _restore_file(
                LAST_GOOD_NFT_PATH,
                runtime_snapshot.last_good_nft,
                mode=0o600,
            )
        except Exception as error:
            errors.append(f"restore last-good nft: {error}")
    try:
        if LAST_GOOD_NFT_PATH.exists():
            apply_nft(LAST_GOOD_NFT_PATH)
        else:
            remove_managed_table()
    except Exception as error:
        errors.append(f"restore nftables: {error}")
    try:
        _sync_forwarding(old_document)
    except Exception as error:
        errors.append(f"restore IPv4 forwarding state: {error}")
    if runtime_snapshot is not None:
        persisted_files = (
            (GENERATED_NFT_PATH, runtime_snapshot.generated_nft, 0o640, "generated nft"),
            (APPLIED_STATE_PATH, runtime_snapshot.applied_state, 0o600, "applied state"),
            (
                IPV4_FORWARDING_STATE_PATH,
                runtime_snapshot.forwarding_state,
                0o600,
                "IPv4 forwarding ownership state",
            ),
        )
        for path, content, mode, label in persisted_files:
            try:
                _restore_file(path, content, mode=mode)
            except Exception as error:
                errors.append(f"restore {label}: {error}")
    if not errors:
        errors.extend(verify_runtime(old_document, old_plan))
    return errors


def commit(
    document: Document,
    *,
    config_already_written: bool,
    expected_config_text: str | None = None,
) -> list[str]:
    old_document = parse_file(LAST_GOOD_PATH) if LAST_GOOD_PATH.exists() else None
    old_plan, old_owned_routes = _routing_state()
    try:
        prepared = prepare(document, previous_plan=old_plan)
    except Exception as error:
        rejected = _save_rejected(document, str(error).replace("\n", "; "))
        if old_document is not None:
            atomic_write(CONFIG_PATH, old_document.render())
        raise ApplyError(
            f"candidate rejected before apply: {error}\n"
            f"rejected candidate: {rejected}\n"
            "last-good configuration restored; runtime was not changed"
        ) from error
    if expected_config_text is not None:
        current_text = CONFIG_PATH.read_text(encoding="utf-8")
        if current_text != expected_config_text:
            rejected = _save_rejected(document, "rules.conf changed concurrently")
            prepared.nft_path.unlink(missing_ok=True)
            raise ApplyError(
                "rules.conf changed during the operation; no runtime state was changed\n"
                f"rejected candidate: {rejected}"
            )
    journal = {
        "candidate": document.digest,
        "previous": old_document.digest if old_document else None,
        "phase": "prepared",
    }
    runtime_snapshot = _snapshot_runtime()
    atomic_write(TRANSACTION_PATH, json.dumps(journal, indent=2) + "\n", mode=0o600)
    try:
        if not config_already_written:
            atomic_write(CONFIG_PATH, document.render())
        atomic_write(ACTIVE_CONFIG_PATH, document.render(), mode=0o640)
        journal["phase"] = "applying"
        atomic_write(TRANSACTION_PATH, json.dumps(journal, indent=2) + "\n", mode=0o600)

        _sync_forwarding(document)
        _restart_auth()
        created_routes = apply_plan(
            prepared.plan,
            legacy_plan=old_plan,
            owned_routes=old_owned_routes,
        )
        apply_nft(prepared.nft_path)
        errors = verify_runtime(document, prepared.plan)
        if errors:
            raise ApplyError("final runtime verification failed:\n" + "\n".join(errors))

        atomic_write(LAST_GOOD_PATH, document.render(), mode=0o600)
        atomic_write(LAST_GOOD_NFT_PATH, prepared.nft_text, mode=0o600)
        atomic_write(GENERATED_NFT_PATH, prepared.nft_text)
        _write_state(
            document,
            prepared.plan,
            prepared.owner_id,
            created_routes if isinstance(created_routes, list) else [],
        )
        _backup_successful(old_document)
        TRANSACTION_PATH.unlink(missing_ok=True)
        return prepared.validation.warnings
    except Exception as error:
        rejected = _save_rejected(document, str(error).replace("\n", "; "))
        rollback_errors = _restore_old(
            old_document,
            old_plan,
            prepared.plan,
            old_owned_routes,
            created_routes if "created_routes" in locals() else [],
            runtime_snapshot,
        )
        if not rollback_errors:
            TRANSACTION_PATH.unlink(missing_ok=True)
        detail = f"apply failed: {error}\nrejected candidate: {rejected}"
        if rollback_errors:
            detail += "\nrollback errors:\n" + "\n".join(rollback_errors)
        else:
            detail += (
                "\nprevious last-good state restored"
                if old_document is not None
                else "\nfailed runtime state cleaned; no last-good configuration existed"
            )
        raise ApplyError(detail) from error
    finally:
        prepared.nft_path.unlink(missing_ok=True)


def reconcile_last_good() -> str:
    if not LAST_GOOD_PATH.exists():
        raise ApplyError("no last-good configuration is available")
    document = parse_file(LAST_GOOD_PATH)
    state = _state()
    saved_plan, saved_owned_routes = _routing_state()
    runtime_snapshot = _snapshot_runtime()
    prepared: Prepared | None = None
    created_routes: list[dict[str, object]] = []
    journal = {
        "operation": "reconcile",
        "candidate": document.digest,
        "previous": state.get("digest", document.digest),
        "phase": "prepared",
    }
    journal_written = False
    try:
        # The journal must exist before forwarding reconciliation because the
        # ownership file can be written before sysctl succeeds.
        atomic_write(TRANSACTION_PATH, json.dumps(journal, indent=2) + "\n", mode=0o600)
        journal_written = True

        # Always reconcile forwarding first. This also removes the static
        # sysctl file left by releases predating ownership tracking when no
        # direct rule is present, even if all other runtime state already
        # matches.
        _sync_forwarding(document)
        if state.get("digest") == document.digest and not verify_runtime(document, saved_plan):
            TRANSACTION_PATH.unlink(missing_ok=True)
            return document.digest

        prepared = prepare(document, previous_plan=saved_plan)
        journal["phase"] = "applying"
        atomic_write(TRANSACTION_PATH, json.dumps(journal, indent=2) + "\n", mode=0o600)
        atomic_write(ACTIVE_CONFIG_PATH, document.render(), mode=0o640)
        _restart_auth()
        created_routes = apply_plan(
            prepared.plan,
            legacy_plan=saved_plan,
            owned_routes=saved_owned_routes,
        )
        apply_nft(prepared.nft_path)
        errors = verify_runtime(document, prepared.plan)
        if errors:
            raise ApplyError("reconcile verification failed:\n" + "\n".join(errors))
        atomic_write(LAST_GOOD_NFT_PATH, prepared.nft_text, mode=0o600)
        atomic_write(GENERATED_NFT_PATH, prepared.nft_text)
        _write_state(
            document,
            prepared.plan,
            prepared.owner_id,
            created_routes if isinstance(created_routes, list) else [],
        )
        TRANSACTION_PATH.unlink(missing_ok=True)
        return document.digest
    except Exception as error:
        rollback_errors: list[str] = []
        if journal_written:
            journal["phase"] = "rolling-back"
            try:
                atomic_write(TRANSACTION_PATH, json.dumps(journal, indent=2) + "\n", mode=0o600)
            except Exception as journal_error:
                rollback_errors.append(f"record rollback state: {journal_error}")
            rollback_errors.extend(
                _restore_old(
                    document,
                    saved_plan,
                    prepared.plan if prepared is not None else [],
                    saved_owned_routes,
                    created_routes,
                    runtime_snapshot,
                )
            )
            if not rollback_errors:
                TRANSACTION_PATH.unlink(missing_ok=True)
        if rollback_errors:
            detail = (
                f"reconcile failed: {error}\n"
                "rollback errors:\n"
                + "\n".join(rollback_errors)
            )
        elif journal_written:
            detail = f"reconcile failed: {error}\nlast-good runtime restored"
        else:
            detail = f"reconcile failed before runtime changes: {error}"
        raise ApplyError(detail) from error
    finally:
        if prepared is not None:
            prepared.nft_path.unlink(missing_ok=True)
