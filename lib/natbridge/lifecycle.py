"""Package-lifecycle barriers for operations which can apply runtime state."""

from __future__ import annotations

from .paths import REMOVAL_MARKER_PATH
from .system import run


PACKAGE_NAME = "natbridge"
_REMOVAL_REQUESTS = {"deinstall", "purge"}
_COMPLETED_STATES = {"config-files", "not-installed"}


class LifecycleError(RuntimeError):
    """The package lifecycle does not permit applying NATBridge state."""


class RemovalInProgressError(LifecycleError):
    """The package manager is between prerm and postrm."""


def _package_status() -> str | None:
    """Return dpkg's three-field status, or None when the package is absent."""
    result = run(
        ["/usr/bin/dpkg-query", "-W", "-f=${Status}", PACKAGE_NAME],
        check=False,
    )
    if result.returncode == 0:
        status = result.stdout.strip()
        if len(status.split()) != 3:
            raise LifecycleError(f"invalid dpkg status for {PACKAGE_NAME}: {status or 'empty'}")
        return status

    detail = f"{result.stderr}\n{result.stdout}".lower()
    if any(
        phrase in detail
        for phrase in (
            "no packages found",
            "no package named",
            "is not installed",
            "no such package",
        )
    ):
        return None
    raise LifecycleError(
        "cannot determine NATBridge package state: "
        + (result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}")
    )


def _status_fields(status: str) -> tuple[str, str, str] | None:
    fields = status.split()
    if len(fields) != 3:
        return None
    return fields[0], fields[1], fields[2]


def _removal_pending(status: str | None) -> bool:
    if status is None:
        return False
    fields = _status_fields(status)
    if fields is None:
        raise LifecycleError(f"invalid dpkg status for {PACKAGE_NAME}: {status}")
    desired, _error, state = fields
    return desired in _REMOVAL_REQUESTS and state not in _COMPLETED_STATES


def _fully_installed(status: str | None) -> bool:
    return status == "install ok installed"


def _clear_stale_marker() -> None:
    try:
        REMOVAL_MARKER_PATH.unlink(missing_ok=True)
    except OSError as error:
        raise LifecycleError(
            f"cannot clear stale NATBridge removal marker {REMOVAL_MARKER_PATH}: {error}"
        ) from error


def ensure_reload_allowed() -> None:
    """Reject reload/reconcile unless the package is fully installed.

    The marker closes the interval between prerm and postrm.  The dpkg state
    check also closes the interval for a reload process which started before
    removal, waited for the global lock, and only acquired it after postrm
    released the lock.  A marker left by an interrupted lifecycle is cleared
    only after the locked caller observes that no active package removal can
    still be using the installed package.
    """
    marker_exists = REMOVAL_MARKER_PATH.exists()
    status = _package_status()

    if marker_exists:
        if _removal_pending(status):
            raise RemovalInProgressError(
                "NATBridge package removal is in progress; reload is temporarily disabled"
            )
        # A fully installed package means the marker is from an interrupted or
        # otherwise stale lifecycle.  A completed/absent package cannot run a
        # package-provided reload, so its marker is also safe to retire.
        _clear_stale_marker()

    if not _fully_installed(status):
        if _removal_pending(status):
            raise RemovalInProgressError(
                "NATBridge package removal is in progress; reload is temporarily disabled"
            )
        state = status or "not installed"
        raise LifecycleError(
            f"NATBridge package is not fully installed ({state}); reload is disabled"
        )
