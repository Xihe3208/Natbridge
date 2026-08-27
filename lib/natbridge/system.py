from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import subprocess

from .io import atomic_write
from .paths import IPV4_FORWARDING_CONFIG_PATH, IPV4_FORWARDING_STATE_PATH


class CommandError(RuntimeError):
    pass


IPV4_FORWARDING_PATH = Path("/proc/sys/net/ipv4/ip_forward")
IPV4_FORWARDING_SYSCTL = "net.ipv4.ip_forward"
IPV4_FORWARDING_CONFIG = "net.ipv4.ip_forward = 1\n"


def run(
    argv: list[str],
    *,
    check: bool = True,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(argv, input=input_text, text=True, capture_output=True, env=env)
    if check and result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise CommandError(f"{' '.join(argv)}: {detail}")
    return result


def ensure_ipv4_forwarding() -> None:
    """Ensure the kernel can forward packets for a direct DNAT mapping."""
    if read_ipv4_forwarding() != "1":
        _set_ipv4_forwarding("1")


def read_ipv4_forwarding() -> str:
    try:
        return IPV4_FORWARDING_PATH.read_text(encoding="ascii").strip()
    except OSError as error:
        raise CommandError(f"cannot read IPv4 forwarding state: {error}") from error


def _set_ipv4_forwarding(value: str) -> None:
    run(["/usr/sbin/sysctl", "-w", f"{IPV4_FORWARDING_SYSCTL}={value}"])
    forwarding = read_ipv4_forwarding()
    if forwarding != value:
        raise CommandError(f"IPv4 forwarding is {forwarding}, expected {value}")


def _read_forwarding_state() -> dict[str, object]:
    try:
        state = json.loads(IPV4_FORWARDING_STATE_PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    return state if isinstance(state, dict) else {}


def _write_forwarding_state(state: dict[str, object]) -> None:
    atomic_write(
        IPV4_FORWARDING_STATE_PATH,
        json.dumps(state, indent=2) + "\n",
        mode=0o600,
    )


def _config_is_ours() -> bool:
    try:
        return (
            IPV4_FORWARDING_CONFIG_PATH.read_text(encoding="ascii")
            == IPV4_FORWARDING_CONFIG
        )
    except FileNotFoundError:
        return False
    except OSError as error:
        raise CommandError(
            f"cannot inspect {IPV4_FORWARDING_CONFIG_PATH}: {error}"
        ) from error


def _create_forwarding_config() -> None:
    atomic_write(IPV4_FORWARDING_CONFIG_PATH, IPV4_FORWARDING_CONFIG, mode=0o644)


def _remove_owned_forwarding_config() -> None:
    # Do not remove a file that an administrator or another package changed
    # after NATBridge created it. An exact match is still removed to clean up
    # the file left by pre-lifecycle NATBridge releases.
    if _config_is_ours():
        IPV4_FORWARDING_CONFIG_PATH.unlink(missing_ok=True)


def sync_ipv4_forwarding(*, required: bool) -> None:
    """Apply the desired forwarding state while tracking NATBridge ownership.

    The state file records whether NATBridge changed a pre-existing runtime
    value from 0 to 1. On release we only write 0 for that tracked change;
    an already-enabled system is left enabled. The dedicated sysctl file is
    created only while a direct (pw:n) mapping is active.
    """
    state = _read_forwarding_state()
    active = bool(state.get("active"))

    if required:
        if not active:
            current = read_ipv4_forwarding()
            config_owned = not IPV4_FORWARDING_CONFIG_PATH.exists() or _config_is_ours()
            state = {
                "version": 1,
                "active": True,
                "previous_runtime": current,
                "runtime_owned": current != "1",
                "config_owned": config_owned,
            }
            # Persist ownership before making either external change so a
            # crash between the two operations remains recoverable.
            _write_forwarding_state(state)
        else:
            config_owned = bool(state.get("config_owned"))
            if not config_owned and _config_is_ours():
                config_owned = True
                state["config_owned"] = True

        if bool(state.get("runtime_owned")) and read_ipv4_forwarding() != "1":
            _set_ipv4_forwarding("1")
        elif read_ipv4_forwarding() != "1":
            # This covers an externally changed setting while the mapping is
            # active. NATBridge must restore the required operational state,
            # but does not claim ownership of that external change.
            _set_ipv4_forwarding("1")

        if bool(state.get("config_owned")):
            if IPV4_FORWARDING_CONFIG_PATH.exists():
                if not _config_is_ours():
                    # An administrator or another package took over the
                    # path; preserve it and stop claiming its ownership.
                    state["config_owned"] = False
            else:
                _create_forwarding_config()
        _write_forwarding_state(state)
        return

    if active:
        if bool(state.get("runtime_owned")) and read_ipv4_forwarding() == "1":
            _set_ipv4_forwarding("0")
        _remove_owned_forwarding_config()
        IPV4_FORWARDING_STATE_PATH.unlink(missing_ok=True)
        return

    # This is the migration path for the static sysctl file shipped by old
    # releases, which had no ownership metadata.
    _remove_owned_forwarding_config()


def forwarding_state_error(*, required: bool) -> str | None:
    """Return an operational error without changing system state."""
    try:
        forwarding = read_ipv4_forwarding()
    except CommandError as error:
        return str(error)
    if required and forwarding != "1":
        return f"IPv4 forwarding is {forwarding}, expected 1 for direct pw:n mappings"
    return None


@dataclass(frozen=True, slots=True)
class InterfaceAddress:
    interface: str
    address: str
    prefixlen: int
    up: bool


def ipv4_interfaces() -> dict[str, InterfaceAddress]:
    result = run(["/usr/sbin/ip", "-j", "-4", "address", "show"])
    output: dict[str, InterfaceAddress] = {}
    for interface in json.loads(result.stdout):
        if interface.get("ifname") == "lo":
            continue
        up = "UP" in interface.get("flags", [])
        if not up:
            continue
        for address in interface.get("addr_info", []):
            if address.get("family") != "inet":
                continue
            local = address.get("local")
            if not local:
                continue
            prefixlen = int(address["prefixlen"])
            if validate_ip_text(local, public=False):
                continue
            # ip(8) reports the subnet broadcast separately.  Reject an
            # address which is itself the broadcast for its assigned prefix.
            network = ipaddress.IPv4Network(f"{local}/{prefixlen}", strict=False)
            is_broadcast = address.get("broadcast") == local or (
                prefixlen < 31 and ipaddress.IPv4Address(local) == network.broadcast_address
            )
            if is_broadcast:
                continue
            output[local] = InterfaceAddress(
                interface=interface["ifname"],
                address=local,
                prefixlen=prefixlen,
                up=up,
            )
    return output


def validate_ip_text(value: str, *, public: bool) -> str | None:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return "must be a valid IPv4 address"
    if (
        address.is_unspecified
        or address.is_multicast
        or address.is_loopback
        or address.is_reserved
        or address == ipaddress.IPv4Address("255.255.255.255")
    ):
        return "cannot be unspecified, multicast, loopback, or reserved"
    if address.is_link_local:
        return "cannot be link-local"
    return None
