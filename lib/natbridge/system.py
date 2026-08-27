from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import subprocess


class CommandError(RuntimeError):
    pass


IPV4_FORWARDING_PATH = Path("/proc/sys/net/ipv4/ip_forward")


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
    """Ensure the kernel can forward packets for direct DNAT mappings."""
    try:
        forwarding = IPV4_FORWARDING_PATH.read_text(encoding="ascii").strip()
    except OSError as error:
        raise CommandError(f"cannot read IPv4 forwarding state: {error}") from error
    if forwarding != "1":
        run(["/usr/sbin/sysctl", "-w", "net.ipv4.ip_forward=1"])
    try:
        forwarding = IPV4_FORWARDING_PATH.read_text(encoding="ascii").strip()
    except OSError as error:
        raise CommandError(f"cannot verify IPv4 forwarding state: {error}") from error
    if forwarding != "1":
        raise CommandError(f"IPv4 forwarding is {forwarding}, expected 1")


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
