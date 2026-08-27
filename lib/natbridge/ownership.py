"""Persistent identity used to prove ownership of kernel resources."""

from __future__ import annotations

import re
import secrets

from .paths import OWNER_ID_PATH, OWNER_LABEL_BIT_PATH


OWNER_ID_RE = re.compile(r"[0-9a-f]{32}\Z")


class OwnershipError(RuntimeError):
    pass


def validate_owner_id(value: str) -> str:
    value = value.strip().lower()
    if not OWNER_ID_RE.fullmatch(value):
        raise OwnershipError(f"invalid NATBridge resource owner identity in {OWNER_ID_PATH}")
    return value


def load_owner_id() -> str:
    try:
        return validate_owner_id(OWNER_ID_PATH.read_text(encoding="ascii"))
    except FileNotFoundError as error:
        raise OwnershipError(
            f"NATBridge resource owner identity is missing: {OWNER_ID_PATH}"
        ) from error
    except (OSError, UnicodeError) as error:
        raise OwnershipError(
            f"cannot read NATBridge resource owner identity {OWNER_ID_PATH}: {error}"
        ) from error


def create_owner_id() -> str:
    """Create an installation identity for package-install scripts."""
    return secrets.token_hex(16)


def load_label_bit() -> int:
    try:
        value = int(OWNER_LABEL_BIT_PATH.read_text(encoding="ascii").strip(), 10)
    except FileNotFoundError as error:
        raise OwnershipError(
            f"NATBridge conntrack label allocation is missing: {OWNER_LABEL_BIT_PATH}"
        ) from error
    except (OSError, UnicodeError, ValueError) as error:
        raise OwnershipError(
            f"invalid NATBridge conntrack label allocation in {OWNER_LABEL_BIT_PATH}"
        ) from error
    if not 0 <= value < 128:
        raise OwnershipError(
            f"invalid NATBridge conntrack label bit {value} in {OWNER_LABEL_BIT_PATH}"
        )
    return value


def label_name(owner_id: str) -> str:
    # conntrack-tools label names are intentionally kept short; the table
    # comment still carries the complete 128-bit installation identity.
    return f"nb{validate_owner_id(owner_id)[:16]}"
