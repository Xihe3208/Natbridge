from pathlib import Path


CONFIG_PATH = Path("/etc/natbridge/rules.conf")
CONFIG_DIR = Path("/etc/natbridge")
STATE_DIR = Path("/var/lib/natbridge")
OWNER_ID_PATH = STATE_DIR / "owner-id"
OWNER_LABEL_BIT_PATH = STATE_DIR / "owner-label-bit"
GENERATED_DIR = STATE_DIR / "generated"
GENERATED_NFT_PATH = GENERATED_DIR / "nftables.nft"
LAST_GOOD_PATH = STATE_DIR / "last-good.conf"
ACTIVE_CONFIG_PATH = STATE_DIR / "active.conf"
LAST_GOOD_NFT_PATH = STATE_DIR / "last-good.nft"
APPLIED_STATE_PATH = STATE_DIR / "applied.json"
TRANSACTION_PATH = STATE_DIR / "transaction.json"
BACKUP_DIR = STATE_DIR / "backups"
REJECTED_DIR = STATE_DIR / "rejected"
RUN_DIR = Path("/run/natbridge")
AUTH_RUNTIME_DIR = Path("/run/natbridge-auth")
# Keep the coordination lock outside RUN_DIR: uninstall removes RUN_DIR while
# nat uninstall holds the lock across dpkg --remove and its maintainer scripts.
LOCK_PATH = Path("/run/lock/natbridge.lock")
# The maintainer scripts keep this marker from prerm entry until postrm has
# finished.  It is deliberately outside both package-owned state directories:
# prerm must leave it behind after its process exits, and postrm must be able
# to remove it after the package files have gone.
REMOVAL_MARKER_PATH = Path("/run/lock/natbridge.remove-in-progress")
LOCK_HELD_ENV = "NATBRIDGE_LOCK_HELD"
IPV4_FORWARDING_CONFIG_PATH = Path("/etc/sysctl.d/99-natbridge-ip-forward.conf")
IPV4_FORWARDING_STATE_PATH = STATE_DIR / "ip-forwarding.json"

NFT_TABLE = "natbridge"
# Marks are allocated per installation instead of reserving a globally fixed
# numeric range.  Keep the old constant as a compatibility reference for
# callers which may still import it; new plans never allocate from it.
MARK_BASE = 0x4E00
MARK_MASK = 0xFFFFFFFF
ROUTE_TABLE_BASE = 20100
RULE_PRIORITY_BASE = 12000
MAX_INTERFACES = 100

# Linux policy routing has no human-readable owner field.  Reserve a numeric
# route/rule protocol for objects created by NATBridge so cleanup can identify
# individual objects without flushing a shared table.  This value is kept in
# the private/custom part of the iproute2 protocol namespace.
ROUTING_PROTOCOL = 201
