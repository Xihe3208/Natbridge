from pathlib import Path


CONFIG_PATH = Path("/etc/nat-forward/rules.conf")
GENERATED_NFT_PATH = Path("/etc/nftables.d/20-nat-forward.nft")
STATE_DIR = Path("/var/lib/nat-forward")
LAST_GOOD_PATH = STATE_DIR / "last-good.conf"
ACTIVE_CONFIG_PATH = STATE_DIR / "active.conf"
LAST_GOOD_NFT_PATH = STATE_DIR / "last-good.nft"
APPLIED_STATE_PATH = STATE_DIR / "applied.json"
TRANSACTION_PATH = STATE_DIR / "transaction.json"
BACKUP_DIR = STATE_DIR / "backups"
REJECTED_DIR = STATE_DIR / "rejected"
LOCK_PATH = Path("/run/lock/nat-forward.lock")

NFT_TABLE = "nat_forward"
MARK_BASE = 0x4E00
ROUTE_TABLE_BASE = 20100
RULE_PRIORITY_BASE = 12000
MAX_INTERFACES = 100
