"""Permission checks + audit trail. Everything risky asks this module first."""
import json
from datetime import datetime

from brain import paths
from brain.storage import load_json
from brain.logs.logger import append_line


def permission(name, default=False):
    return bool(load_json(paths.PERMISSIONS_FILE, {}).get(name, default))


def feature(name, default=True):
    return bool(load_json(paths.FEATURES_FILE, {}).get(name, default))


def network_allowed(domain):
    """True only if internet is on in BOTH settings files AND the domain is allow-listed."""
    net = load_json(paths.NETWORK_FILE, {})
    if not (net.get("internet_enabled") and permission("can_access_internet")):
        return False
    domain = domain.lower()
    return any(domain == d or domain.endswith("." + d) for d in net.get("allowed_domains", []))


def audit(event, **details):
    """Append one JSON line to Security/audit.log."""
    record = {"time": datetime.now().isoformat(timespec="seconds"), "event": event, **details}
    append_line(paths.AUDIT_LOG, json.dumps(record, default=str))
