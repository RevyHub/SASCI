"""Tamper check: hashes every .py file so you can see if SASCI's code changed."""
import hashlib

from brain import paths
from brain.storage import load_json, save_json
from Security.security_manager import audit

SKIP = {"__pycache__", "venv", ".venv", "site-packages", ".git"}


def _hash_tree():
    out = {}
    for p in sorted(paths.ROOT.rglob("*.py")):
        if SKIP & set(p.relative_to(paths.ROOT).parts):
            continue
        out[p.relative_to(paths.ROOT).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def snapshot():
    data = _hash_tree()
    save_json(paths.INTEGRITY_FILE, data)
    audit("integrity_snapshot", files=len(data))
    return data


def verify():
    saved = load_json(paths.INTEGRITY_FILE, None)
    if saved is None:
        return {"status": "no_snapshot", "modified": [], "missing": [], "new": []}
    now = _hash_tree()
    result = {
        "modified": sorted(f for f in now if f in saved and now[f] != saved[f]),
        "missing": sorted(f for f in saved if f not in now),
        "new": sorted(f for f in now if f not in saved),
    }
    result["status"] = "ok" if not any(result.values()) else "changed"
    if result["status"] == "changed":
        audit("integrity_changed", **result)
    return result
