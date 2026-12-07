"""Tiny file logger (respects features.json -> logging_enabled)."""
from datetime import datetime

from brain import paths
from brain.storage import load_json

MAX_LOG_BYTES = 1_000_000


def append_line(path, text):
    """Append one line to a log file, rotating it at ~1 MB. Never raises."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > MAX_LOG_BYTES:
            path.replace(path.with_name(path.name + ".1"))
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    except OSError:
        pass


def log(message, level="INFO"):
    if not load_json(paths.FEATURES_FILE, {}).get("logging_enabled", True):
        return
    stamp = datetime.now().isoformat(timespec="seconds")
    append_line(paths.BRAIN_LOG, f"{stamp} [{level}] {message}")
