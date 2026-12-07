from datetime import datetime

from brain import paths
from brain.storage import load_json, save_json
from brain.validator import load_blueprint, validate

MAX_ENTRIES = 500


def load_journal():
    return load_json(paths.JOURNAL_FILE, [])


def add_entry(text, mood="content", kind="note"):
    entry = {"entry": text, "mood": mood, "kind": kind, "timestamp": datetime.now().isoformat()}
    if not validate(entry, load_blueprint(paths.blueprint("journal"))):
        return False
    entries = load_journal()
    entries.append(entry)
    save_json(paths.JOURNAL_FILE, entries[-MAX_ENTRIES:])
    return True
