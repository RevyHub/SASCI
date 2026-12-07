from datetime import datetime

from brain import paths
from brain.storage import load_json, save_json
from brain.validator import load_blueprint, validate


def load_thoughts():
    return load_json(paths.THOUGHT_FILE, [])


def save_thoughts(thoughts):
    save_json(paths.THOUGHT_FILE, thoughts)


def add_thought(thought, reason, confidence, source_memories=None):
    """Add a thought. Thinking the same thing again strengthens it (+0.05 confidence)
    instead of creating a duplicate - this is what lets beliefs form."""
    new_thought = {
        "thought": thought,
        "reason": reason,
        "confidence": confidence,
        "source_memories": source_memories or [],
        "timestamp": datetime.now().isoformat(),
        "count": 1,
    }
    if not validate(new_thought, load_blueprint(paths.blueprint("thought"))):
        return False
    thoughts = load_thoughts()
    for existing in thoughts:
        if existing.get("thought") == thought:
            existing["confidence"] = round(min(0.99, existing["confidence"] + 0.05), 2)
            existing["count"] = existing.get("count", 1) + 1
            existing["timestamp"] = new_thought["timestamp"]
            save_thoughts(thoughts)
            return True
    thoughts.append(new_thought)
    save_thoughts(thoughts)
    return True
