from datetime import datetime

from brain import paths
from brain.storage import load_json, save_json
from brain.thought_manager import load_thoughts
from brain.validator import load_blueprint, validate


def load_beliefs():
    return load_json(paths.BELIEF_FILE, [])


def add_belief(belief, confidence, evidence):
    entry = {"belief": belief, "confidence": confidence, "evidence": evidence,
             "timestamp": datetime.now().isoformat()}
    if not validate(entry, load_blueprint(paths.blueprint("belief"))):
        return False
    beliefs = load_beliefs()
    for existing in beliefs:
        if existing["belief"] == belief:
            existing.update(confidence=confidence, evidence=evidence, timestamp=entry["timestamp"])
            save_json(paths.BELIEF_FILE, beliefs)
            return False                      # not new
    beliefs.append(entry)
    save_json(paths.BELIEF_FILE, beliefs)
    return True


def promote_from_thoughts(min_confidence=0.85, min_count=3):
    """A thought SASCI keeps having becomes a belief. Returns the newly formed beliefs."""
    new = []
    for t in load_thoughts():
        if t["confidence"] >= min_confidence and t.get("count", 1) >= min_count:
            if add_belief(t["thought"], t["confidence"], t.get("count", 1)):
                new.append(t["thought"])
    return new
