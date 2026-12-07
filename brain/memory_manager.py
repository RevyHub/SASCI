from datetime import datetime

from brain import paths
from brain.storage import load_json, save_json
from brain.validator import load_blueprint, validate


def _normalise(memory):
    """Upgrade older records that are missing newer fields."""
    memory.setdefault("trust", 50)
    memory.setdefault("interactions", 0)
    memory.setdefault("notes", [])
    memory.setdefault("tags", [])
    memory.setdefault("last_interaction", None)
    return memory


def load_memories():
    return [_normalise(m) for m in load_json(paths.MEMORY_FILE, [])]


def save_memories(memories):
    save_json(paths.MEMORY_FILE, memories)


def add_memory(name):
    memories = load_memories()
    if any(m["name"].lower() == name.lower() for m in memories):
        return False
    memory = {"name": name, "trust": 50, "interactions": 0, "notes": [], "tags": [], "last_interaction": None}
    if not validate(memory, load_blueprint(paths.blueprint("memory"))):
        return False
    memories.append(memory)
    save_memories(memories)
    return True


def _update(name, change):
    memories = load_memories()
    for memory in memories:
        if memory["name"].lower() == name.lower():
            change(memory)
            save_memories(memories)
            return True
    return False


def update_interaction(name):
    def change(memory):
        memory["interactions"] += 1
        memory["last_interaction"] = datetime.now().isoformat()
    return _update(name, change)


def add_tag(name, tag):
    def change(memory):
        if tag not in memory["tags"]:
            memory["tags"].append(tag)
    return _update(name, change)
