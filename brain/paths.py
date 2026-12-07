"""Single source of truth for every file path. Nothing else hardcodes a path.

Paths are relative to the project folder, so the project runs from any drive or OS.
Other modules must use `paths.NAME` (attribute lookup at call time) so tests can
re-point everything with `use_root()`.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def use_root(root):
    """Point every path at a different project root (used by the test suite)."""
    r = Path(root)
    brain = r / "brain"
    globals().update(
        ROOT=r,
        BRAIN_DIR=brain,
        SETTINGS_DIR=r / "settings",
        SECURITY_DIR=r / "Security",
        MEMORY_FILE=brain / "Memories" / "memories.json",
        OBSERVATION_FILE=brain / "Observations" / "observations.json",
        THOUGHT_FILE=brain / "Thoughts" / "thoughts.json",
        BELIEF_FILE=brain / "Beliefs" / "beliefs.json",
        JOURNAL_FILE=brain / "Journal" / "journal.json",
        AUTONOMY_FILE=brain / "Autonomy" / "state.json",
        INBOX_DIR=brain / "Inbox",
        BLUEPRINT_DIR=brain / "blueprints",
        BRAIN_LOG=brain / "logs" / "brain.log",
        SYSTEM_LOG=r / "Security" / "system.log",
        AUDIT_LOG=r / "Security" / "audit.log",
        INTEGRITY_FILE=r / "Security" / "integrity.json",
        PERMISSIONS_FILE=r / "settings" / "permissions.json",
        FEATURES_FILE=r / "settings" / "features.json",
        NETWORK_FILE=r / "settings" / "network.json",
        IDENTITY_FILE=r / "settings" / "identity.json",
        TESTS_FILE=r / "settings" / "tests.json",
    )


def blueprint(name):
    return BLUEPRINT_DIR / f"{name}_bp.json"


use_root(ROOT)
