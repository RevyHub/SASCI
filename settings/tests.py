"""SASCI test suite. Run:  python main.py test   (or  python settings/tests.py)

Switch groups on/off in settings/tests.json. Tests run against a throwaway copy of
the settings + blueprints, so your real memories/thoughts are never touched.
"""
import contextlib
import io
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from brain import paths  # noqa: E402
from brain.storage import load_json, save_json  # noqa: E402

TEST_FILE = ROOT / "settings" / "tests.json"
results = {"pass": 0, "fail": 0}
VERBOSE = True


def check(condition, label):
    results["pass" if condition else "fail"] += 1
    if not condition or VERBOSE:
        print(f"  [{'PASS' if condition else 'FAIL'}] {label}")


def quiet(fn, *args):
    """Run something that prints, discarding the output."""
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args)


def sandbox():
    tmp = Path(tempfile.mkdtemp(prefix="sasci_test_"))
    ignore = shutil.ignore_patterns("*.py", "__pycache__")
    shutil.copytree(ROOT / "settings", tmp / "settings", ignore=ignore)
    shutil.copytree(ROOT / "brain" / "blueprints", tmp / "brain" / "blueprints")
    (tmp / "Security").mkdir()
    paths.use_root(tmp)
    return tmp


def set_setting(path, **values):
    data = load_json(path, {})
    data.update(values)
    save_json(path, data)


# ---------------------------------------------------------------- groups
def run_memory_tests():
    print("\n=== Memory Tests ===")
    from brain.memory_manager import add_memory, load_memories, update_interaction
    check(add_memory("Test_User"), "add_memory creates a record")
    check(not add_memory("test_user"), "duplicate name (any case) is refused")
    update_interaction("Test_User")
    check(load_memories()[0]["interactions"] == 1, "update_interaction increments")
    save_json(paths.MEMORY_FILE, [{"name": "Old", "trust": 50, "interactions": 4, "last_interaction": None}])
    old = load_memories()[0]
    check(old["notes"] == [] and old["tags"] == [], "old-style records get notes/tags filled in")


def run_thought_tests():
    print("\n=== Thought Tests ===")
    from brain.thought_manager import add_thought, load_thoughts
    check(add_thought("Test Thought", "Testing system", 0.75, ["Test_User"]), "valid thought saved")
    check(not quiet(add_thought, "Bad", "r", 1.5), "confidence above 1.0 rejected")
    check(not quiet(add_thought, "Bad2", ("Generated from", "x"), 0.5), "tuple reason rejected (the original bug)")
    check(not quiet(add_thought, "Bad3", "r", True), "bool is not a valid confidence")
    add_thought("Test Thought", "Testing system", 0.75)
    t = [x for x in load_thoughts() if x["thought"] == "Test Thought"]
    check(len(t) == 1 and t[0]["count"] == 2 and t[0]["confidence"] == 0.8, "repeating a thought strengthens it, no duplicate")
    from brain.brain_manager import brain
    quiet(brain.process_interaction, "Tom", "I said certain things")
    check(not any("AI" in x["thought"] for x in load_thoughts()), "'ai' inside other words no longer triggers")
    noted = quiet(brain.process_interaction, "Tom", "I like AI and cybersecurity.")
    check(len(noted) == 2, "real topics are noticed")


def run_belief_tests():
    print("\n=== Belief Tests ===")
    from brain.belief_manager import load_beliefs, promote_from_thoughts
    from brain.thought_manager import add_thought
    for _ in range(4):
        add_thought("Tom mentioned Rust", "Generated from interaction analysis", 0.70)
    check("Tom mentioned Rust" in promote_from_thoughts(), "a thought seen 4 times becomes a belief")
    check(promote_from_thoughts() == [] and len(load_beliefs()) == 1, "promotion is not repeated")


def run_journal_tests():
    print("\n=== Journal Tests ===")
    from brain.journal_manager import add_entry, load_journal
    check(add_entry("hello", "content", "note") and len(load_journal()) == 1, "entry saved")
    check(not add_entry(123, "content", "note"), "non-string entry rejected")


def run_security_tests():
    print("\n=== Security Tests ===")
    from Security import integrity_checker as ic, security_manager as sec
    check(not sec.network_allowed("github.com"), "network blocked by default")
    set_setting(paths.NETWORK_FILE, internet_enabled=True)
    set_setting(paths.PERMISSIONS_FILE, can_access_internet=True)
    check(sec.network_allowed("github.com") and sec.network_allowed("api.github.com"), "allow-listed domains pass")
    check(not sec.network_allowed("evil.com") and not sec.network_allowed("github.com.evil.com"), "other/lookalike domains blocked")
    set_setting(paths.NETWORK_FILE, internet_enabled=False)
    (paths.ROOT / "x.py").write_text("print(1)\n")
    check(ic.verify()["status"] == "no_snapshot", "no snapshot yet")
    ic.snapshot()
    check(ic.verify()["status"] == "ok", "unchanged code verifies")
    (paths.ROOT / "x.py").write_text("print(2)\n")
    check(ic.verify()["modified"] == ["x.py"], "a modified file is detected")
    check("x.py" in (paths.AUDIT_LOG.read_text() if paths.AUDIT_LOG.exists() else ""), "change written to audit log")


def run_code_tests():
    print("\n=== Code Examiner Tests ===")
    from brain import code_examiner as ce
    marker = Path(tempfile.gettempdir()) / "sasci_examiner_marker.txt"
    marker.unlink(missing_ok=True)
    benign = ce.examine_source('"""Adds."""\ndef add(a, b):\n    return a + b\n', "ok.py")
    check(benign["level"] == "LOW" and not benign["findings"], "benign code is LOW with no findings")
    sus = ce.examine_source(
        "import base64, socket, subprocess as sp\nfrom os import system as run\nimport winreg\n"
        f"exec(base64.b64decode('cHJpbnQoMSk='))\nrun('whoami')\nsp.Popen(cmd, shell=True)\n"
        f"s = socket.socket()\nopen({str(marker)!r}, 'w').write('x')\npassword = 'hunter2hunter2'\n", "sus.py")
    cats = set(sus["categories"])
    check(sus["level"] == "HIGH", "risky code is HIGH")
    check({"exec", "process", "network", "files", "persist", "secrets", "obfuscation"} <= cats, "all behaviours found")
    check(any(f["call"] == "os.system()" for f in sus["findings"]), "import aliases are resolved (from os import system as run)")
    check(any("decode-then-execute" in f["detail"] for f in sus["findings"]), "decode-then-execute detected")
    check(not marker.exists(), "examined code is never executed")
    check("hunter2" not in ce.render(sus), "secret values are never echoed")
    js = ce.examine_source("const x = atob('aGk='); eval(x); fetch('https://a.example/x');", "a.js")
    check({"exec", "network"} <= set(js["categories"]), "non-Python files use pattern rules")
    py2 = ce.examine_source("print 'hi'\nimport os\nos.system('ls')\n", "old.py")
    check(py2["error"] and "process" in py2["categories"], "unparseable Python falls back to pattern scan")
    check(ce.examine_source("x" * 10 + "(" * 5000, "deep.py")["lines"] == 1, "pathological input does not crash")
    tmp = Path(tempfile.mkdtemp(prefix="sasci_zip_"))
    z = tmp / "bundle.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.py", "print(1)\n")
        zf.writestr("../../evil.py", "import socket\nsocket.socket()\n")
        zf.writestr("big.py", "#" + "a" * 5_000_000)
        zf.writestr("readme.txt", "ignored")
    rep = ce.examine_path(z)
    check(rep["bundle"] and len(rep["files"]) == 3, "zip is read in memory (code files only)")
    check(not (tmp.parent / "evil.py").exists(), "zip is never extracted to disk")
    check(any(r["name"] == "big.py" and r["lines"] == 1 for r in rep["files"]), "oversized members are read with a size cap")
    folder = tmp / "proj"
    folder.mkdir()
    (folder / "ok.py").write_text("print(1)\n")
    (folder / "link.py").symlink_to("/etc/passwd")
    check(len(ce.examine_path(folder)["files"]) == 1, "symlinks inside a folder are skipped")


def run_autonomy_tests():
    print("\n=== Autonomy Tests ===")
    from brain.autonomy import Autonomy, ACTIONS
    from brain.observation_manager import load_observations
    a = Autonomy(seed=1)
    seen, ok = set(), True
    for _ in range(80):
        seen.add(quiet(a.step)["action"])
        ok &= all(0 <= v <= 100 for v in a.s["drives"].values())
    check(ok, "drives always stay within 0..100")
    check(len(seen) >= 5 and seen <= set(ACTIONS), f"varied behaviour ({len(seen)} different actions)")
    check(Autonomy(seed=2).s["tick"] == a.s["tick"], "state persists between runs")
    pend = a.pending()
    check(len(pend) >= 1, "SASCI makes requests")
    cosmetic = next((r for r in a.s["requests"] if r["kind"] == "cosmetic"), None)
    if cosmetic:
        before = dict(a.s["look"])
        a.resolve(cosmetic["id"], True)
        check(a.s["look"] != before or cosmetic["payload"].items() <= before.items(), "approving a cosmetic request changes the sprite")
    denied = next((r for r in a.pending()), None)
    if denied:
        a.resolve(denied["id"], False)
        check(denied["status"] == "denied", "denying a request is final")
    check(a.resolve(99999, True) is None, "unknown request id is ignored")

    b = Autonomy(seed=5)
    b.enabled = True
    b.tick()
    events, t = [], 0
    while not events and t < 600:
        ev = b.update(0.1)
        events.append(ev) if ev else None
        t += 1
    check(events and b.phase == "doing" and abs(b.s["pos"][0] - b.target[0]) < 1e-6, "sprite walks to the place, then acts")

    marker = Path(tempfile.gettempdir()) / "sasci_auto_marker.txt"
    marker.unlink(missing_ok=True)
    paths.INBOX_DIR.mkdir(parents=True, exist_ok=True)
    (paths.INBOX_DIR / "drop.py").write_text(f"open({str(marker)!r}, 'w').write('x')\nimport socket\n")
    c = Autonomy(seed=7)
    got = None
    for _ in range(25):
        ev = quiet(c.step)
        if ev["action"] == "examine":
            got = ev
            break
    check(got is not None and "drop.py" in got["say"], "reads files dropped in brain/Inbox")
    check(any("Examined drop.py" in o["observation"] for o in load_observations()), "...and remembers what it found")
    check(not marker.exists(), "...without running them")

    set_setting(paths.PERMISSIONS_FILE, can_learn=False)
    n = len(load_observations())
    d = Autonomy(seed=9)
    for action in ("reflect", "examine"):
        d.current = action
        (paths.INBOX_DIR / f"new_{action}.py").write_text("x = 1\n")
        quiet(d.complete)
    check(len(load_observations()) == n, "can_learn=false stops SASCI writing memories")
    set_setting(paths.PERMISSIONS_FILE, can_learn=True)

    set_setting(paths.FEATURES_FILE, autonomous_mode=False)
    e = Autonomy(seed=3)
    e.enabled = True
    ev = e.update(0.1)
    check(ev and ev["action"] == "halted" and not e.enabled, "autonomous_mode=false halts it")
    set_setting(paths.FEATURES_FILE, autonomous_mode=True)


GROUPS = [("memory_tests", run_memory_tests), ("thought_tests", run_thought_tests),
          ("belief_tests", run_belief_tests), ("journal_tests", run_journal_tests),
          ("security_tests", run_security_tests), ("code_tests", run_code_tests),
          ("autonomy_tests", run_autonomy_tests)]


def main():
    global VERBOSE
    settings = load_json(TEST_FILE, {})
    if not settings.get("enable_tests", False):
        print("Testing disabled (settings/tests.json).")
        return 0
    VERBOSE = settings.get("verbose_output", True)
    tmp = sandbox()
    try:
        for flag, fn in GROUPS:
            if settings.get(flag, False):
                fn()
    finally:
        paths.use_root(ROOT)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{results['pass']} passed, {results['fail']} failed.")
    return 1 if results["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
