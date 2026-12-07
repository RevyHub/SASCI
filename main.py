"""SASCI entry point.

    python main.py                      open the dashboard (sprite, chat, examiner, requests)
    python main.py chat                 talk to SASCI in the terminal
    python main.py examine PATH [--json]   examine a file, folder or .zip (never runs the code)
    python main.py auto [--ticks N] [--delay S] [--seed N]   headless autonomous mode
    python main.py requests             list SASCI's requests
    python main.py approve ID | deny ID
    python main.py integrity [snapshot]  check (or re-fingerprint) SASCI's own code
    python main.py test                 run the test suite (uses a throwaway copy of the data)
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from brain import code_examiner, paths                      # noqa: E402
from brain.storage import load_json                         # noqa: E402


def owner():
    return load_json(paths.IDENTITY_FILE, {}).get("creator", "Tom")


def cmd_gui(_):
    from GUI.dashboard import run
    run()


def cmd_chat(_):
    from brain.autonomy import Autonomy
    from brain.brain_manager import brain
    auto = Autonomy()
    print(f"{brain.name} online. Type a message, or 'quit'.")
    while True:
        try:
            text = input(f"{owner()}> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if text.lower() in ("quit", "exit"):
            break
        if text:
            noted = brain.process_interaction(owner(), text)
            auto.on_interaction()
            print(f"{brain.name}: " + ("Noted: " + "; ".join(noted) + "." if noted else "I'm listening."))


def cmd_examine(a):
    from brain.autonomy import learn_from_report
    try:
        report = code_examiner.examine_path(a.path)
    except (OSError, ValueError) as e:
        sys.exit(f"Error: {e}")
    print(json.dumps(report, indent=2) if a.json else code_examiner.render(report))
    if a.learn and learn_from_report(report):
        print("\n(SASCI added this to its memory.)")


def cmd_auto(a):
    from brain.autonomy import Autonomy
    auto, n = Autonomy(seed=a.seed), 0
    print("Autonomous mode (Ctrl+C to stop). SASCI can only ask - use 'requests' / 'approve' / 'deny'.\n")
    try:
        while a.ticks is None or n < a.ticks:
            ev = auto.step()
            n += 1
            d = auto.s["drives"]
            print(f"[{ev['tick']:>3}] {ev['action']:<9} ({ev['mood']:<7}) {ev['say']}")
            if a.verbose:
                print("      drives: " + "  ".join(f"{k} {v:.0f}" for k, v in d.items()))
            time.sleep(a.delay)
    except KeyboardInterrupt:
        pass
    auto.save()
    print(f"\n{len(auto.pending())} request(s) waiting: python main.py requests")


def cmd_requests(_):
    from brain.autonomy import Autonomy
    reqs = Autonomy().s["requests"]
    if not reqs:
        print("No requests yet.")
    for r in reqs[-30:]:
        print(f"#{r['id']:<3} {r['status']:<8} [{r['kind']}] {r['text']}" + (f"  -> {r['result']}" if r["result"] else ""))


def cmd_resolve(a):
    from brain.autonomy import Autonomy
    r = Autonomy().resolve(a.id, a.command == "approve")
    print(f"#{a.id} {r['status']}. {r['result']}" if r else f"No pending request #{a.id}.")


def cmd_integrity(a):
    from Security import integrity_checker
    if a.action == "snapshot":
        print(f"Fingerprinted {len(integrity_checker.snapshot())} files.")
    else:
        print(json.dumps(integrity_checker.verify(), indent=2))


def cmd_test(_):
    sys.path.insert(0, str(paths.ROOT / "settings"))
    import tests
    sys.exit(tests.main())


def build_parser():
    p = argparse.ArgumentParser(prog="main.py", description="SASCI")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("gui").set_defaults(fn=cmd_gui)
    sub.add_parser("chat").set_defaults(fn=cmd_chat)
    e = sub.add_parser("examine")
    e.add_argument("path")
    e.add_argument("--json", action="store_true")
    e.add_argument("--learn", action="store_true", help="let SASCI remember the result")
    e.set_defaults(fn=cmd_examine)
    a = sub.add_parser("auto")
    a.add_argument("--ticks", type=int)
    a.add_argument("--delay", type=float, default=1.0)
    a.add_argument("--seed", type=int)
    a.add_argument("--verbose", action="store_true")
    a.set_defaults(fn=cmd_auto)
    sub.add_parser("requests").set_defaults(fn=cmd_requests)
    for name in ("approve", "deny"):
        r = sub.add_parser(name)
        r.add_argument("id", type=int)
        r.set_defaults(fn=cmd_resolve)
    i = sub.add_parser("integrity")
    i.add_argument("action", nargs="?", choices=["verify", "snapshot"], default="verify")
    i.set_defaults(fn=cmd_integrity)
    sub.add_parser("test").set_defaults(fn=cmd_test)
    return p


if __name__ == "__main__":
    args = build_parser().parse_args()
    (args.fn if args.command else cmd_gui)(args)
