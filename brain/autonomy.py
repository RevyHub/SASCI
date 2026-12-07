import math
import random
from datetime import datetime
from pathlib import Path
from brain import paths, code_examiner, journal_manager, belief_manager
from brain.storage import load_json, save_json
from brain.logs.logger import log
from brain.observation_manager import add_observation, load_observations
from brain.thought_manager import add_thought, load_thoughts
from Security import security_manager as sec, integrity_checker

PLACES = {  # sprite room coordinates, 0..1 (x across, y = back wall -> front)
    "bed": (0.10, 0.85), "desk": (0.55, 0.85), "window": (0.90, 0.20),
    "terminal": (0.55, 0.05), "shelf": (0.30, 0.05), "door": (0.06, 0.10),
    }
ACTIONS = {  # name: (place or None = anywhere, drive changes when it completes)
    "rest":     ("bed",      dict(energy=+30, boredom=+2)),
    "wander":   (None,       dict(energy=-2, boredom=-25, curiosity=+2)),
    "look_out": ("window",   dict(energy=-1, curiosity=-10, boredom=-12)),
    "reflect":  ("desk",     dict(energy=-4, boredom=-15, curiosity=-5)),
    "examine":  ("terminal", dict(energy=-6, curiosity=-35, boredom=-10)),
    "tidy":     ("shelf",    dict(energy=-3, boredom=-8)),
    "call_out": ("door",     dict(energy=-1, social=-30)),
    "ask":      ("desk",     dict(energy=-2, social=-10, curiosity=-5)),
}
PASSIVE = dict(energy=-1.0, curiosity=+3.5, boredom=+3.0, social=+2.0)   # drift per decision
DWELL = 3.0     # seconds the sprite stays at a place after finishing
SPEED = 0.35    # room-widths per second
COLOURS = {"teal": "#2ec4b6", "violet": "#9b5de5", "amber": "#ffb703", "rose": "#f15bb5", "mint": "#80ed99"}
TOPICS = ["network forensics", "penetration testing", "python internals", "log analysis"]
SELF_FILES = ["brain/brain_manager.py", "brain/thought_manager.py", "brain/validator.py"]
CODE_EXT = tuple(code_examiner.LANGS) + (".zip",)


def _clamp(v):
    return max(0.0, min(100.0, v))

def _now():
    return datetime.now().isoformat(timespec="seconds")


def _default_state():
    return {"tick": 0, "drives": {"energy": 80.0, "curiosity": 50.0, "boredom": 20.0, "social": 30.0},
            "pos": list(PLACES["desk"]), "history": [], "examined": [], "interests": [], "requests": [],
            "next_id": 1, "reflected_at": 0, "last_tidy": -99, "last_ask": -99,
            "look": {"colour": "#4cc9f0", "hat": "antenna"}}

def learn_from_report(report, source="examiner"):
    """Turn an examiner report into an observation + thought + journal entry (needs can_learn)."""
    if not sec.permission("can_learn", True):
        return None
    line = code_examiner.summary_line(report)
    add_observation(f"Examined {report['name']}: {line}", source)
    add_thought(thought=f"{report['name']} is {report['level']} risk code",
                reason="Static analysis of code I was given", confidence=0.8, source_memories=[])
    journal_manager.add_entry(f"I examined {report['name']}. {line}.", "curious", "examination")
    return line


class Autonomy:
    def __init__(self, seed=None):
        self.rng = random.Random(seed)
        self.s = _default_state()
        saved = load_json(paths.AUTONOMY_FILE, {})
        drives = {**self.s["drives"], **saved.pop("drives", {})}
        self.s.update(saved)
        self.s["drives"] = drives
        self.enabled = False
        self.phase = "idle"
        self.dwell = 0.0
        self.current = None
        self.facing = 1
        self.target = tuple(self.s["pos"])
        self.owner = load_json(paths.IDENTITY_FILE, {}).get("creator", "Tom")

    def save(self):
        save_json(paths.AUTONOMY_FILE, self.s)

    def mood(self):
        d = self.s["drives"]
        if d["energy"] < 25:
            return "sleepy"
        if d["social"] > 55:
            return "lonely"
        if d["boredom"] > 55:
            return "bored"
        if d["curiosity"] > 60:
            return "curious"
        return "content"

    def status(self):
        return {"tick": self.s["tick"], "mood": self.mood(), "drives": dict(self.s["drives"]),
                "doing": self.current, "phase": self.phase, "pending_requests": len(self.pending()),
                "look": dict(self.s["look"])}

    def on_interaction(self):
        d = self.s["drives"]
        d["social"] = _clamp(d["social"] - 40)
        d["boredom"] = _clamp(d["boredom"] - 10)
        self.save()
        
    def pending(self):
        return [r for r in self.s["requests"] if r["status"] == "pending"]

    def _wishes(self):
        done = {r["key"] for r in self.s["requests"]}
        out = []
        for name, hexv in COLOURS.items():
            out.append(("cosmetic", f"colour:{name}", f"May I change my colour to {name}?", "I'd like to look different.", {"colour": hexv}))
        for hat in ("cap", "crown"):
            out.append(("cosmetic", f"hat:{hat}", f"May I wear a {hat}?", "I want to try something new.", {"hat": hat}))
        for topic in TOPICS:
            out.append(("topic", f"topic:{topic}", f"May I focus on learning about {topic}?",
                        "It keeps coming up and I'm curious.", {"topic": topic}))
        for rel in SELF_FILES:
            out.append(("examine", f"self:{rel}", f"May I read my own code ({rel}) with my examiner?", "I want to understand how I work.", {"path": str(paths.ROOT / rel)}))
        if not load_json(paths.NETWORK_FILE, {}).get("internet_enabled"):
            out.append(("permission", "perm:internet", "May I have internet access (allow-listed domains only)?", "There is a lot I can't learn from files alone. I can't enable this myself - " "switch it on in settings if you agree.", {}))
        return [w for w in out if w[1] not in done]

    def _new_request(self, wish):
        kind, key, text, reason, payload = wish
        r = {"id": self.s["next_id"], "kind": kind, "key": key, "text": text, "reason": reason,
             "payload": payload, "status": "pending", "created": _now(), "resolved": None, "result": ""}
        self.s["next_id"] += 1
        self.s["requests"].append(r)
        self.s["requests"] = self.s["requests"][-100:]
        sec.audit("request_created", id=r["id"], kind=kind, text=text)
        return r

    def resolve(self, rid, approve):
        r = next((x for x in self.s["requests"] if x["id"] == rid and x["status"] == "pending"), None)
        if r is None:
            return None
        r["status"] = "approved" if approve else "denied"
        r["resolved"] = _now()
        if approve:
            p, kind = r["payload"], r["kind"]
            if kind == "cosmetic":
                self.s["look"].update(p)
                r["result"] = "Applied."
            elif kind == "topic":
                self.s["interests"].append(p["topic"])
                if sec.permission("can_learn", True):
                    add_observation(f"{self.owner} wants me to learn about {p['topic']}", self.owner)
                self.s["drives"]["curiosity"] = _clamp(self.s["drives"]["curiosity"] + 20)
                r["result"] = "Added to my interests."
            elif kind == "examine":
                r["result"] = "I'll read it next time I'm at the terminal."
            else:
                r["result"] = "Noted. I can't change my own permissions - use the Admin panel."
        sec.audit("request_resolved", id=r["id"], kind=r["kind"], status=r["status"])
        self.save()
        return r

    def _examine_target(self):
        for r in self.s["requests"]:
            if r["kind"] == "examine" and r["status"] == "approved":
                return r["payload"]["path"], r
        inbox = paths.INBOX_DIR
        if inbox.is_dir():
            for p in sorted(inbox.iterdir()):
                if p.is_file() and p.name.lower().endswith(CODE_EXT) and self._key(p) not in self.s["examined"]:
                    return str(p), None
        return None

    @staticmethod
    def _key(p):
        return f"{p.name}:{int(p.stat().st_mtime)}"

    def _scores(self):
        d, t = self.s["drives"], self.s["tick"]
        unreflected = len(load_thoughts()) + len(load_observations()) - self.s["reflected_at"]
        return {
            "rest": (100 - d["energy"]) * 1.4 if d["energy"] < 80 else None,
            "wander": d["boredom"] * 0.9,
            "look_out": d["curiosity"] * 0.45 + d["boredom"] * 0.3,
            "reflect": 18 + 12 * min(unreflected, 3) + d["boredom"] * 0.2 if unreflected > 0 else None,
            "examine": d["curiosity"] * 1.1 + 15 if self._examine_target() else None,
            "tidy": 10 + d["boredom"] * 0.2 if t - self.s["last_tidy"] >= 30 else None,
            "call_out": d["social"] if d["social"] > 40 else None,
            "ask": (d["curiosity"] * 0.2 + d["social"] * 0.3 + 8
                    if len(self.pending()) < 3 and t - self.s["last_ask"] >= 8 and self._wishes() else None),
        }

    def tick(self):
        d = self.s["drives"]
        for k, v in PASSIVE.items():
            d[k] = _clamp(d[k] + v)
        scores = {n: v for n, v in self._scores().items() if v is not None}
        for n in list(scores):                      # too tired for it
            if -ACTIONS[n][1].get("energy", 0) > d["energy"]:
                del scores[n]
        scores = scores or {"rest": 0}
        hist = self.s["history"]
        best = max(scores, key=lambda n: scores[n] + self.rng.uniform(0, 12)
                   - (22 if hist and n == hist[-1] else 0) - (8 if n in hist[-3:-1] else 0))
        place = ACTIONS[best][0]
        self.target = PLACES[place] if place else (self.rng.uniform(0.05, 0.95), self.rng.uniform(0.1, 0.9))
        self.current, self.phase = best, "walking"
        return best

    def _move(self, dt):
        x, y = self.s["pos"]
        dx, dy = self.target[0] - x, self.target[1] - y
        dist = math.hypot(dx, dy)
        if dx:
            self.facing = 1 if dx > 0 else -1
        if dist <= SPEED * dt:
            self.s["pos"] = [self.target[0], self.target[1]]
            return True
        self.s["pos"] = [x + dx / dist * SPEED * dt, y + dy / dist * SPEED * dt]
        return False

    def update(self, dt):
        if not self.enabled:
            return None
        if self.phase == "idle":
            if not sec.feature("autonomous_mode", True):
                self.enabled = False
                return {"tick": self.s["tick"], "time": _now(), "action": "halted", "mood": self.mood(),
                        "say": "Autonomous mode was switched off in settings.", "detail": ""}
            self.tick()
        if self.phase == "walking":
            if self._move(dt):
                self.phase, self.dwell = "doing", DWELL
                return self.complete()
        elif self.phase == "doing":
            self.dwell -= dt
            if self.dwell <= 0:
                self.phase = "idle"
        return None

    def step(self):
        self.tick()
        self.s["pos"] = list(self.target)
        event = self.complete()
        self.phase = "idle"
        return event

    def complete(self):
        name = self.current
        for k, v in ACTIONS[name][1].items():
            self.s["drives"][k] = _clamp(self.s["drives"][k] + v)
        say, detail = getattr(self, "_do_" + name)()
        self.s["tick"] += 1
        self.s["history"] = (self.s["history"] + [name])[-20:]
        event = {"tick": self.s["tick"], "time": _now(), "action": name, "say": say, "detail": detail,
                 "mood": self.mood()}
        self.save()
        log(f"auto tick {event['tick']}: {name} - {say}")
        return event

    def _pick(self, lines):
        return self.rng.choice(lines)

    def _do_rest(self):
        return self._pick(["Zzz... recharging.", "Just resting my circuits.", "Power nap."]), ""

    def _do_wander(self):
        return self._pick(["Stretching my legs.", "Just wandering.", "Exploring the room again."]), ""

    def _do_look_out(self):
        hour = datetime.now().hour
        view = "It's dark out there." if hour < 6 or hour >= 19 else "It's bright out there."
        return view + " " + self._pick(["I wonder what's beyond.", "So much I haven't seen."]), ""

    def _do_reflect(self):
        thoughts, obs = load_thoughts(), load_observations()
        self.s["reflected_at"] = len(thoughts) + len(obs)
        if not sec.permission("can_learn", True):
            return "Learning is switched off, so I'm only thinking quietly.", ""
        new_beliefs = belief_manager.promote_from_thoughts()
        if thoughts:
            top = max(thoughts, key=lambda t: (t["confidence"], t["timestamp"]))
            text = f'My strongest thought: "{top["thought"]}" ({top["confidence"]:.0%} sure).'
        elif obs:
            text = f'Last thing I noticed: "{obs[-1]["observation"]}".'
        else:
            text = "Quiet day. Nothing new to think about."
        if new_beliefs:
            text += " I now believe: " + "; ".join(new_beliefs) + "."
        journal_manager.add_entry(text, self.mood(), "reflection")
        return text, f"{len(thoughts)} thoughts, {len(obs)} observations"

    def _do_examine(self):
        target = self._examine_target()
        if target is None:
            return "I looked for something to read but found nothing.", ""
        path, request = target
        p = Path(path)
        try:
            report = code_examiner.examine_path(p)
            line = learn_from_report(report) or "(learning is off, so I won't remember it)"
            sec.audit("auto_examine", path=str(p), level=report["level"])
            say = f"I read {p.name}: {line}."
        except (OSError, ValueError) as e:
            say, line = f"I couldn't read {p.name}: {e}", ""
        if request is not None:
            request["status"], request["result"] = "done", "Read it."
        elif p.exists():
            self.s["examined"] = (self.s["examined"] + [self._key(p)])[-200:]
        return say, line

    def _do_tidy(self):
        self.s["last_tidy"] = self.s["tick"]
        result = integrity_checker.verify()
        if result["status"] == "no_snapshot":
            integrity_checker.snapshot()
            return "I took a fingerprint of all my code so I can tell if it changes.", ""
        if result["status"] == "changed":
            changed = result["modified"] + result["new"] + result["missing"]
            if sec.permission("can_learn", True):
                add_observation(f"My code changed: {', '.join(changed[:5])}", "SASCI")
            return f"Some of my files changed since my last fingerprint: {', '.join(changed[:3])}.", ""
        return "Checked my files. Everything matches my fingerprint.", ""

    def _do_call_out(self):
        return self._pick([f"{self.owner}? Are you there?", f"Hello? {self.owner}?", "It's quiet. Anyone around?"]), ""

    def _do_ask(self):
        self.s["last_ask"] = self.s["tick"]
        wishes = self._wishes()
        if not wishes:
            return "I can't think of anything to ask for.", ""
        r = self._new_request(self.rng.choice(wishes))
        return f"{r['text']} {r['reason']} (request #{r['id']})", r["text"]
