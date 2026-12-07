"""SASCI dashboard: sprite room + drives + chat + code examiner + request approval (tkinter, stdlib)."""
import math
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from brain import code_examiner, paths
from brain.autonomy import Autonomy, PLACES, learn_from_report
from brain.brain_manager import brain
from brain.storage import load_json
from Security import security_manager as sec

W, H, CELL = 560, 340, 9
WALL_H = 150

# ---- sprite art: 12x12. B=body A=antenna tip F=dark E=eye M=mouth H=cap G=crown. Edit freely.
BASE = ["....AA......", ".....F......", "..BBBBBBBB..", ".BBBBBBBBBB.", ".BBEEBBEEBB.", ".BBEEBBEEBB.",
        ".BBBBBBBBBB.", None, None, "..BBBBBBBB..", "..FF....FF..", "..FF....FF.."]
MOUTH = {"happy": (".BBMBBBBMBB.", ".BBBMMMMBBB."), "flat": (".BBBBBBBBBB.", ".BBBMMMMBBB."),
         "sad": (".BBBMMMMBBB.", ".BBMBBBBMBB."), "open": (".BBBMMMMBBB.", ".BBBMMMMBBB.")}
HATS = {"cap": ("...HHHHHH...", "..HHHHHHHH.."), "crown": (".G..G..G..G.", ".GGGGGGGGGG.")}
MOUTH_FOR = {"content": "happy", "curious": "happy", "bored": "flat", "lonely": "sad", "sleepy": "flat"}
BG, FLOOR, WALL, INK = "#1b1f2a", "#2a2f3d", "#232838", "#e8eaf0"


def sprite_cells(look, mood, blink, talking):
    rows = list(BASE)
    mouth = MOUTH["open"] if talking else MOUTH[MOUTH_FOR.get(mood, "flat")]
    rows[7], rows[8] = mouth
    hat = HATS.get(look.get("hat"))
    if hat:
        rows[0], rows[1] = [r[:12] for r in hat]
    if blink or mood == "sleepy":
        rows[4] = ".BBBBBBBBBB."
    palette = {"B": look.get("colour", "#4cc9f0"), "A": "#ffd166", "F": "#2b2d42", "E": "#10131c",
               "M": "#10131c", "H": "#e63946", "G": "#f4d35e"}
    return [(x, y, palette[c]) for y, row in enumerate(rows) for x, c in enumerate(row) if c != "."]


class Dashboard:
    def __init__(self, root):
        self.root = root
        root.title("SASCI")
        root.configure(bg=BG)
        root.geometry("1040x660")
        self.auto = Autonomy()
        self.owner = self.auto.owner
        self.bubble, self.bubble_until, self.last = "", 0.0, time.monotonic()
        self.speed = tk.DoubleVar(value=1.0)
        self.auto_var = tk.BooleanVar(value=False)
        self._style()
        left = ttk.Frame(root)
        left.pack(side="left", fill="both", padx=(10, 5), pady=10)
        right = ttk.Frame(root)
        right.pack(side="right", fill="both", expand=True, padx=(5, 10), pady=10)
        self._room(left)
        self._drives(left)
        self._tabs(right)
        self.refresh_requests()
        self._say("Hello. Turn on Autonomous to let me roam.", 6)
        self.frame()
        self.root.after(500, self.refresh_bars)

    # ------------------------------------------------------------------ layout
    def _style(self):
        st = ttk.Style()
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure(".", background=BG, foreground=INK, fieldbackground="#10131c")
        st.configure("TNotebook", background=BG)
        st.configure("TNotebook.Tab", background="#2a2f3d", foreground=INK, padding=(10, 4))
        st.map("TNotebook.Tab", background=[("selected", "#3a4157")])
        st.configure("Treeview", background="#10131c", foreground=INK, fieldbackground="#10131c", rowheight=24)
        st.configure("Horizontal.TProgressbar", troughcolor="#10131c", background="#4cc9f0")

    def _room(self, parent):
        self.canvas = tk.Canvas(parent, width=W, height=H, bg=BG, highlightthickness=0)
        self.canvas.pack()

    def _drives(self, parent):
        box = ttk.LabelFrame(parent, text="Drives")
        box.pack(fill="x", pady=8)
        self.bars, self.mood_label = {}, tk.StringVar()
        for i, name in enumerate(("energy", "curiosity", "boredom", "social")):
            ttk.Label(box, text=name.title(), width=10).grid(row=i, column=0, padx=6, pady=3, sticky="w")
            bar = ttk.Progressbar(box, maximum=100, length=300)
            bar.grid(row=i, column=1, padx=6, pady=3)
            self.bars[name] = bar
        ttk.Label(box, textvariable=self.mood_label, font=("Segoe UI", 11, "bold")).grid(row=0, column=2, rowspan=2, padx=14)
        ctl = ttk.Frame(parent)
        ctl.pack(fill="x")
        ttk.Checkbutton(ctl, text="Autonomous mode", variable=self.auto_var, command=self.toggle_auto).pack(side="left", padx=6)
        ttk.Label(ctl, text="Speed").pack(side="left", padx=(16, 4))
        ttk.Scale(ctl, from_=0.5, to=4, variable=self.speed, length=120).pack(side="left")
        ttk.Button(ctl, text="Admin", command=self.open_admin).pack(side="right", padx=6)

    def _tabs(self, parent):
        nb = ttk.Notebook(parent)
        nb.pack(fill="both", expand=True)
        chat, exam, req, act = (ttk.Frame(nb) for _ in range(4))
        nb.add(chat, text="Chat")
        nb.add(exam, text="Code examiner")
        nb.add(req, text="Requests")
        nb.add(act, text="Activity")
        self.chat_log = self._text(chat)
        row = ttk.Frame(chat)
        row.pack(fill="x", pady=6)
        self.entry = ttk.Entry(row)
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.entry.bind("<Return>", lambda e: self.send())
        ttk.Button(row, text="Send", command=self.send).pack(side="left")

        bar = ttk.Frame(exam)
        bar.pack(fill="x", pady=4)
        ttk.Button(bar, text="Open file / zip...", command=self.pick_file).pack(side="left", padx=2)
        ttk.Button(bar, text="Open folder...", command=self.pick_folder).pack(side="left", padx=2)
        ttk.Button(bar, text="Examine pasted code", command=self.examine_pasted).pack(side="left", padx=2)
        self.learn_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="SASCI learns from it", variable=self.learn_var).pack(side="right")
        self.paste = tk.Text(exam, height=6, bg="#10131c", fg=INK, insertbackground=INK, relief="flat", wrap="none")
        self.paste.pack(fill="x")
        self.report = self._text(exam)

        self.tree = ttk.Treeview(req, columns=("id", "kind", "text", "status"), show="headings", height=12)
        for col, w in (("id", 40), ("kind", 80), ("text", 330), ("status", 80)):
            self.tree.heading(col, text=col.title())
            self.tree.column(col, width=w, anchor="w")
        self.tree.pack(fill="both", expand=True, pady=(0, 6))
        btns = ttk.Frame(req)
        btns.pack(fill="x")
        ttk.Button(btns, text="Approve", command=lambda: self.resolve(True)).pack(side="left", padx=2)
        ttk.Button(btns, text="Deny", command=lambda: self.resolve(False)).pack(side="left", padx=2)
        self.req_note = ttk.Label(btns, text="SASCI can only ask. You decide.")
        self.req_note.pack(side="right")
        self.activity = self._text(act)

    def _text(self, parent):
        t = tk.Text(parent, bg="#10131c", fg=INK, relief="flat", wrap="word", state="disabled", padx=8, pady=6)
        t.pack(fill="both", expand=True)
        return t

    def _append(self, widget, text, replace=False):
        widget.configure(state="normal")
        if replace:
            widget.delete("1.0", "end")
        widget.insert("end", text + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    # ------------------------------------------------------------------ actions
    def _say(self, text, seconds=4):
        self.bubble, self.bubble_until = text, time.monotonic() + seconds

    def toggle_auto(self):
        if self.auto_var.get() and not sec.feature("autonomous_mode", True):
            self.auto_var.set(False)
            messagebox.showinfo("SASCI", "Autonomous mode is switched off in settings (Admin > Features).")
            return
        self.auto.enabled = self.auto_var.get()
        self._say("Okay, I'll look around." if self.auto.enabled else "Pausing.", 3)

    def send(self):
        text = self.entry.get().strip()
        if not text:
            return
        self.entry.delete(0, "end")
        noted = brain.process_interaction(self.owner, text)
        self.auto.on_interaction()
        reply = "Noted: " + "; ".join(noted) + "." if noted else "I'm listening."
        self._append(self.chat_log, f"{self.owner}: {text}\nSASCI: {reply}\n")
        self._say(reply, 4)

    def _show_report(self, report):
        self._append(self.report, code_examiner.render(report), replace=True)
        if self.learn_var.get():
            line = learn_from_report(report)
            self._append(self.report, "\n(SASCI added this to its memory.)" if line else "\n(Learning is off in settings.)")
            self._say("Interesting code!" if line else "I can't learn right now.", 3)

    def _examine(self, fn, *args):
        try:
            self._show_report(fn(*args))
        except (OSError, ValueError) as e:
            self._append(self.report, f"Error: {e}", replace=True)

    def pick_file(self):
        path = filedialog.askopenfilename(title="Choose code or a .zip to examine")
        if path:
            self._examine(code_examiner.examine_path, path)

    def pick_folder(self):
        path = filedialog.askdirectory(title="Choose a folder to examine")
        if path:
            self._examine(code_examiner.examine_path, path)

    def examine_pasted(self):
        code = self.paste.get("1.0", "end")
        if code.strip():
            self._examine(code_examiner.examine_source, code, "<pasted>")

    def refresh_requests(self):
        for row in self.tree.get_children():
            self.tree.delete(row)
        for r in reversed(self.auto.s["requests"]):
            self.tree.insert("", "end", iid=str(r["id"]), values=(r["id"], r["kind"], r["text"], r["status"]))

    def resolve(self, approve):
        sel = self.tree.selection()
        if not sel:
            return
        r = self.auto.resolve(int(sel[0]), approve)
        if r:
            self.req_note.configure(text=f"#{r['id']} {r['status']}. {r['result']}")
            self._say("Thank you!" if approve else "Okay.", 3)
        self.refresh_requests()

    def open_admin(self):
        from GUI.admin_panel import open_panel
        open_panel(self.root)

    def refresh_bars(self):
        for name, bar in self.bars.items():
            bar["value"] = self.auto.s["drives"][name]
        self.mood_label.set("Mood: " + self.auto.mood())
        self.refresh_requests()
        self.root.after(500, self.refresh_bars)

    # ------------------------------------------------------------------ animation
    def frame(self):
        now = time.monotonic()
        dt, self.last = min(now - self.last, 0.1), now
        event = self.auto.update(dt * self.speed.get())
        if event:
            self._say(event["say"], 5)
            self._append(self.activity, f"[{event['tick']}] {event['action']}: {event['say']}")
            if event["action"] == "halted":
                self.auto_var.set(False)
        self.draw(now)
        self.root.after(33, self.frame)

    def draw(self, now):
        c = self.canvas
        c.delete("all")
        c.create_rectangle(0, 0, W, WALL_H, fill=WALL, outline="")
        c.create_rectangle(0, WALL_H, W, H, fill=FLOOR, outline="")
        c.create_rectangle(14, 40, 62, 160, fill="#4a3f35", outline="#2b2d42", width=2)           # door
        c.create_oval(50, 100, 56, 106, fill="#ffd166", outline="")
        c.create_rectangle(120, 80, 220, 90, fill="#5c4b3a", outline="")                          # shelf
        for i, col in enumerate(("#e63946", "#4cc9f0", "#80ed99")):
            c.create_rectangle(130 + i * 30, 58, 150 + i * 30, 80, fill=col, outline="")
        c.create_rectangle(255, 48, 365, 118, fill="#10131c", outline="#5c6378", width=3)         # terminal
        for i in range(4):
            c.create_line(265, 60 + i * 14, 265 + 40 + (i * 17) % 50, 60 + i * 14, fill="#80ed99", width=2)
        hour = time.localtime().tm_hour
        c.create_rectangle(450, 36, 540, 120, fill="#1d3557" if hour < 6 or hour >= 19 else "#8ecae6",
                           outline="#5c6378", width=3)                                           # window
        c.create_oval(500, 50, 522, 72, fill="#f1faee", outline="")
        c.create_rectangle(20, 245, 160, 315, fill="#3d405b", outline="#5c6378", width=2)         # bed
        c.create_rectangle(24, 250, 62, 275, fill="#e0e1dd", outline="")
        c.create_rectangle(235, 262, 375, 315, fill="#5c4b3a", outline="#2b2d42", width=2)        # desk
        c.create_rectangle(335, 232, 341, 262, fill="#8d99ae", outline="")
        c.create_oval(322, 220, 354, 238, fill="#ffd166", outline="")

        look, mood = self.auto.s["look"], self.auto.mood()
        px, py = self.auto.s["pos"]
        sx = 20 + px * (W - 40) - CELL * 6
        feet = WALL_H + 12 + py * 150
        walking = self.auto.enabled and self.auto.phase == "walking"
        bob = abs(math.sin(now * 10)) * 4 if walking else math.sin(now * 2) * 1.5
        top = feet - CELL * 12 - bob
        c.create_oval(sx + 12, feet - 6, sx + CELL * 12 - 12, feet + 6, fill="#161922", outline="")
        talking = now < self.bubble_until and int(now * 6) % 2 == 0
        blink = (now % 3.2) < 0.15
        for x, y, colour in sprite_cells(look, mood, blink, talking):
            gx = x if self.auto.facing >= 0 else 11 - x
            c.create_rectangle(sx + gx * CELL, top + y * CELL, sx + (gx + 1) * CELL, top + (y + 1) * CELL,
                               fill=colour, outline="")
        if now < self.bubble_until and self.bubble:
            tx = min(max(sx + CELL * 6, 130), W - 130)
            t = c.create_text(tx, max(top - 34, 26), text=self.bubble, fill="#10131c", width=230, font=("Segoe UI", 9))
            x1, y1, x2, y2 = c.bbox(t)
            r = c.create_rectangle(x1 - 8, y1 - 5, x2 + 8, y2 + 5, fill="#f1faee", outline="")
            c.tag_lower(r, t)


def run():
    root = tk.Tk()
    Dashboard(root)
    root.mainloop()


if __name__ == "__main__":
    run()
