"""SASCI Administration Console: edit permissions.json and features.json, browse memory."""
import sys
import tkinter as tk
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from brain import paths  # noqa: E402
from brain.memory_manager import load_memories  # noqa: E402
from brain.observation_manager import load_observations  # noqa: E402
from brain.storage import load_json, save_json  # noqa: E402
from brain.thought_manager import load_thoughts  # noqa: E402
from brain.belief_manager import load_beliefs  # noqa: E402
from Security import security_manager as sec  # noqa: E402


def open_panel(master=None):
    """Open the console. With a parent window it is a popup; alone it runs its own loop."""
    root = tk.Toplevel(master) if master else tk.Tk()
    root.title("SASCI Controls")
    root.geometry("800x560")

    sidebar = tk.Frame(root, width=200, bg="lightgray")
    sidebar.pack(side="left", fill="y")
    content = tk.Frame(root, bg="white")
    content.pack(side="right", expand=True, fill="both")
    tk.Label(content, text="SASCI Administration Console", font=("Arial", 18, "bold"), bg="white").pack(pady=16)

    # one page per settings file: every true/false value becomes a checkbox
    files = {"Permissions": paths.PERMISSIONS_FILE, "Features": paths.FEATURES_FILE}
    data, variables, pages = {}, {}, {}
    for title, path in files.items():
        data[title] = load_json(path, {})
        variables[title] = {}
        page = tk.LabelFrame(content, text=title, padx=20, pady=20, bg="white")
        for key, value in data[title].items():
            if isinstance(value, bool):
                var = tk.BooleanVar(value=value)
                variables[title][key] = var
                tk.Checkbutton(page, text=key.replace("_", " ").title(), variable=var, bg="white").pack(anchor="w", pady=4)
        pages[title] = page

    memory = tk.LabelFrame(content, text="Memory", padx=10, pady=10, bg="white")
    box = tk.Text(memory, height=22, wrap="word")
    box.pack(fill="both", expand=True)
    pages["Memory"] = memory

    def show(name):
        for p in pages.values():
            p.pack_forget()
        if name == "Memory":
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("end", f"People: {', '.join(m['name'] for m in load_memories()) or '-'}\n"
                              f"Observations: {len(load_observations())}\n"
                              f"Thoughts: {len(load_thoughts())}\n"
                              f"Beliefs: {len(load_beliefs())}\n\nBeliefs:\n")
            for b in load_beliefs():
                box.insert("end", f"  - {b['belief']} ({b['confidence']:.0%})\n")
            box.configure(state="disabled")
        pages[name].pack(padx=20, pady=10, fill="both" if name == "Memory" else "x")

    def save():
        for title, path in files.items():
            for key, var in variables[title].items():
                data[title][key] = var.get()
            save_json(path, data[title])
        sec.audit("settings_saved")
        status.configure(text="Settings saved.")

    for name in pages:
        tk.Button(sidebar, text=name, command=lambda n=name: show(n)).pack(fill="x", padx=5, pady=5)
    status = tk.Label(content, text="", bg="white")
    tk.Button(root, text="Save Settings", command=save).pack(side="bottom", pady=10)
    status.pack(side="bottom")
    show("Permissions")
    if master is None:
        root.mainloop()
    return root


if __name__ == "__main__":
    open_panel()
