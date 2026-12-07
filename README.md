# SASCI

Handmade AI project: stdlib-only Python, no LLM, no third-party packages.
Works on any OS (tkinter is only needed for the dashboard).

    python main.py                          dashboard: sprite, drives, chat, code examiner, requests
    python main.py chat                     terminal chat
    python main.py examine PATH [--learn]   examine a file / folder / .zip (static, never runs it)
    python main.py auto --ticks 40 --delay 0.3   headless autonomous mode
    python main.py requests | approve ID | deny ID
    python main.py integrity [snapshot]     detect changes to SASCI's own code
    python main.py test                     test suite (uses a throwaway data copy)

## How it fits together
- `brain/code_examiner.py` - Python via `ast` (resolves import aliases, finds exec/process/network/
  file/persistence/obfuscation behaviour, scores risk); other languages via pattern rules.
- `brain/autonomy.py` - drives (energy, curiosity, boredom, social) -> weighted action choice ->
  sprite walks there -> acts. Rest, wander, reflect (journal + beliefs), examine files dropped in
  `brain/Inbox/`, tidy (integrity check), call out, and ASK (request queue).
- SASCI can only ask. You approve/deny in the Requests tab. It never changes its own permissions,
  has no network code, and every request/decision goes to `Security/audit.log`.
- Switches: `settings/permissions.json` (`can_learn`), `settings/features.json` (`autonomous_mode`).
- Sprite art is the `BASE` grid at the top of `GUI/dashboard.py` - edit the letters to redraw it.
- All file paths live in `brain/paths.py`.
