"""Static code examiner - stdlib only, no LLM.

Reads code and reports WHAT IT DOES: imports, functions, and risky behaviour
(files, network, processes, dynamic code, persistence, obfuscation, ...).
It NEVER runs, imports or evals the code it reads. Python is analysed with the
`ast` module; other languages (JS, shell, PowerShell, batch, PHP...) and
unparseable Python fall back to pattern rules.

    examine_source(text, name) -> report        examine_path(file|folder|zip) -> report
    render(report) -> readable text             summary_line(report) -> one line
"""
import ast
import math
import re
import sys
import zipfile
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
from pathlib import Path

MAX_BYTES = 2_000_000          # per file
MAX_FILES = 400                # per folder / zip
MAX_ZIP_TOTAL = 30_000_000     # total bytes read from one zip (zip-bomb guard)
SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "site-packages"}
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}

LANGS = {".py": "python", ".pyw": "python", ".js": "javascript", ".mjs": "javascript",
         ".ts": "javascript", ".sh": "shell", ".bash": "shell", ".ps1": "powershell",
         ".bat": "batch", ".cmd": "batch", ".php": "php", ".rb": "ruby", ".pl": "perl",
         ".vbs": "vbscript", ".c": "c", ".cpp": "c++", ".go": "go", ".java": "java", ".cs": "c#"}

PHRASE = {
    "exec": "runs code that is built or decoded at runtime",
    "process": "starts other programs / shell commands",
    "network": "makes network connections",
    "files": "reads or writes files",
    "delete": "deletes files or folders",
    "persist": "sets itself up to run automatically (startup / scheduled)",
    "capture": "captures keystrokes, screen or clipboard",
    "deserial": "loads serialized objects (can run code if the data is untrusted)",
    "sysinfo": "gathers system / user information",
    "native": "calls native OS-level APIs directly",
    "secrets": "touches credentials, keys or sensitive locations",
    "obfuscation": "contains obfuscated or encoded content",
}
ORDER = list(PHRASE)

# (name pattern, category, base severity) - matched against the alias-resolved call name
CALL_RULES = [
    ("eval", "exec", 6), ("exec", "exec", 6), ("compile", "exec", 3), ("__import__", "exec", 4),
    ("importlib.import_module", "exec", 3), ("runpy.*", "exec", 5),
    ("os.system", "process", 5), ("os.popen", "process", 5), ("os.spawn*", "process", 5),
    ("os.exec*", "process", 5), ("os.startfile", "process", 4), ("subprocess.*", "process", 5),
    ("pty.spawn", "process", 7), ("multiprocessing.Process", "process", 2),
    ("pickle.load*", "deserial", 6), ("marshal.load*", "deserial", 6), ("dill.load*", "deserial", 6),
    ("shelve.open", "deserial", 4), ("yaml.load", "deserial", 3),
    ("winreg.SetValue*", "persist", 7), ("winreg.CreateKey*", "persist", 5),
    ("pyautogui.screenshot", "capture", 6), ("ImageGrab.grab", "capture", 6), ("pynput.*", "capture", 7),
    ("keyboard.*", "capture", 6), ("pyperclip.paste", "capture", 5), ("mss.*", "capture", 5),
    ("keyring.*", "secrets", 4), ("browser_cookie3.*", "secrets", 7),
    ("os.getenv", "sysinfo", 1), ("os.getlogin", "sysinfo", 1), ("getpass.getuser", "sysinfo", 1),
    ("getpass.getpass", "sysinfo", 1), ("platform.*", "sysinfo", 1), ("socket.gethostname", "sysinfo", 1),
    ("psutil.*", "sysinfo", 1),
    ("ctypes.*", "native", 4),
    ("socket.*", "network", 4), ("requests.*", "network", 4), ("urllib.*", "network", 4),
    ("urllib2.*", "network", 4), ("http.client.*", "network", 4), ("httplib.*", "network", 4),
    ("ftplib.*", "network", 4), ("smtplib.*", "network", 4), ("telnetlib.*", "network", 5),
    ("paramiko.*", "network", 5), ("websocket*", "network", 4), ("aiohttp.*", "network", 4),
    ("httpx.*", "network", 4), ("scapy.*", "network", 5), ("xmlrpc.*", "network", 4),
    ("os.remove", "delete", 4), ("os.unlink", "delete", 4), ("os.rmdir", "delete", 4),
    ("os.removedirs", "delete", 4), ("shutil.rmtree", "delete", 5),
    ("open", "files", 2), ("io.open", "files", 2), ("codecs.open", "files", 2),
    ("os.rename", "files", 2), ("os.replace", "files", 2), ("os.makedirs", "files", 1),
    ("os.mkdir", "files", 1), ("shutil.copy*", "files", 2), ("shutil.move", "files", 2),
    ("os.walk", "files", 1), ("os.listdir", "files", 1), ("os.scandir", "files", 1), ("glob.*", "files", 1),
]
# Used when the object is unknown (e.g. Path(x).write_text, self.sock.recv)
ATTR_RULES = {
    "write_text": ("files", 3), "write_bytes": ("files", 3), "read_text": ("files", 1),
    "read_bytes": ("files", 1), "unlink": ("delete", 4), "rmdir": ("delete", 4), "rmtree": ("delete", 5),
    "sendall": ("network", 4), "sendto": ("network", 4), "recv": ("network", 3),
    "recvfrom": ("network", 3), "urlopen": ("network", 4),
    "check_output": ("process", 5), "Popen": ("process", 5),
}
INJECTION = {"VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "VirtualProtect",
             "NtCreateThreadEx", "SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW",
             "GetAsyncKeyState", "GetKeyboardState"}
DECODERS = {"b64decode", "decodebytes", "a2b_base64", "unhexlify", "decompress", "fromhex", "b32decode", "b85decode"}
IMPORT_CATS = {  # importing these is itself a signal (call-level findings score higher)
    "pynput": ("capture", 4), "keyboard": ("capture", 4), "pyperclip": ("capture", 3),
    "win32clipboard": ("capture", 4), "pyautogui": ("capture", 3), "mss": ("capture", 3),
    "PIL.ImageGrab": ("capture", 4), "winreg": ("persist", 4), "_winreg": ("persist", 4),
    "ctypes": ("native", 3), "cffi": ("native", 3), "pickle": ("deserial", 2), "marshal": ("deserial", 2),
    "shelve": ("deserial", 2), "dill": ("deserial", 2), "keyring": ("secrets", 3),
    "browser_cookie3": ("secrets", 5), "psutil": ("sysinfo", 1), "platform": ("sysinfo", 1),
    "getpass": ("sysinfo", 1), "scapy": ("network", 3), "paramiko": ("network", 3),
    "socket": ("network", 1), "requests": ("network", 1), "smtplib": ("network", 1),
    "ftplib": ("network", 1), "urllib.request": ("network", 1), "http.client": ("network", 1),
}

# ---- text-level indicators (all languages) ----
URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
PERSIST_RE = re.compile(
    r"CurrentVersion[\\/]+Run|\bcrontab\b|/etc/rc\.local|\.bashrc|\.zshrc|launchctl|LaunchAgents|"
    r"LaunchDaemons|systemctl\s+enable|\bschtasks\b|[\\/]Startup[\\/]|authorized_keys", re.I)
SECRET_PATH_RE = re.compile(
    r"/etc/(?:passwd|shadow)|\.ssh[\\/]|id_rsa|\.aws[\\/]credentials|\.gnupg|wallet\.dat|Login Data|"
    r"logins\.json|key[34]\.db|\.kube[\\/]config|\.docker[\\/]config", re.I)
KEY_RES = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
]
CRED_RE = re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)\w*\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']")
BLOB_RE = re.compile(r"[\"']([A-Za-z0-9+/=_-]{48,})[\"']")
HEX_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")

# (regex, category, severity, detail) for non-Python files and Python that will not parse
GENERIC_RULES = [
    (r"\beval\s*\(", "exec", 6, "eval()"),
    (r"\bnew\s+Function\s*\(", "exec", 6, "new Function()"),
    (r"\bexec\s*\(", "exec", 5, "exec()"),
    (r"\b(?:Invoke-Expression|iex)\b", "exec", 7, "Invoke-Expression"),
    (r"(?i)\s-(?:enc|encodedcommand)\s", "exec", 7, "encoded PowerShell command"),
    (r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b", "exec", 9, "pipes a download straight into a shell"),
    (r"child_process|\bexecSync\s*\(|\bspawn(?:Sync)?\s*\(", "process", 5, "spawns processes"),
    (r"\bos\.system|\bsubprocess\.|\bPopen\b|\bshell_exec\b|\bproc_open\b|\bpassthru\b|\bsystem\s*\(", "process", 5, "runs shell commands"),
    (r"(?i)\breg\s+add\b|\bcertutil\s+-urlcache|\bbitsadmin\b", "process", 6, "uses a built-in OS tool to change/download"),
    (r"DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient", "network", 6, "downloads from the network"),
    (r"\b(?:fetch|XMLHttpRequest|WebSocket|axios)\b|\brequire\(['\"]https?['\"]\)", "network", 4, "network request"),
    (r"(?i)\b(?:nc|ncat|netcat)\b.*\s-e\b|/dev/tcp/", "network", 9, "reverse-shell pattern"),
    (r"document\.cookie|localStorage|sessionStorage", "secrets", 4, "reads browser storage / cookies"),
    (r"\batob\s*\(|\bunescape\s*\(|String\.fromCharCode|base64\s+(?:-d|--decode)|FromBase64String",
     "obfuscation", 3, "decodes encoded data"),
    (r"(?i)\brm\s+-rf?\b|\bRemove-Item\b.*-Recurse|\bdel\s+/[sfq]|\bfs\.(?:rm|unlink)(?:Sync)?\b", "delete", 5, "deletes files"),
    (r"\bfs\.(?:write|append)File(?:Sync)?\b|\bfile_put_contents\b|\bfopen\s*\([^)]*[\"'][wa]", "files", 3, "writes files"),
    (r"\bchmod\s+\+x\b", "files", 2, "makes a file executable"),
]
GENERIC_COMPILED = [(re.compile(p), c, s, d) for p, c, s, d in GENERIC_RULES]

COMBOS = [
    ({"network", "exec"}, 6, "can fetch/receive data AND execute code"),
    ({"capture", "network"}, 6, "captures input AND has network access (possible exfiltration)"),
    ({"secrets", "network"}, 5, "touches credentials AND has network access"),
    ({"persist", "network"}, 4, "persists on the system AND talks to the network"),
    ({"obfuscation", "exec"}, 4, "hides content AND executes code"),
]


# --------------------------------------------------------------------------- Python AST

def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        inner = _dotted(node.func)
        parts.append(inner + "()" if inner else "?")
    else:
        parts.append("?")
    return ".".join(reversed(parts))


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        v = node.value
        return v.decode("utf-8", "replace") if isinstance(v, bytes) else v
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts and all(_const_str(e) is not None for e in node.elts):
        return " ".join(_const_str(e) for e in node.elts)
    return None


def _short(text, n=70):
    text = str(text).replace("\n", " ")
    return text if len(text) <= n else text[: n - 3] + "..."


class _Analyzer(ast.NodeVisitor):
    def __init__(self):
        self.alias = {}
        self.findings = []
        self.imports = set()
        self.local_imports = set()
        self.func_depth = 0
        self.main_depth = 0
        self.class_stack = []
        self.funcs = []
        self.classes = []
        self.names = []
        self.chr_calls = 0
        self.uses_argv = False
        self.entry = False
        self._env_seen = False
        self._import_seen = set()

    # -- helpers
    def _scope(self):
        return "function" if self.func_depth else "main" if self.main_depth else "module"

    def _add(self, node, category, call, detail, severity):
        self.findings.append({"line": getattr(node, "lineno", 0), "category": category, "call": call,
                              "detail": _short(detail), "severity": severity, "scope": self._scope()})

    def _resolve(self, func):
        raw = _dotted(func)
        head, _, rest = raw.partition(".")
        paren = head.endswith("()")
        base = head[:-2] if paren else head
        if base in self.alias:
            head = self.alias[base] + ("()" if paren else "")
        return head + ("." + rest if rest else "")

    # -- imports
    def _import_finding(self, node, full):
        for key in (full, full.rsplit(".", 1)[0] if "." in full else None):
            if key in IMPORT_CATS and key not in self._import_seen:
                self._import_seen.add(key)
                cat, sev = IMPORT_CATS[key]
                self._add(node, cat, f"import {key}", f"imports {key}", sev)
                return

    def visit_Import(self, node):
        for a in node.names:
            self.alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            self.imports.add(a.name)
            self._import_finding(node, a.name)

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        if node.level:
            self.local_imports.add("." * node.level + mod)
        elif mod:
            self.imports.add(mod)
        for a in node.names:
            full = f"{mod}.{a.name}" if mod else a.name
            self.alias[a.asname or a.name] = full
            if not node.level:
                self._import_finding(node, full)

    # -- structure
    def _function(self, node):
        qual = ".".join(self.class_stack + [node.name])
        args = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
        self.funcs.append({"name": qual, "line": node.lineno, "end": getattr(node, "end_lineno", node.lineno),
                           "args": args, "doc": (ast.get_docstring(node) or "").split("\n")[0][:100],
                           "complexity": 1 + sum(isinstance(n, (ast.If, ast.For, ast.While, ast.Try, ast.ExceptHandler,
                                                                ast.BoolOp, ast.IfExp, ast.comprehension))
                                                 for n in ast.walk(node)),
                           "categories": []})
        self.names.extend(args)
        self.func_depth += 1
        self.generic_visit(node)
        self.func_depth -= 1

    visit_FunctionDef = visit_AsyncFunctionDef = _function

    def visit_ClassDef(self, node):
        self.classes.append({"name": node.name, "line": node.lineno,
                             "bases": [_dotted(b) for b in node.bases],
                             "methods": [n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]})
        self.class_stack.append(node.name)
        self.generic_visit(node)
        self.class_stack.pop()

    def visit_If(self, node):
        t = node.test
        if (isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__"
                and t.comparators and isinstance(t.comparators[0], ast.Constant) and t.comparators[0].value == "__main__"):
            self.entry = True
            self.main_depth += 1
            for n in node.body:
                self.visit(n)
            self.main_depth -= 1
            for n in node.orelse:
                self.visit(n)
        else:
            self.generic_visit(node)

    def visit_Assign(self, node):
        for t in node.targets:
            if isinstance(t, ast.Name):
                self.names.append(t.id)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        full = self._resolve(node)
        if full == "sys.argv":
            self.uses_argv = True
        elif full == "os.environ" and not self._env_seen:
            self._env_seen = True
            self._add(node, "sysinfo", "os.environ", "reads environment variables", 1)
        self.generic_visit(node)

    # -- calls
    def _classify(self, name):
        last = name.rsplit(".", 1)[-1]
        if last in INJECTION:
            return "native", 9
        for pat, cat, sev in CALL_RULES:
            if fnmatchcase(name, pat):
                return cat, sev
        return ATTR_RULES.get(last)

    def visit_Call(self, node):
        name = self._resolve(node.func)
        if name == "chr":
            self.chr_calls += 1
        hit = self._classify(name)
        if hit:
            self._describe(node, name, *hit)
        self.generic_visit(node)

    def _describe(self, node, name, cat, sev):
        arg0 = _const_str(node.args[0]) if node.args else None
        detail = name
        if name.rsplit(".", 1)[-1] in INJECTION:
            detail = f"{name.rsplit('.', 1)[-1]} (process-memory / hook API)"
        elif cat == "process":
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                        for k in node.keywords)
            if arg0 is None:
                sev += 2
                detail = "runs a command built at runtime" + (" (shell=True)" if shell else "")
            else:
                detail = f"runs: {arg0}" + (" (shell=True)" if shell else "")
        elif cat == "exec":
            decoded = any(isinstance(n, ast.Call) and _dotted(n.func).rsplit(".", 1)[-1] in DECODERS
                          for a in node.args for n in ast.walk(a))
            if decoded:
                sev = 10
                detail = f"{name}() on decoded data (decode-then-execute)"
                self._add(node, "obfuscation", name + "()", "payload is decoded before being executed", 6)
            elif arg0 is not None:
                sev, detail = 2, f"{name}() on a literal string"
            else:
                detail = f"{name}() on a string built at runtime"
        elif cat == "files" and name in ("open", "io.open", "codecs.open"):
            mode = _const_str(node.args[1]) if len(node.args) > 1 else None
            for k in node.keywords:
                if k.arg == "mode":
                    mode = _const_str(k.value)
            writing = mode is not None and any(c in mode for c in "wax+")
            sev = 3 if writing else 1
            detail = f"{'writes' if writing else 'reads'} {arg0 if arg0 else 'a path built at runtime'}"
        elif cat == "network":
            detail = f"connects: {arg0}" if arg0 and arg0.startswith("http") else f"{name}()"
        elif cat == "delete":
            detail = f"deletes {arg0 if arg0 else 'a path built at runtime'}"
        self._add(node, cat, name + "()", detail, sev)


# --------------------------------------------------------------------------- text scanning

def _entropy(s):
    c, n = Counter(s), len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _valid_ip(ip):
    p = [int(x) for x in ip.split(".")]
    return all(0 <= x <= 255 for x in p) and p[0] not in (0, 127, 255)


def _generic_rules(lines):
    out, per_rule = [], Counter()
    for i, line in enumerate(lines, 1):
        line = line[:4000]
        for rx, cat, sev, detail in GENERIC_COMPILED:
            if per_rule[detail] < 5 and rx.search(line):
                per_rule[detail] += 1
                out.append({"line": i, "category": cat, "call": rx.search(line).group(0).strip()[:40],
                            "detail": detail, "severity": sev, "scope": "n/a"})
    return out


def _text_indicators(source, lines, rep):
    """URLs/IPs (info only) plus persistence, secret locations, hardcoded keys, obfuscation (scored)."""
    ind, out = rep["indicators"], []
    urls, ips = [], []
    for i, line in enumerate(lines, 1):
        line = line[:4000]
        urls += URL_RE.findall(line)
        ips += [ip for ip in IP_RE.findall(line) if _valid_ip(ip)]
        if PERSIST_RE.search(line):
            out.append({"line": i, "category": "persist", "call": "string", "scope": "n/a", "severity": 5,
                        "detail": "references a startup / scheduled-task / autorun location"})
        if SECRET_PATH_RE.search(line):
            out.append({"line": i, "category": "secrets", "call": "string", "scope": "n/a", "severity": 4,
                        "detail": "references a credential / sensitive file location"})
        for label, rx in KEY_RES:
            if rx.search(line):
                out.append({"line": i, "category": "secrets", "call": "string", "scope": "n/a", "severity": 6,
                            "detail": f"hardcoded {label} (value hidden)"})
        m = CRED_RE.search(line)
        if m:
            out.append({"line": i, "category": "secrets", "call": "string", "scope": "n/a", "severity": 4,
                        "detail": f"hardcoded credential-like value (name: {m.group(1)}; value hidden)"})
        for blob in BLOB_RE.findall(line):
            if _entropy(blob) > 4.3:
                out.append({"line": i, "category": "obfuscation", "call": "string", "scope": "n/a", "severity": 4,
                            "detail": f"high-entropy encoded blob ({len(blob)} chars)"})
                break
    ind["urls"] = sorted(set(urls))[:30]
    ind["ips"] = sorted(set(ips))[:30]
    runs = len(HEX_RE.findall(source))
    if runs >= 3:
        out.append({"line": 0, "category": "obfuscation", "call": "string", "scope": "n/a", "severity": 3,
                    "detail": f"{runs} long hex-escaped strings"})
    if lines and len(source) / max(len(lines), 1) > 500 and len(lines) < 20:
        out.append({"line": 0, "category": "obfuscation", "call": "layout", "scope": "n/a", "severity": 3,
                    "detail": "minified / extremely long lines"})
    return out


# --------------------------------------------------------------------------- scoring + explanation

def _score(findings):
    by = defaultdict(list)
    for f in findings:
        by[f["category"]].append(f["severity"])
    total = sum(max(v) + min(len(v) - 1, 3) for v in by.values())
    combos = []
    cats = set(by)
    for need, bonus, text in COMBOS:
        if need <= cats:
            total += bonus
            combos.append(text)
    level = "LOW" if total < 6 else "MEDIUM" if total < 15 else "HIGH"
    return level, total, combos, {c: len(v) for c, v in by.items()}


def _explain(rep):
    out = []
    if rep["docstring"]:
        out.append(f"Says it is: {rep['docstring']}")
    elif rep["functions"]:
        out.append("No docstring; judging by function names: " + ", ".join(f["name"] for f in rep["functions"][:6]))
    shape = f"{rep['lines']} lines, {len(rep['functions'])} functions, {len(rep['classes'])} classes."
    shape += " Runs as a script (has a __main__ guard)." if rep["entry_point"] else ""
    shape += " Takes command-line arguments." if rep["uses_argv"] else ""
    if rep["parsed"] and not rep["entry_point"]:
        shape += " No script entry point - looks like a library/module."
    out.append(shape)
    cats = rep["categories"]
    for cat in ORDER:
        if cat in cats:
            top = sorted((f for f in rep["findings"] if f["category"] == cat), key=lambda f: -f["severity"])[:3]
            out.append(f"It {PHRASE[cat]} ({cats[cat]}x): " + "; ".join(f"{f['detail']} [line {f['line']}]" for f in top))
    at_import = sorted({(f["line"], f["call"]) for f in rep["findings"]
                        if f["scope"] == "module" and f["severity"] >= 4 and f["category"] != "obfuscation"})
    if at_import:
        out.append("Runs risky code the moment it is imported/run (module level): "
                   + "; ".join(f"line {ln} {call}" for ln, call in at_import[:4]))
    out += [f"Combination: {c}" for c in rep["combos"]]
    if not rep["findings"]:
        out.append("No file, network, process or dynamic-code activity found - looks like pure computation / data handling.")
    return out


def examine_source(source, name="<pasted>"):
    source = source[:MAX_BYTES]
    lines = source.splitlines()
    ext = Path(name).suffix.lower()
    lang = LANGS.get(ext, "unknown")
    rep = {"name": name, "language": lang, "lines": len(lines), "parsed": False, "error": None, "docstring": None,
           "imports": {"stdlib": [], "third_party": [], "local": []}, "functions": [], "classes": [],
           "findings": [], "indicators": {"urls": [], "ips": []}, "entry_point": False, "uses_argv": False}
    tree = None
    if lang in ("python", "unknown"):
        try:
            tree = ast.parse(source, filename=name)
            rep["language"] = "python"
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
            rep["error"] = f"{type(e).__name__}: {e} - used pattern scan instead of full parse"
    if tree is not None:
        a = _Analyzer()
        try:
            a.visit(tree)
            rep["parsed"] = True
        except RecursionError:
            rep["error"] = "code too deeply nested to walk - used pattern scan instead"
    if rep["parsed"]:
        rep["docstring"] = (ast.get_docstring(tree) or "").strip().split("\n")[0][:160] or None
        rep["findings"] = a.findings
        rep["functions"], rep["classes"] = a.funcs, a.classes
        rep["entry_point"], rep["uses_argv"] = a.entry, a.uses_argv
        for imp in sorted(a.imports):
            top = imp.split(".")[0]
            rep["imports"]["stdlib" if top in STDLIB else "third_party"].append(imp)
        rep["imports"]["local"] = sorted(a.local_imports)
        for f in rep["functions"]:
            f["categories"] = sorted({x["category"] for x in a.findings if f["line"] <= x["line"] <= f["end"]})
        if a.chr_calls >= 8:
            rep["findings"].append({"line": 0, "category": "obfuscation", "call": "chr()", "scope": "n/a",
                                    "severity": 4, "detail": f"{a.chr_calls} chr() calls (string built char by char)"})
        short = [n for n in a.names if len(n) <= 2]
        if len(a.names) >= 40 and len(short) / len(a.names) > 0.6 and len(set(short)) >= 12:
            rep["findings"].append({"line": 0, "category": "obfuscation", "call": "names", "scope": "n/a",
                                    "severity": 3, "detail": "almost all variable names are 1-2 characters (minified?)"})
    else:
        rep["findings"] = _generic_rules(lines)
        n_funcs = len(re.findall(r"\bfunction\s+\w+|\bdef\s+\w+|^\s*\w+\s*\(\)\s*\{", source, re.M))
        rep["functions"] = [{"name": f"({n_funcs} function-like blocks)", "line": 0, "end": 0, "args": [],
                             "doc": "", "complexity": 0, "categories": []}] if n_funcs else []
    rep["findings"] += _text_indicators(source, lines, rep)
    rep["findings"].sort(key=lambda f: (f["line"], -f["severity"]))
    rep["level"], rep["score"], rep["combos"], rep["categories"] = _score(rep["findings"])
    rep["explanation"] = _explain(rep)
    return rep


# --------------------------------------------------------------------------- files, folders, zips

def _read_text(path):
    with open(path, "rb") as f:
        return f.read(MAX_BYTES + 1)[:MAX_BYTES].decode("utf-8", "replace")


def _is_code(name):
    return Path(name).suffix.lower() in LANGS


def _iter_dir(root):
    n = 0
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if SKIP_DIRS & set(rel.parts) or p.is_symlink() or not p.is_file() or not _is_code(p.name):
            continue
        n += 1
        if n > MAX_FILES:
            return
        yield rel.as_posix(), _read_text(p)


def _iter_zip(path):
    """Reads members in memory with hard limits. Nothing is ever extracted to disk."""
    total, n = 0, 0
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.flag_bits & 1 or not _is_code(info.filename):
                continue
            n += 1
            if n > MAX_FILES or total > MAX_ZIP_TOTAL:
                return
            with zf.open(info) as f:
                data = f.read(MAX_BYTES + 1)[:MAX_BYTES]
            total += len(data)
            yield info.filename, data.decode("utf-8", "replace")


def _bundle(name, items):
    files = [examine_source(text, rel) for rel, text in items]
    cats = Counter()
    for r in files:
        cats.update(r["categories"].keys())
    levels = [r["level"] for r in files]
    level = "HIGH" if "HIGH" in levels else "MEDIUM" if "MEDIUM" in levels else "LOW"
    return {"bundle": True, "name": name, "files": files, "level": level,
            "score": max((r["score"] for r in files), default=0), "categories": dict(cats),
            "lines": sum(r["lines"] for r in files)}


def examine_path(path):
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"No such file or folder: {path}")
    if p.is_dir():
        return _bundle(p.name or str(p), _iter_dir(p))
    if p.suffix.lower() == ".zip" or zipfile.is_zipfile(p):
        return _bundle(p.name, _iter_zip(p))
    return examine_source(_read_text(p), p.name)


# --------------------------------------------------------------------------- output

def summary_line(rep):
    cats = ", ".join(c for c in ORDER if c in rep["categories"]) or "nothing risky"
    extra = f" across {len(rep['files'])} files" if rep.get("bundle") else ""
    return f"{rep['level']} risk (score {rep['score']}){extra}: {cats}"


def render(rep, detail=True):
    if rep.get("bundle"):
        out = [f"=== {rep['name']}: {len(rep['files'])} code files, {rep['lines']} lines ===",
               "OVERALL: " + summary_line(rep), ""]
        ranked = sorted(rep["files"], key=lambda r: -r["score"])
        for r in ranked:
            out.append(f"  {r['level']:<6} {r['score']:>3}  {r['name']}  [{', '.join(r['categories']) or '-'}]")
        if detail:
            for r in ranked[:3]:
                if r["score"]:
                    out += ["", render(r)]
        return "\n".join(out)
    out = [f"=== {rep['name']} ({rep['language']}, {rep['lines']} lines) ===",
           "VERDICT: " + summary_line(rep) + "   (static analysis - not proof of intent)"]
    if rep["error"]:
        out.append("NOTE: " + rep["error"])
    out += ["", "WHAT IT DOES:"] + [f"  - {line}" for line in rep["explanation"]]
    if rep["findings"]:
        out += ["", "FINDINGS (line, category, detail):"]
        out += [f"  {f['line']:>4}  [{f['category']}] {f['detail']}" for f in rep["findings"][:40]]
        if len(rep["findings"]) > 40:
            out.append(f"  ... {len(rep['findings']) - 40} more")
    imp = rep["imports"]
    if imp["stdlib"] or imp["third_party"] or imp["local"]:
        out += ["", "IMPORTS:"]
        for label in ("stdlib", "third_party", "local"):
            if imp[label]:
                out.append(f"  {label}: {', '.join(imp[label])}")
    if rep["functions"] and rep["parsed"]:
        out += ["", "FUNCTIONS:"]
        for f in rep["functions"][:25]:
            cats = f" [{', '.join(f['categories'])}]" if f["categories"] else ""
            out.append(f"  line {f['line']:>4}  {f['name']}({', '.join(f['args'])}) complexity {f['complexity']}{cats}")
    ind = rep["indicators"]
    if ind["urls"] or ind["ips"]:
        out += ["", "INDICATORS:"]
        out += [f"  url: {u}" for u in ind["urls"][:10]] + [f"  ip:  {i}" for i in ind["ips"][:10]]
    return "\n".join(out)
