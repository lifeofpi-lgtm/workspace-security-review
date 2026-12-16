#!/usr/bin/env python3
"""Find secrets, data files and loose file permissions without printing a secret value.

Every matched value is cut to its last 4 characters inside this process, so the output
is safe to land in a transcript, a subagent log or a report. That is the whole point:
masking with sed after a `cat` misses multi-line values and values with spaces.

Usage:
  scan_secrets.py tree PATH [PATH ...]      secrets in files on disk, plus loose modes
  scan_secrets.py history PATH [PATH ...]   secrets and data files in every git repo found
  scan_secrets.py pii PATH [PATH ...]       data exports and the PII columns they hold
  scan_secrets.py settings PATH [PATH ...]  Claude settings and MCP config: rules, hooks and
                                            server names, with any credential inside masked
  scan_secrets.py keys FILE [FILE ...]      key names in an env, JSON or YAML file, no values
  scan_secrets.py locate REGEX PATH [...]   where a pattern occurs: path and line, never text
  scan_secrets.py show FILE [FILE ...]      print a file with every risky line withheld

Use the last three instead of Read, cat or grep on any file that may hold a secret. A
permission rule can carry a password (curl -u 'user:pass'), and so can a notes file.

Output is one JSON object per line on stdout. Standard library only, Python 3.8+.
"""
import csv
import json
import os
import re
import stat
import subprocess
import sys
import time

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".next", ".nuxt", "dist",
    "build", ".cache", ".turbo", ".pytest_cache", ".mypy_cache", "site-packages",
}
MAX_LINE = 20000  # minified bundles have huge lines that only produce noise

# Specific token shapes. Order matters: the first rule to claim a span wins.
RULES = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("hubspot-token", re.compile(r"\bpat-(?:na|eu|ap)\d-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")),
    ("sendgrid-key", re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}")),
    ("notion-token", re.compile(r"\b(?:secret_|ntn_)[A-Za-z0-9]{40,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    # Credentials passed on a command line. These turn up inside Claude allow rules and
    # shell history, and the quoted forms can contain spaces.
    ("basic-auth", re.compile(r"""(?:(?<![\w-])-u|--user)[\s=]+(?:\\?'[^':\n]+:([^'\n]{3,})'|\\?"[^":\n]+:([^"\n]{3,})"|[^\s:'"\\]+:([^\s'"]{3,}))""")),
    ("bearer-token", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})")),
    ("flag-credential", re.compile(r"""(?i)(?<![A-Za-z0-9-])--?(?:password|passwd|passphrase|token|secret|api[-_]?key)[\s=]+(?:\\?'([^'\n]{3,})'|\\?"([^"\n]{3,})"|([^\s'"\\]{6,}))""")),
    ("url-credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:([^/\s:@'\"]{3,})@")),
]

# KEY=value style secrets. Only checked in config-like files, because in code and
# transcripts the same shape is mostly variable names and noise.
GENERIC = re.compile(
    r"""(?i)["']?\b([A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|AUTH)[A-Z0-9_.-]*)["']?\s*[:=]\s*(?:"([^"\n]{8,})"|'([^'\n]{8,})'|([^\s"',#}]{8,}))"""
)
# KEY: | or KEY: > in YAML starts a block whose lines carry the value.
BLOCK = re.compile(
    r"""(?i)^\s*["']?([A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)[A-Z0-9_.-]*)["']?\s*:\s*[|>][+-]?\s*$"""
)
PLACEHOLDER = re.compile(
    r"(?i)^(?:your|xxx|changeme|example|placeholder|dummy|redacted|\[redacted|<|\$\{|\$\(|process\.env|os\.environ|env\(|none|null|true|false|undefined)"
)
# Rules whose match is often a variable or a placeholder rather than a value.
SOFT_RULES = {"basic-auth", "bearer-token", "flag-credential"}
# "the passcode is X" in notes. Checked in note-like files only.
PROSE = re.compile(
    r"""(?i)\b(pass(?:code|word|phrase)|pwd)\b[^\n]{0,30}?(?:\bis\b|:|=)\s*[`'"*]{0,3}([^\s`'"*,;)]{6,})"""
)
NOTE_EXT = {".md", ".txt", ".rst"}
# Account-style numbers: grouped digits (1234-5678-9012) or one long run.
ACCOUNT = re.compile(r"(?<![\w.-])(?:\d{3,6}[- ]){2,5}\d{3,6}(?![\w-])|(?<![\w.])\d{9,19}(?![\w.])")
FINANCE_WORD = re.compile(r"(?i)\b(account|acct|routing|iban|swift|brokerage|bank|ira|401k|card number|ssn|social security|tax id|ein)\b")
# A long unbroken run with both letters and digits: key material, tokens, hashes.
OPAQUE = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
CONFIG_EXT = {".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".plist", ".sh", ".zsh", ".bash"}
SENSITIVE_NAME = re.compile(
    r"(?i)(^\.env|\.pem$|\.key$|\.p12$|\.pfx$|^id_(rsa|ed25519|ecdsa)|service[_-]?account.*\.json$|credentials.*\.json$|\.netrc$|\.pgpass$)"
)
DATA_EXT = {".csv", ".tsv", ".xlsx", ".xls", ".xlsm", ".parquet", ".sqlite", ".sqlite3", ".db", ".sql", ".jsonl.gz"}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE = re.compile(r"^\+?\d[\d\s().-]{7,}\d$")
PII_HEADER = re.compile(r"(?i)(e-?mail|phone|mobile|cell|address|street|zip|postal|birth|dob|ssn|social|passport|first.?name|last.?name|full.?name|salary|account.?number)")


def last4(value):
    """A tail short enough that it cannot help anyone guess the value."""
    value = value.strip()
    if len(value) >= 20:
        return value[-4:]
    if len(value) >= 12:
        return "**" + value[-2:]
    return "****"


def secret_group(m):
    """Index of the capture group that holds the value (0 when the whole match is the value)."""
    return next((i for i, g in enumerate(m.groups(), 1) if g), 0)


def looks_real(value):
    value = value.rstrip(".")
    if PLACEHOLDER.match(value) or "$" in value or "%s" in value:
        return False
    return True


def is_note_file(name):
    return os.path.splitext(name.lower())[1] in NOTE_EXT


def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")


def is_config_file(name):
    lower = name.lower()
    ext = os.path.splitext(lower)[1]
    if lower.startswith(".env") or lower.endswith(".env") or ext in CONFIG_EXT:
        return True
    return ext == ".json" and "package" not in lower and "lock" not in lower


def scan_line(line, config_like, note_like=False):
    """Yield (rule, key_name, last4) for one line. Values never leave this function whole."""
    if len(line) > MAX_LINE:
        line = line[:MAX_LINE]
    claimed = []
    for name, rx in RULES:
        for m in rx.finditer(line):
            if any(m.start() < e and s < m.end() for s, e in claimed):
                continue
            value = m.group(secret_group(m))
            if name in SOFT_RULES and not looks_real(value):
                continue
            claimed.append((m.start(), m.end()))
            yield name, None, ("n/a" if name == "private-key" else last4(value))
    if config_like:
        b = BLOCK.match(line)
        if b:
            yield "multiline-value", b.group(1), "n/a"
        for m in GENERIC.finditer(line):
            g = next(i for i in (2, 3, 4) if m.group(i))
            if any(m.start(g) < e and s < m.end(g) for s, e in claimed):
                continue
            value = m.group(g)
            # Format strings and shell expansions are templates, not values.
            if PLACEHOLDER.match(value) or value.isdigit() or "%s" in value or "$" in value:
                continue
            yield "assignment", m.group(1), last4(value)
    if note_like:
        for m in PROSE.finditer(line):
            if any(m.start(2) < e and s < m.end(2) for s, e in claimed):
                continue
            value = m.group(2).rstrip(".")
            # Prose is noisy, so only count things that look generated: a digit or mixed case.
            if not looks_real(value) or not (re.search(r"\d", value) or (value.lower() != value and value.upper() != value)):
                continue
            yield "prose-credential", m.group(1).lower(), last4(value)


def opaque_hit(line):
    for m in OPAQUE.finditer(line):
        v = m.group(0)
        if re.search(r"\d", v) and re.search(r"[A-Za-z]", v) and "/" not in v[:1] and not v.startswith(("http", "sha")):
            return True
    return False


def mask_text(text):
    """Return text with every credential-shaped span replaced by a tag. Used to show rules safely."""
    spans = []
    for name, rx in RULES:
        for m in rx.finditer(text):
            g = secret_group(m)
            if name in SOFT_RULES and not looks_real(m.group(g)):
                continue
            spans.append((m.start(g), m.end(g), name))
    for m in GENERIC.finditer(text):
        g = next(i for i in (2, 3, 4) if m.group(i))
        if looks_real(m.group(g)) and not m.group(g).isdigit():
            spans.append((m.start(g), m.end(g), "assignment"))
    out, pos = [], 0
    for s, e, name in sorted(spans):
        if s < pos:
            continue
        out.append(text[pos:s])
        out.append("<masked %s, ends %s>" % (name, "n/a" if name == "private-key" else last4(text[s:e])))
        pos = e
    out.append(text[pos:])
    return "".join(out), bool(spans)


def walk(paths):
    for root in paths:
        root = os.path.expanduser(root)
        if os.path.isfile(root):
            yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for f in filenames:
                yield os.path.join(dirpath, f)


def is_binary(path):
    try:
        with open(path, "rb") as fh:
            return b"\0" in fh.read(8192)
    except OSError:
        return True


def loose_mode(path):
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        return oct(mode & 0o777)
    return None


def cmd_tree(paths):
    for path in walk(paths):
        if os.path.islink(path):
            continue
        name = os.path.basename(path)
        sensitive = bool(SENSITIVE_NAME.search(name))
        if sensitive:
            mode = loose_mode(path)
            if mode:
                emit({"kind": "loose-permissions", "path": path, "mode": mode})
        if is_binary(path):
            continue
        config_like = is_config_file(name)
        note_like = is_note_file(name)
        seen = set()
        finance = False
        try:
            with open(path, "r", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    if note_like:
                        finance = finance or bool(FINANCE_WORD.search(line))
                        if finance and ACCOUNT.search(line) and ("account-number", n) not in seen:
                            seen.add(("account-number", n))
                            emit({"kind": "secret", "path": path, "line": n, "rule": "account-number", "last4": "****"})
                    for rule, key, tail in scan_line(line, config_like, note_like):
                        sig = (rule, key, tail)
                        if sig in seen:
                            continue
                        seen.add(sig)
                        out = {"kind": "secret", "path": path, "line": n, "rule": rule, "last4": tail}
                        if key:
                            out["key"] = key
                        emit(out)
        except OSError as e:
            emit({"kind": "error", "path": path, "error": str(e)})


def find_repos(paths):
    for root in paths:
        root = os.path.expanduser(root)
        for dirpath, dirnames, _ in os.walk(root):
            if ".git" in dirnames:
                yield dirpath
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, errors="replace").stdout


def safe_remote(url):
    # Remote URLs can embed a token; report the host and path only.
    return re.sub(r"://[^@/]+@", "://<credentials>@", url)


def cmd_history(paths):
    for repo in find_repos(paths):
        remotes = sorted({safe_remote(l.split()[1]) for l in git(repo, "remote", "-v").splitlines() if l.strip()})
        for l in git(repo, "remote", "-v").splitlines():
            for rule, _, tail in scan_line(l, False):
                emit({"kind": "secret", "repo": repo, "where": "git remote url", "rule": rule, "last4": tail})
        unpushed = git(repo, "rev-list", "--count", "@{u}..HEAD").strip() if remotes else ""
        emit({"kind": "repo", "repo": repo, "remotes": remotes, "unpushed_commits": unpushed or None})

        tracked = set(git(repo, "ls-files").splitlines())
        for p in sorted(set(git(repo, "log", "--all", "--diff-filter=A", "--name-only", "--format=").splitlines())):
            lower = p.lower()
            if any(lower.endswith(ext) for ext in DATA_EXT):
                emit({"kind": "data-file-in-history", "repo": repo, "path": p, "still_tracked": p in tracked})

        proc = subprocess.Popen(
            ["git", "-C", repo, "log", "--all", "-p", "--no-color", "--no-ext-diff", "-U0", "--format=commit %H"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace",
        )
        commit, path, seen = None, None, set()
        for line in proc.stdout:
            if line.startswith("commit "):
                commit = line[7:15]
            elif line.startswith("+++ "):
                path = line[6:].rstrip("\n") if line.startswith("+++ b/") else None
            elif line.startswith("+") and path:
                for rule, key, tail in scan_line(line[1:], is_config_file(os.path.basename(path))):
                    sig = (path, rule, key, tail)
                    if sig in seen:
                        continue
                    seen.add(sig)
                    out = {"kind": "secret-in-history", "repo": repo, "commit": commit, "path": path,
                           "rule": rule, "last4": tail, "still_tracked": path in tracked}
                    if key:
                        out["key"] = key
                    emit(out)
        proc.wait()


def cmd_pii(paths):
    now = time.time()
    for path in walk(paths):
        lower = path.lower()
        ext = next((e for e in DATA_EXT if lower.endswith(e)), None)
        if not ext:
            continue
        try:
            st = os.stat(path)
        except OSError:
            continue
        out = {"kind": "data-file", "path": path, "bytes": st.st_size,
               "days_since_modified": int((now - st.st_mtime) / 86400)}
        if ext in (".csv", ".tsv"):
            try:
                with open(path, newline="", errors="replace") as fh:
                    reader = csv.reader(fh, delimiter="\t" if ext == ".tsv" else ",")
                    header = next(reader, [])
                    hits = [0] * len(header)
                    rows = 0
                    for row in reader:
                        rows += 1
                        if rows <= 500:
                            for i, cell in enumerate(row[: len(header)]):
                                cell = cell.strip()
                                if EMAIL.fullmatch(cell) or PHONE.match(cell):
                                    hits[i] += 1
                out["rows"] = rows
                # Column names only, never cell values.
                out["pii_columns"] = [h for i, h in enumerate(header) if hits[i] or PII_HEADER.search(h)]
            except (OSError, csv.Error) as e:
                out["error"] = str(e)
        else:
            out["note"] = "binary format; inspect column names manually"
        emit(out)


SETTINGS_NAME = re.compile(r"^(settings.*\.json.*|\.mcp\.json|\.claude\.json.*|claude_desktop_config\.json)$")


def settings_files(paths):
    for root in paths:
        root = os.path.expanduser(root)
        if os.path.isfile(root):
            yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for f in filenames:
                if not SETTINGS_NAME.match(f):
                    continue
                if f.startswith("settings") and os.path.basename(dirpath) != ".claude":
                    continue
                yield os.path.join(dirpath, f)


def emit_servers(path, servers, scope):
    for name, cfg in (servers or {}).items():
        if not isinstance(cfg, dict):
            continue
        cmd = " ".join([str(cfg.get("command", ""))] + [str(a) for a in cfg.get("args", [])]).strip()
        masked, hit = mask_text(cmd or str(cfg.get("url", "")))
        emit({"kind": "mcp-server", "path": path, "scope": scope, "name": name, "type": cfg.get("type"),
              "command_or_url": masked, "masked": hit,
              "env_keys": sorted((cfg.get("env") or {}).keys()),
              "header_keys": sorted((cfg.get("headers") or {}).keys())})


def cmd_settings(paths):
    """Print what a settings file allows without printing a credential a rule may carry."""
    for path in settings_files(paths):
        try:
            with open(path, "r", errors="replace") as fh:
                raw = fh.read()
            data = json.loads(raw)
        except (OSError, ValueError) as e:
            emit({"kind": "error", "path": path, "error": type(e).__name__})
            continue
        if not isinstance(data, dict):
            continue
        lines = raw.splitlines()

        def line_of(value):
            enc = json.dumps(value)
            return next((n for n, l in enumerate(lines, 1) if enc in l), None)

        mode = loose_mode(path)
        emit({"kind": "settings-file", "path": path, "mode": mode or "owner-only"})
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        for lst in ("allow", "ask", "deny"):
            for rule in perms.get(lst) or []:
                if not isinstance(rule, str):
                    continue
                masked, hit = mask_text(rule)
                emit({"kind": "rule", "path": path, "list": lst, "line": line_of(rule), "rule": masked, "masked": hit})
        for key in ("defaultMode", "additionalDirectories"):
            if key in perms:
                emit({"kind": "setting", "path": path, "key": "permissions." + key, "value": perms[key]})
        for key in ("enableAllProjectMcpServers", "skipDangerousModePermissionPrompt", "enabledMcpjsonServers", "enabledPlugins"):
            if key in data:
                emit({"kind": "setting", "path": path, "key": key, "value": data[key]})
        if isinstance(data.get("env"), dict):
            emit({"kind": "env-keys", "path": path, "keys": sorted(data["env"].keys())})
        for event, groups in (data.get("hooks") or {}).items() if isinstance(data.get("hooks"), dict) else []:
            for group in groups or []:
                for hook in (group or {}).get("hooks", []):
                    masked, hit = mask_text(str(hook.get("command", "")))
                    emit({"kind": "hook", "path": path, "event": event, "matcher": group.get("matcher"),
                          "command": masked, "masked": hit})
        emit_servers(path, data.get("mcpServers"), "top-level")
        for proj, cfg in (data.get("projects") or {}).items() if isinstance(data.get("projects"), dict) else []:
            if isinstance(cfg, dict):
                emit_servers(path, cfg.get("mcpServers"), proj)
                if cfg.get("allowedTools"):
                    emit({"kind": "project-allowed-tools", "path": path, "project": proj,
                          "tools": [mask_text(str(t))[0] for t in cfg["allowedTools"]]})


def json_key_paths(obj, prefix="", depth=0, out=None):
    out = [] if out is None else out
    if len(out) >= 300 or depth > 5:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = prefix + "." + str(k) if prefix else str(k)
            if isinstance(v, (dict, list)):
                json_key_paths(v, p, depth + 1, out)
            else:
                out.append("%s (%s)" % (p, type(v).__name__))
    elif isinstance(obj, list) and obj:
        json_key_paths(obj[0], prefix + "[]", depth + 1, out)
    return out


KEY_LINE = re.compile(r"^\s*(?:export\s+)?[\"']?([A-Za-z_][A-Za-z0-9_.-]*)[\"']?\s*[:=]")


def cmd_keys(paths):
    """Key names only. The way to learn what a secrets file holds."""
    for path in paths:
        path = os.path.expanduser(path)
        try:
            with open(path, "r", errors="replace") as fh:
                raw = fh.read()
        except OSError as e:
            emit({"kind": "error", "path": path, "error": type(e).__name__})
            continue
        keys = None
        if path.lower().endswith(".json") or raw.lstrip().startswith("{"):
            try:
                keys = json_key_paths(json.loads(raw))
            except ValueError:
                keys = None
        if keys is None:
            keys = []
            for line in raw.splitlines():
                m = KEY_LINE.match(line)
                if m and not line.lstrip().startswith("#") and m.group(1) not in keys:
                    keys.append(m.group(1))
        emit({"kind": "keys", "path": path, "mode": loose_mode(path) or "owner-only", "keys": keys})


def cmd_locate(args):
    """Where a pattern occurs. Path and line number only, so a hit on a secret's line stays safe."""
    if len(args) < 2:
        sys.stderr.write(__doc__)
        sys.exit(2)
    rx = re.compile(args[0])
    for path in walk(args[1:]):
        if os.path.islink(path) or is_binary(path):
            continue
        hits = []
        try:
            with open(path, "r", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    if rx.search(line):
                        hits.append(n)
                        if len(hits) >= 200:
                            break
        except OSError:
            continue
        if hits:
            emit({"kind": "match", "path": path, "count": len(hits), "lines": hits})


def cmd_show(paths):
    """Print a file for reading, with every line that could carry a secret or an identifier withheld.

    This is the safe replacement for cat and Read on anything inside the audited workspace:
    notes, configs, scripts, settings. It errs toward withholding.
    """
    for path in paths:
        path = os.path.expanduser(path)
        if is_binary(path):
            emit({"kind": "error", "path": path, "error": "binary or unreadable"})
            continue
        sys.stdout.write("=== %s (%s)\n" % (path, loose_mode(path) or "owner-only"))
        block_indent = None
        with open(path, "r", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                text = line.rstrip("\n")
                indent = len(text) - len(text.lstrip())
                reason = None
                if block_indent is not None:
                    if text.strip() == "" or indent > block_indent:
                        reason = "multiline-value"
                    else:
                        block_indent = None
                if reason is None:
                    hits = [r for r, _, _ in scan_line(text, True, True)]
                    if "multiline-value" in hits:
                        block_indent = indent
                        sys.stdout.write("%5d  %s\n" % (n, text))
                        continue
                    if hits:
                        reason = hits[0]
                    elif "-----BEGIN" in text or "-----END" in text:
                        reason = "private-key"
                    elif ACCOUNT.search(re.sub(r"\S*/\S*", " ", text)):
                        reason = "number"  # digits inside a file path do not count
                    elif opaque_hit(text):
                        reason = "opaque-value"
                    elif EMAIL.search(text):
                        reason = "email"
                if reason:
                    sys.stdout.write("%5d  [line withheld: %s]\n" % (n, reason))
                else:
                    sys.stdout.write("%5d  %s\n" % (n, text[:400]))


def main():
    modes = {"tree": cmd_tree, "history": cmd_history, "pii": cmd_pii,
             "settings": cmd_settings, "keys": cmd_keys, "locate": cmd_locate, "show": cmd_show}
    if len(sys.argv) < 3 or sys.argv[1] not in modes:
        sys.stderr.write(__doc__)
        sys.exit(2)
    modes[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()
