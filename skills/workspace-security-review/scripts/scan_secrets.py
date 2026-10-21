#!/usr/bin/env python3
"""Find secrets, data files and loose file permissions without printing a secret value.

Every matched value is cut to its last 4 characters inside this process, so the output
is safe to land in a transcript, a subagent log or a report. That is the whole point:
masking with sed after a `cat` misses multi-line values and values with spaces.

Usage:
  scan_secrets.py tree PATH [PATH ...]      secrets in files on disk, plus loose modes
  scan_secrets.py history PATH [PATH ...]   secrets and data files in every git repo found
  scan_secrets.py pii PATH [PATH ...]       data exports and the PII columns they hold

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
    ("url-credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:([^/\s:@'\"]{3,})@")),
]

# KEY=value style secrets. Only checked in config-like files, because in code and
# transcripts the same shape is mostly variable names and noise.
GENERIC = re.compile(
    r"""(?i)["']?\b([A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|AUTH)[A-Z0-9_.-]*)["']?\s*[:=]\s*["']?([^\s"',#}]{8,})"""
)
PLACEHOLDER = re.compile(
    r"(?i)^(?:your|xxx|changeme|example|placeholder|dummy|redacted|\[redacted|<|\$\{|\$\(|process\.env|os\.environ|env\(|none|null|true|false|undefined)"
)
CONFIG_EXT = {".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".plist", ".sh", ".zsh", ".bash"}
SENSITIVE_NAME = re.compile(
    r"(?i)(^\.env|\.pem$|\.key$|\.p12$|\.pfx$|^id_(rsa|ed25519|ecdsa)|service[_-]?account.*\.json$|credentials.*\.json$|\.netrc$|\.pgpass$)"
)
DATA_EXT = {".csv", ".tsv", ".xlsx", ".xls", ".xlsm", ".parquet", ".sqlite", ".sqlite3", ".db", ".sql", ".jsonl.gz"}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE = re.compile(r"^\+?\d[\d\s().-]{7,}\d$")
PII_HEADER = re.compile(r"(?i)(e-?mail|phone|mobile|cell|address|street|zip|postal|birth|dob|ssn|social|passport|first.?name|last.?name|full.?name|salary|account.?number)")


def last4(value):
    value = value.strip()
    return value[-4:] if len(value) >= 8 else "****"


def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")


def is_config_file(name):
    lower = name.lower()
    ext = os.path.splitext(lower)[1]
    if lower.startswith(".env") or lower.endswith(".env") or ext in CONFIG_EXT:
        return True
    return ext == ".json" and "package" not in lower and "lock" not in lower


def scan_line(line, config_like):
    """Yield (rule, key_name, last4) for one line. Values never leave this function whole."""
    if len(line) > MAX_LINE:
        line = line[:MAX_LINE]
    claimed = []
    for name, rx in RULES:
        for m in rx.finditer(line):
            if any(m.start() < e and s < m.end() for s, e in claimed):
                continue
            claimed.append((m.start(), m.end()))
            value = m.group(1) if m.groups() else m.group(0)
            yield name, None, ("n/a" if name == "private-key" else last4(value))
    if config_like:
        for m in GENERIC.finditer(line):
            if any(m.start(2) < e and s < m.end(2) for s, e in claimed):
                continue
            value = m.group(2)
            # Format strings and shell expansions are templates, not values.
            if PLACEHOLDER.match(value) or value.isdigit() or "%s" in value or "$" in value:
                continue
            yield "assignment", m.group(1), last4(value)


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
        seen = set()
        try:
            with open(path, "r", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    for rule, key, tail in scan_line(line, config_like):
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


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("tree", "history", "pii"):
        sys.stderr.write(__doc__)
        sys.exit(2)
    {"tree": cmd_tree, "history": cmd_history, "pii": cmd_pii}[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()
