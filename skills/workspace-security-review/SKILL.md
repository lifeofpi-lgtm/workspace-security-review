---
name: workspace-security-review
description: Read-only security review of a Claude Code workspace (your projects folder plus ~/.claude) that produces a report of every vulnerability with a proposed fix. Covers leaked API keys and tokens on disk, in git history and in Claude transcripts; client data and PII exports; dependency advisories and app auth; cron, launchd and headless `claude -p` jobs; and over-broad Claude permission rules. Use whenever someone asks to audit, scan or review their setup for security, check for leaked keys or secrets, see what Claude can access or auto-approve, run a monthly or recurring security check, or compare against a previous security report, even if they do not say "security review".
---

# Workspace security review

People who work with Claude Code pile up risk quietly: a token pasted into a chat lands in `~/.claude/history.jsonl`, a client export gets committed, a `Bash(git *)` allow rule lets a push happen unattended, a nightly `claude -p` job reads untrusted web content with shell access. This skill finds those, ranks them, and proposes a fix for each. It changes nothing.

The output is one report: what is wrong, where, why it matters, how to fix it, and who has to do the fix (Claude after approval, or only the user, for things like key rotation).

## Ground rules

These exist because a security review that leaks is worse than none: the report and the transcripts of the run are themselves files on disk.

- **Read-only.** No deletes, chmod, settings edits, history rewrites, pushes, key rotations or provider calls. Every fix is a proposal. If the user later approves fixes, see "Applying fixes" at the end.
- **Never let a secret value reach output.** Not chat, not a subagent prompt, not a tool result, not the report. A tool result counts even if you never repeat it: every command's output is saved in the session's transcript on disk. Report the file, line, key name and at most the last 4 characters. Use `scripts/scan_secrets.py`, which masks inside its own process. Do not `cat` a secrets file, even with a `sed` mask: masks miss multi-line YAML and values that contain spaces.
- **Read the audited workspace through the scanner, never directly.** Secrets sit in files that look safe. A Claude settings file can hold `Bash(curl -u 'user:password' ...)` in an allow rule. A `handoff.md` can say "the passcode is ...". A deploy file can hold a multi-line key. A notes file can hold an account number. Each of these leaked in real or test runs of this review, every time because a file was opened with Read or `cat`, or searched with a grep that printed the matching line. So inside the scope being audited, do not use Read, `cat`, `head`, `tail`, `sed`, `awk`, `jq` or a line-printing grep on any file. Use:
  - `scan_secrets.py show <file>`: the file with line numbers, with every line that could carry a secret, a long number or an email withheld. This is how you read notes, scripts, configs and code.
  - `scan_secrets.py settings <path>`: every allow, ask and deny rule with its line number, hooks, MCP server names and env key names, with any credential inside a rule masked. Use it for every settings file, `.mcp.json` and `~/.claude.json`.
  - `scan_secrets.py keys <file>`: key names in an env, JSON or YAML file, no values.
  - `scan_secrets.py locate '<regex>' <path>`: file and line numbers where a pattern occurs, no text.
  - `/usr/bin/grep -c` or `-l` for counts and file names, and `head -1` for a CSV header.

  The skill's own files, earlier reports and the notes in the save folder are yours to read normally. Do not write your own mask: home-made masks missed a value with spaces in one run and a short value in another.
- **Refer to personal data by file and column, never by record.** "contacts.csv, columns email and phone, 3,412 rows", not a sample row.
- **Your grep may not see secrets.** `rg` and ugrep (which some shells alias as `grep`) skip gitignored files by default, and `.env` files are usually gitignored. Use the bundled script or the system grep (`/usr/bin/grep`).
- **Network is limited to read-only lookups:** `gh repo view`, `npm audit`, `pip-audit` and similar. Never call a provider API to test whether a key is live; that is the user's call to make.

## Step 1: Set the scope

Work out these before scanning. Take them from the user's request where given; otherwise use the defaults and say which you used.

| What | Default |
|---|---|
| Workspace root | The folder that holds the user's projects. Often the current directory or its parent. Ask if it is unclear. |
| Claude config | `$CLAUDE_CONFIG_DIR` if set, else `~/.claude`, plus `~/.claude.json` |
| Other places secrets live | `~/.config`, `~/.ssh` (permissions only), `~/.netrc`, shell rc files |
| Where to save the report | A `security-reviews/` folder in the workspace root, unless the user names one |
| Previous report | The newest `security-review-*.html` in the save folder, if any |

Also read any `CLAUDE.md` or notes in the save folder. Earlier reviews may have recorded decisions such as "git push stays on ask, not deny" or "the demo portal token is sample data". Respect settled decisions and do not re-raise them as findings unless the facts changed; if they did, say what changed.

## Step 2: Audit six areas

Read `references/areas.md` for what to check in each area and the fix to propose. The areas are independent, so for a workspace with more than a handful of projects, run them as six parallel read-only subagents. For a small workspace, do them yourself in sequence.

1. Working-tree secrets
2. Git history and remotes
3. Client data and PII
4. Apps, dependencies and servers
5. Scheduled and headless jobs
6. Claude permissions and transcripts

When you brief a subagent, paste `references/auditor-brief.md` into its prompt word for word (it holds the ground rules above plus the working rules that keep an auditor's own log clean), fill in the scope paths and the script path, and ask it to return findings in the shape below. Subagents are where leaks have happened: they run the most commands, and their logs are files on disk that nobody reads.

```
- area: <1-6>
  severity: critical | high | medium | low
  title: <short>
  location: <path:line, repo@commit, or settings file + rule>
  evidence: <rule name, key name, last 4 only, column names, mode bits>
  why: <one sentence on the real-world risk>
  fix: <plain-language fix with exact commands or settings edit>
  owner: claude-after-approval | user-only
  effort: S | M | L
```

## Step 3: Verify before you report

Subagents over-report. Check every critical and high finding yourself before it goes in the report: open the settings file, rerun the scan on that one path, confirm repo visibility with `gh repo view --json visibility`. Drop what you cannot confirm, or keep it marked "unverified". Merge duplicates: the same token found in a `.env`, in git history and in a transcript is one finding with three locations, and it needs rotating once.

### Severity

- **Critical:** a live-looking credential or client PII reachable by someone else right now: in a public repo, in a public deploy, or in a remote URL.
- **High:** a credential or PII in a private remote or in history that will be pushed; an unattended job that can run shell or write tools on untrusted input; permission rules that let Claude push, delete or write to production systems without asking.
- **Medium:** a secret only on local disk with loose permissions; stale exports; dependency advisories without a known exploit in the app's use; deployed apps without auth or rate limits.
- **Low:** hygiene: duplicate keys, old backups, broad read rules, missing `.gitignore` entries.

Raise severity one step when the repo is public or the data belongs to a client. Lower it one step when the value is clearly a sample, test or revoked key and the user has confirmed it.

## Step 4: Compare with the previous report

If there is a previous report, read it and mark every finding:

- **New:** not in the last report
- **Still open:** in the last report, not fixed
- **Fixed:** in the last report, now resolved (verify it, do not assume)
- **Regressed:** was marked fixed, is back

Carry forward any open user-only to-dos from the last report with their current status. If there is no previous report, everything is new; say this is the baseline.

## Step 5: Write the report

Fill `assets/report-template.html`. Keep its structure; replace the example rows. Name the file `security-review-YYYY-MM-DD.html` in the save folder. The sections are:

1. **Summary:** counts by severity, counts of new, fixed and regressed, and one plain-language paragraph on what matters most.
2. **Fix first:** each critical and high finding, with what it is, where, why it matters, the proposed fix with exact commands, and who must do it.
3. **All findings:** one table row each: ID, severity, status, area, location, issue, proposed fix, owner, effort.
4. **Fixed since last review.**
5. **Open to-dos for the user:** the things only they can do (rotate a key, change a password, flip an app setting).
6. **Not verified, and how this was run:** scope, tools, anything skipped or blocked, and why.

Write fixes for a reader who is not a security specialist. "Rotate the Stripe key ending `9f2c` in the Stripe dashboard, then put the new one in `.env` and run `chmod 600 .env`" beats "remediate credential exposure".

Before you deliver, scan your own report: `python3 scripts/scan_secrets.py tree <report.html>`. It should print no `secret` lines. If it prints one, fix the report first.

Then scan the run's own logs, because a slip in a tool result is a new copy of a secret: `python3 scripts/scan_secrets.py tree <this session's transcript and its subagent and tool-result files>` (under `~/.claude/projects/<project>/<session id>*`). Report any `secret` line there as a finding against this run, with the file name, and propose deleting or redacting that file. Say so plainly in chat as well.

## Step 6: Deliver

- If an Artifact tool is available (Claude desktop or claude.ai), publish the HTML as a **private** artifact and do not share it. The report maps where every credential lives, so it should not travel.
- Otherwise, give the user the local file path.

In chat, give the counts, the top three fixes, and the file path or link. Do not paste the findings table into chat.

## Step 7: Offer to make it recurring

Once the first report is out, offer to schedule a monthly rerun that compares against the latest report. `references/scheduling.md` covers the options and their limits, plus a self-contained prompt for the scheduled run. In short: it needs local disk access, so a cloud routine cannot do it, and headless `claude -p` turns every "ask" permission rule into a refusal.

## Applying fixes (only after the user approves)

The review ends at the report. If the user then asks you to fix things:

- Do one approved item at a time, and say what each changed.
- Copy any settings file to `<name>.bak-YYYY-MM-DD` before editing it, and check that JSON still parses (`jq . file`).
- Key rotation, password changes and app or account settings are the user's to do. Give them the exact click path.
- For history rewrites, use `git filter-repo` if installed, else `git filter-branch --index-filter`. Back up the files first, because filter-branch removes them from the working tree too. Push with `--force-with-lease=<branch>:<original remote sha>`, because filter-branch also rewrites `refs/remotes/origin/*` and a bare `--force-with-lease` then compares against the wrong ref. Tell the user that GitHub keeps old commits reachable by SHA until it purges them, and that GitHub Support can purge them sooner. Rotation comes first either way: a rewrite does not un-leak a key.
- Prefer "ask" rules over "deny" rules when tightening Claude permissions, unless the user wants a hard block. Deny takes the capability away entirely; ask keeps it with a human check.
