# Workspace Security Review

<img src="media/security-review.webp" alt="Animation: a scan sweeps a Claude Code workspace, flagged files lift out as cards whose secret values collapse to the last 4 characters, the cards snap into a report ranked by severity, and each row gains a proposed fix" width="800">

A Claude Code skill that audits your own Claude Code setup for security problems and writes a report with a proposed fix for every finding. It is read-only: it changes nothing until you approve a fix.

If you use Claude Code daily, risk builds up quietly:

- A token you pasted into a chat now lives in `~/.claude/history.jsonl` and in session transcripts.
- A client export got committed and pushed.
- A `Bash(git *)` allow rule lets Claude push without asking.
- A nightly `claude -p` job reads web content with shell access, so any article can try to steer it.

This skill finds those things, ranks them, and tells you exactly what to do about each.

## What it checks

| Area | Examples |
|---|---|
| Working-tree secrets | `.env` files, service-account keys, inline tokens in MCP configs, loose file permissions, stale backups |
| Git history and remotes | Keys committed and later deleted, data files in history, unpushed commits carrying data, public repos |
| Client data and PII | CSV and spreadsheet exports, reported by file and column only, never by record |
| Apps and dependencies | `npm audit` / `pip-audit`, deployed apps without auth, weak app passwords, write-capable tools with no dry run |
| Scheduled and headless jobs | cron, launchd and scheduled tasks running `claude -p`, `--dangerously-skip-permissions`, prompt-injection paths |
| Claude permissions and transcripts | Broad allow rules, whole-home reads, auto-approved MCP writes, tokens sitting in transcripts |

## How it keeps the review from leaking

A security review creates its own transcripts, so the skill never lets a secret value reach output. The bundled scanner, `scripts/scan_secrets.py`, cuts every match to its last 4 characters inside its own process. It uses only the Python standard library. It also avoids the common trap where `rg` and ugrep skip gitignored files, which is exactly where `.env` files live.

Masking matches is not enough on its own. Secrets also sit in files that look safe to open: a password inside a Claude allow rule (`curl -u 'user:pass'`), a passcode written in a sentence in a handoff note, a multi-line key in a deploy file, an account number in a finance note. In real runs, auditors that opened such files with Read or `cat`, or wrote their own `sed` masks, printed those values into their logs. So the skill reads everything in the audited folder through the scanner:

- `show FILE` prints a file with line numbers and withholds every line that could carry a secret, a long number or an email.
- `settings PATH` lists every allow, ask and deny rule with its line number, hooks, MCP server names and env key names, with credentials inside rules masked.
- `keys FILE` lists the key names in an env, JSON or YAML file, without values.
- `locate REGEX PATH` gives the file and line numbers where a pattern occurs, never the text.

Every subagent gets `references/auditor-brief.md` pasted into its prompt, and the run ends by scanning its own logs and reporting any hit as a finding.

## The report

One HTML file per run (published as a private artifact in the Claude desktop app, otherwise saved locally):

1. Summary: counts by severity, plus new, fixed and regressed since the last run
2. Fix first: each critical and high finding, with where it is, why it matters, the exact fix, and whether you or Claude does it
3. All findings in one table
4. Fixed since the last review
5. Open to-dos only you can do (rotate a key, change a password)
6. What was not verified, and how the run was done

Run it monthly and each report compares itself with the last one. It respects decisions you have recorded, for example "this demo token is sample data".

## Install

### As a plugin (recommended)

Inside Claude Code:

```
/plugin marketplace add lifeofpi-lgtm/workspace-security-review
/plugin install workspace-security-review@workspace-security-review
```

### Manually

```bash
git clone https://github.com/lifeofpi-lgtm/workspace-security-review.git
cp -R workspace-security-review/skills/workspace-security-review ~/.claude/skills/
```

## Usage

From the folder that holds your projects, type `/workspace-security-review`, or just ask: "check my Claude setup for leaked keys", "what can Claude do without asking me?", "run this month's security review".

To make it recurring, ask Claude to schedule it after the first run. `references/scheduling.md` explains the options. In short: it needs your local disk, so cloud routines cannot run it, and headless `claude -p` treats every "ask" permission rule as a refusal.

## Files

```
skills/workspace-security-review/
  SKILL.md                    workflow, ground rules, severity, report outline
  references/areas.md         what to check in each of the six areas, and the fix to propose
  references/scheduling.md    running it monthly: desktop scheduled tasks, cron/launchd, and a prompt template
  references/auditor-brief.md the brief pasted into every auditor subagent
  scripts/scan_secrets.py     masked scanner: tree, history, pii, show, settings, keys and locate modes
  assets/report-template.html report layout, light and dark
  evals/                      test cases that build a fake workspace with planted problems
  evals/check_leaks.py        searches a run's logs for any planted value or 8-character piece of one
```

## Testing

The `evals/` folder holds four test cases. Each builds a throwaway workspace with fake secrets, PII, loose permissions and a risky cron job, then checks that the report finds them, leaks no value and changes nothing. Two of them plant secrets in the places that leaked in real runs (allow rules, notes, multi-line YAML, quoted values with spaces, a finance note). One runs a full review, the other a single auditor given only the brief. After a run, check every log it wrote: `python3 evals/check_leaks.py <planted-values-file> <log folder>` exits 1 if any planted value, or any 8-character piece of one, appears.

On those two cases, with Sonnet as the auditor: the 1.0.0 instructions leaked planted values in 4 of 4 runs, and 1.1.0 leaked none in 6 of 6. That is a small sample, so treat it as strong evidence, not proof. The fake tokens are generated at run time, so none is stored in this repo. With Claude Code 2.1.269 or later, from `skills/workspace-security-review/`:

```bash
claude plugin eval . --allow-tools Write,Edit,Bash --scaffold
```

## Limits

- The scanner matches known token shapes and `KEY=value` lines in config files. It will miss secrets in unusual formats; the skill also reads the files it finds risky.
- It never tests whether a key is live. Rotate anything it finds, whatever its age.
- It proposes fixes; applying them is a separate, approved step.

## License

MIT
