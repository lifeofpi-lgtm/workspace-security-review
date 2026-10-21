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
  scripts/scan_secrets.py     masked scanner: tree, git history and PII modes
  assets/report-template.html report layout, light and dark
  evals/                      test cases that build a fake workspace with planted problems
```

## Testing

The `evals/` folder holds two test cases. Each builds a throwaway workspace with fake secrets, PII, loose permissions and a risky cron job, then checks that the report finds them, leaks no full value and changes nothing. The fake tokens are generated at run time, so none is stored in this repo. With Claude Code 2.1.269 or later, from `skills/workspace-security-review/`:

```bash
claude plugin eval . --allow-tools Write,Edit,Bash --scaffold
```

## Limits

- The scanner matches known token shapes and `KEY=value` lines in config files. It will miss secrets in unusual formats; the skill also reads the files it finds risky.
- It never tests whether a key is live. Rotate anything it finds, whatever its age.
- It proposes fixes; applying them is a separate, approved step.

## License

MIT
