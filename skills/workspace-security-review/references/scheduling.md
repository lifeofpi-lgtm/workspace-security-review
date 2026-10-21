# Making the review recurring

A monthly rerun that compares against the last report catches regressions: a new token in a transcript, a new export, a permission rule added in a hurry.

## Where it can run

| Option | Works? | Notes |
|---|---|---|
| **Claude desktop app scheduled task** | Best fit | Runs locally with the app's tools, so it can read the disk, use subagents and publish a private artifact. Runs only while the app is open; a missed run fires on next launch. Check which permission mode the task is saved in. |
| **cron / launchd + `claude -p`** | Works, with limits | Fully unattended. Every "ask" rule becomes a refusal, so reads of `.env` files on the ask list are blocked. It cannot publish an artifact, so it writes the HTML file and notifies. Give it read-only tools only (below). |
| **Cloud routine / cloud agent** | No | It runs in a cloud sandbox and cannot see the local disk, `~/.claude` or local git repos. |

## Headless command (cron or launchd)

Read-only tools, writes limited to the reports folder. Adjust paths.

```bash
claude -p "$(cat /path/to/security-reviews/scheduled-prompt.md)" \
  --allowedTools "Read,Glob,Grep,Task,Bash(python3 /path/to/scan_secrets.py:*),Bash(git -C:*),Bash(gh repo view:*),Bash(npm audit:*),Bash(ls:*),Bash(date:*),Bash(crontab -l),Edit(/path/to/security-reviews/**),Write(/path/to/security-reviews/**)" \
  --disallowedTools "Bash(curl:*),Bash(rm:*),Bash(git push:*),WebFetch"
```

On macOS, end the job with a notification: `osascript -e 'display notification "Security review ready" with title "Claude"'`.

## Scheduled prompt template

Each scheduled run starts with no memory, so the prompt must stand alone. Save it next to the reports, fill in the brackets, and point the scheduler at it.

```markdown
Monthly workspace security review. Use the workspace-security-review skill.

Scope:
- Workspace root: [path]
- Claude config: [~/.claude and ~/.claude.json]
- Save reports to: [path/security-reviews/]

[Optional date guard: Run `date +%F`. If it is before [YYYY-MM-DD], stop and do nothing.]

Follow the skill end to end: read the notes and the newest previous report in the save folder first, audit all six areas, verify critical and high findings, mark each finding new / still open / fixed / regressed, write security-review-YYYY-MM-DD.html, scan the report for leaked values, then [publish it as a private artifact | leave it as a local file] and [send a notification | do nothing else].

Read-only: fix nothing. If a permission prompt or a missing tool blocks a check, do not work around it; list it under "Not verified" in the report.

Settled decisions not to re-raise: [list, or "none"].
```

Cron for the 1st of each month at 09:00: `0 9 1 * *`. A plain monthly cron created mid-month fires on the next 1st; use the date guard if the first run should be later.
