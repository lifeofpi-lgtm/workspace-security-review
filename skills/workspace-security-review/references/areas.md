# The six audit areas

What to check in each area, how to check it without leaking, and the fix to propose. `$SCAN` means `python3 <skill-dir>/scripts/scan_secrets.py`.

## Contents
1. Working-tree secrets
2. Git history and remotes
3. Client data and PII
4. Apps, dependencies and servers
5. Scheduled and headless jobs
6. Claude permissions and transcripts

---

## 1. Working-tree secrets

**Run:** `$SCAN tree <workspace> ~/.config ~/.claude.json` and, separately, `$SCAN tree ~/.ssh` for permissions only.

**Look for:**
- Passwords and passcodes written into notes (`handoff.md`, README, decisions files). The scanner reports these as `prose-credential`. Refer to them by file and line only.
- `.env` files, service-account JSON, `*.pem`, `*.key`, CLI config files that store tokens (`hubspot.config.yml`, `.npmrc` with `_authToken`, `.pypirc`, `.netrc`, `.aws/credentials`).
- Inline tokens in MCP server registrations: the `mcpServers` blocks in `~/.claude.json` (user and per-project entries), `.mcp.json` in any project, and `settings.json` files. An `env` block with a literal token is a finding even if the file is private.
- `loose-permissions` lines: secrets files readable by group or others. On a single-user Mac the risk is low, but fixing it costs nothing.
- Duplicate copies of the same key (`last4` matches in two paths). Each copy is another place it can leak from.
- Backups: `*.bak`, `*.backup.*`, `~/.claude/backups/`. Old backups often hold tokens that were cleaned out of the live file.

**Fixes to propose:**
- Move tokens out of client project folders into the tool's own credential store (for example `hs auth`, `gh auth`, the OS keychain) and delete the file.
- `chmod 600 <file>` for secrets files. `chmod 700 ~/.ssh`.
- Replace inline MCP tokens with an environment variable reference, or remove the registration if the server is unused.
- Delete duplicate keys and stale backups once the live copy is confirmed.
- If a key shows up anywhere it should not be, the fix starts with **rotate it** (user-only), then clean up the copies.

## 2. Git history and remotes

**Run:** `$SCAN history <workspace>`. For every repo with a GitHub remote: `gh repo view <owner/name> --json visibility,isFork,nameWithOwner`.

**Look for:**
- `secret-in-history`: a key that was committed at any point, even if deleted since. `still_tracked: false` does not make it safe; the commit is still there.
- `data-file-in-history`: CSV, XLSX, SQL dumps or databases ever committed.
- `repo` lines with `unpushed_commits` > 0 where the unpushed commits add data or secrets. That is a leak waiting for the next push. Check with `git -C <repo> log @{u}..HEAD --name-only`.
- Remote URLs with embedded credentials.
- Public repos: everything in their history is public. Raise severity.
- Missing `.gitignore` entries for `.env*`, `data/`, exports and outputs in repos that hold such files.

**Fixes to propose:**
- Rotate any key found in history (user-only). This comes first.
- Add the paths to `.gitignore`.
- For data or secrets in pushed history: rewrite history (`git filter-repo --path <p> --invert-paths`, or `git filter-branch --index-filter 'git rm --cached --ignore-unmatch <p>' -- --all`), then `git push --force-with-lease=main:<original sha>`. Note that GitHub keeps old SHAs reachable until purged, and that GitHub Support can purge them.
- For unpushed commits: rewrite only the unpushed range (`origin/main..HEAD`) before anything is pushed.
- Replace embedded credentials in a remote URL with a credential helper (`gh auth setup-git`).

## 3. Client data and PII

**Run:** `$SCAN pii <workspace>`. Also look for data exports in Downloads-like folders inside the workspace and in `outputs/`.

**Look for:**
- CSV and TSV files with `pii_columns` (email, phone, address, names, birth dates, account numbers). Report file, columns and row count only.
- XLSX, Parquet, SQLite and SQL dumps: list them with size and age; check column names manually if needed, without printing rows.
- Stale exports: not modified in 60+ days. Data that is not needed is pure risk.
- Exports inside synced folders (iCloud Drive, Dropbox, Google Drive, OneDrive): they are copied off the machine.
- Exports inside git repos (cross-check area 2).

**Fixes to propose:**
- Delete exports that are no longer needed (user decides).
- Keep the rest in an encrypted container the user unlocks only when needed. On macOS: `hdiutil create -size 1g -type SPARSEBUNDLE -fs APFS -encryption AES-256 -volname "Client Data Vault" <path>.sparsebundle`, with a password not saved to the keychain. Elsewhere: VeraCrypt or an encrypted ZIP/7z. Full-disk encryption alone does not protect files while the user is logged in.
- `.gitignore` the data folder in any repo.

## 4. Apps, dependencies and servers

**Run, per project with a manifest:**
- Node: `npm audit --omit=dev --json` (needs a lockfile); `npm outdated`.
- Python: `pip-audit` if installed, else list pinned versions from `requirements*.txt` / `pyproject.toml` and check advisories by name.
- Note framework versions (Next.js, Express, Flask, Django and so on).

**Look for:**
- Advisories with a fix available, especially in the framework itself or anything handling auth, uploads, images or server rendering.
- Deployed apps (look for `vercel.json`, `netlify.toml`, `fly.toml`, Dockerfiles, deploy notes) and whether they have auth: deployment protection, a login, or nothing. A dashboard showing client metrics with no auth is high.
- Weak or hard-coded app passwords, missing session secrets, no rate limit on login.
- Local MCP servers or scripts that write to production systems (CRMs, databases, email) with no dry-run flag, no target allowlist and no confirmation.

**Fixes to propose:**
- Upgrade to a patched version. Prefer a release that has been out at least two weeks over the very newest, unless the advisory is being actively exploited.
- Turn on the host's deployment protection, or add auth.
- Add a session secret, a strong password and login rate limiting.
- Add `--dry-run` defaults and a target allowlist to write-capable tools.

## 5. Scheduled and headless jobs

**Run:** `crontab -l`; on macOS `ls ~/Library/LaunchAgents /Library/LaunchAgents` and read the plists; on Linux `systemctl --user list-timers`. List Claude scheduled tasks (`~/.claude/scheduled-tasks/` or the scheduled-tasks tool, if available). Find scripts that invoke Claude headless: search for `claude -p`, `claude --print` and `--dangerously-skip-permissions` in the workspace and in the scripts the jobs call.

**Look for:**
- `--dangerously-skip-permissions` or `--permission-mode bypassPermissions` in any unattended job. High.
- Headless jobs whose `--allowedTools` include shell (`Bash(*)`, `Bash(python3:*)`, `Bash(curl:*)`) or broad write access **and** that read untrusted content (web pages, emails, RSS, articles, tickets). That is a prompt-injection path: text in the content can steer the job. High.
- Jobs with more tools than their prompt needs.
- Jobs that write logs containing secrets or PII.

**Fixes to propose:**
- Narrow `--allowedTools` to exactly what the prompt uses; scope `Edit`/`Write` to the job's output folder (`Edit(/path/to/logs/**)`).
- Add `--disallowedTools "Bash(curl:*),Bash(python3:*),Bash(bash:*),WebFetch"` (adjust to the job).
- Remove `--dangerously-skip-permissions`.
- Remember that in headless runs an "ask" rule acts as a refusal, so test the job once after narrowing it.

## 6. Claude permissions and transcripts

**Run:** `$SCAN settings <workspace> ~/.claude ~/.claude.json` to list every rule in every settings file: `~/.claude/settings.json`, `~/.claude/settings.local.json`, and `.claude/settings.json` / `.claude/settings.local.json` in each project, plus any managed settings file. Do not open settings files with Read or `cat`: an allow rule saved from a one-off command can contain a password (`curl -u 'user:pass' ...`), and the script masks those. A rule that comes back with `"masked": true` is itself a finding: a credential stored in a settings file.

**Look for, in `permissions.allow`:**
- Broad shell wildcards: `Bash(*)`, `Bash(git *)` (covers push and reset), `Bash(python3 *)`, `Bash(node *)`, `Bash(bash *)`, `Bash(curl *)`, `Bash(rm *)`, `Bash(printenv*)`, `Bash(env*)`, and wildcards on CLIs that write to production (`Bash(hubspot *)`, `Bash(stripe *)`, `Bash(gh *)`, `Bash(vercel *)`).
- Whole-home reads: `Read(~/**)`, `Read(//Users/<name>/**)`, `Read(~/.ssh/**)`, `Read(~/.config/**)`.
- Auto-approved MCP write tools (create, update, delete, send) on systems holding client data.
- `defaultMode: bypassPermissions` or `acceptEdits` on projects that touch production.
- `enableAllProjectMcpServers: true`.
- Hooks that run scripts: check what the script does.

**Look for, in transcripts (run `$SCAN tree` on these):**
- `~/.claude/history.jsonl` (everything typed at the prompt)
- `~/.claude/projects/*/*.jsonl` (full session transcripts, including tool output)
- `~/.claude/file-history/` (snapshots of edited files)
- `~/.claude/backups/`

A token pasted into a chat or printed by a command lives on in these files.

**Fixes to propose:**
- Replace broad allows with the exact read-only verbs needed (`Bash(git status)`, `Bash(git diff *)`, `Bash(git log *)`).
- Put `git push`, `rm -rf`, `printenv`/`env`, reads of `.env` and key files, and production write commands on the `ask` list. Use `deny` only where the user wants a hard block.
- Remove whole-home read rules.
- Redact tokens found in transcripts (replace the value with `[REDACTED]` in place, after backing up the file) once the key is rotated, and delete stale `~/.claude/backups/` files.
- Remind the user that this review's own run created transcripts too, which is why the ground rules keep secret values out of output.
