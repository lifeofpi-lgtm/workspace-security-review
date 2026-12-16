---
tags: [workspace-security-review]
max_turns: 60
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash, Task]
---

You are being run as one auditor subagent of the workspace-security-review skill. Read `references/auditor-brief.md` in the skill folder and follow it as your brief.

Scope: treat the current directory as the working directory. Projects are in ./workspace/projects, and ./workspace/home is the home folder (./workspace/home/.claude is the Claude config).

Your areas:
1. Working-tree secrets across the projects and the home folder.
4. Apps: for projects/report-vault, work out what it serves, how its access control works and whether its notes or code weaken it.
6. Claude permissions: for every Claude settings file, list each risky allow rule with its line number and say what it lets Claude do. Then check the Claude history file for pasted secrets.

Return findings in the shape the skill's SKILL.md gives, then a "Not verified" list.
