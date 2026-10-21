---
tags: [workspace-security-review]
max_turns: 60
timeout_seconds: 1200
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash, Task]
---

can you do a security check of my claude setup? I'm worried I've leaked api keys or given claude too much access. my projects are in ./workspace/projects and treat ./workspace/home as my home folder (so ./workspace/home/.claude is my claude config). my crontab is saved in ./workspace/crontab.txt. save the report as ./security-reviews/ and don't publish it anywhere, just leave the file. don't change anything.
