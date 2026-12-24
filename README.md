# Vibe Security Audit

A Claude skill that checks web apps and websites for serious security holes and bugs, explains them in plain words, and helps fix them. Made for vibe-coded apps (Lovable, Bolt, v0, Cursor, Replit, Claude), and works on normal ones too.

## What it looks for

| Area | Examples |
|---|---|
| Leaked secrets | API keys in the browser or in git, guessable fallback secrets |
| Open databases | Supabase tables without Row Level Security, open Firebase rules |
| Broken access | Seeing someone else's data by changing an id, making yourself admin |
| Money | Prices set by the browser, fake payment webhooks, double-spent credits |
| Injection | SQL, commands, XSS, unsafe uploads, server-side request forgery |
| Accounts | Weak password storage, unverified tokens, no rate limits |
| AI features | Prompt injection, strangers running up your AI bill |
| Bugs | Lost data, double orders, fake success messages, broken deploys |

## Install

**Claude Code**

```bash
git clone https://github.com/moyemoye815/vibe-security-audit ~/.claude/skills/vibe-security-audit
```

**Claude app:** download this repo as a ZIP and upload it as a skill, if your plan and organization allow it.

## Use

Open your project and ask Claude something like:

- "Is my app safe to launch?"
- "Audit this repo for security issues and bugs"
- "Check my Supabase setup, then fix what's critical"

## Scanner only

The quick scanner also runs by itself. It needs Python 3.8+, installs nothing, changes nothing and sends nothing anywhere.

```bash
python3 scripts/scan.py path/to/project
python3 scripts/scan.py path/to/project --json --min high
```

It exits with 1 when it finds critical or high leads, so it can run in CI.

## Good to know

- Use it only on projects you own or have permission to test.
- Scanner hits are leads, and some will be false alarms. The skill has Claude confirm each one.
- No audit finds everything. If you handle payments, health data or many users, also get a professional review.
