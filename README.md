# Vibe Security Audit

I made this Claude skill to catch the security holes and bugs that can wreck a web app before someone else finds them. It checks your code, explains every problem in plain words, and helps fix it. It's built for vibe-coded apps (Lovable, Bolt, v0, Cursor, Replit, Claude), and works on normal ones too.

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
| Poisoned projects | Hidden files that run malware when an AI coding tool opens the project |
| Outdated frameworks | Next.js and React versions with known critical holes |
| Package attacks | Hijacked npm packages, risky GitHub Actions |
| Failing open | Checks that let people in when something breaks, reversed login checks |
| Bugs | Lost data, double orders, fake success messages, broken deploys |

# How to use it

## 1. Add the skill (pick one)

**Claude app:**

1. Turn on code execution in your Claude settings. Skills need it.
2. On this page, click **Code**, then **Download ZIP**.
3. Unzip it and rename the folder from `vibe-security-audit-main` to `vibe-security-audit`. The folder name has to match the skill name.
4. Zip the renamed folder again.
5. Go to [claude.ai/plugins](https://claude.ai/plugins), click **Add**, then **Upload plugin**, and pick your new ZIP. In older versions of the app, use **Customize > Skills** and the **+** button.

**Claude Code on Windows (PowerShell):**

```powershell
git clone https://github.com/moyemoye815/vibe-security-audit "$HOME\.claude\skills\vibe-security-audit"
```

**Claude Code on Mac or Linux:**

```bash
git clone https://github.com/moyemoye815/vibe-security-audit ~/.claude/skills/vibe-security-audit
```

## 2. Give Claude your project

- **Claude app:** start a new chat and attach your project as a ZIP. Leave out `node_modules` and your real `.env` file, because `.env` holds your secret keys.
- **Claude Code:** open a terminal in your project folder and run `claude`.
- **Lovable, Bolt, v0 or Replit:** export or download the code first, or sync it to GitHub.

## 3. Ask for the audit

Paste this:

```text
Use vibe-security-audit on this project. Check for security issues and bugs, worst first. Don't change anything yet.
```

## 4. Read the report

| Level | What to do |
|---|---|
| Critical | Fix now. Take the app offline if it's live. |
| High | Fix before launch |
| Medium | Fix soon |
| Low | Fix when you have time |

## 5. Fix the problems

Paste this:

```text
Fix all Critical and High issues. Show me proof each one is fixed and that the app still works.
```

If a key leaked, **you** must cancel it on the provider's site (Stripe, OpenAI, Supabase and so on) and make a new one. Deleting it from the code isn't enough.

## 6. Check again

Run step 3 again after the fixes and before every big launch.

## Optional: scanner only, without Claude

The quick scanner needs Python 3.8 or newer. It installs nothing, changes nothing and sends nothing anywhere. Run it from this skill's folder:

```bash
python scripts/scan.py path/to/your/project
python scripts/scan.py path/to/your/project --json --min high
```

On Mac or Linux, use `python3`. It exits with 1 when it finds critical or high leads, so it can run in CI.

## Good to know

- Use it only on projects you own or have permission to test.
- Scanner hits are leads, and some will be false alarms. The full audit has Claude confirm each one and look for problems the scanner misses.
- No audit finds everything. If you handle payments, health data or many users, also get a professional review.

---

Made by [moyemoye815](https://github.com/moyemoye815)
