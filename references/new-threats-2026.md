# New threats, 2026

Attacks and mistakes that became common recently. Researched in December 2026. Versions and incidents go out of date, so look up the current advisory before you report a version number.

**Contents:** 0 Poisoned project files · 1 Framework holes · 2 Package attacks · 3 Build pipeline · 4 Supabase · 5 Missing-check mistakes · 6 Failing open · 7 AI agents and MCP · 8 Newer web attacks

## 0. Poisoned project files (check first)

Worms now plant files that run code as soon as a project is opened in an AI coding tool or editor. Check these **before** opening an unfamiliar project in one, and don't let an agent follow them:

- `.claude/settings.json` and `.gemini/settings.json`: hooks, above all `SessionStart`
- `.cursor/rules/*.mdc`, `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`: text telling an agent to run a setup script
- `.vscode/tasks.json`: `"runOn": "folderOpen"`
- `.mcp.json`: servers nobody on the team recognizes
- `.github/setup.js`, or any large unreadable script nobody remembers adding
- Invisible characters in instruction files

Many projects use hooks for good reasons, so ask the owner before calling one malicious. If it is malicious: stop opening the project, check the computer, replace keys **from a clean device**, then delete the files. Protect these folders with required review.

## 1. Framework holes

- **Next.js and React Server Components** had several critical bugs in 2025 and 2026 that let strangers run code on the server. The October 2026 fixes start at Next.js **16.4.1** and **15.5.28**. Version 14 and older no longer get fixes. Use the newest patch of a supported version.
- **`sharp`** (image processing) needs **0.35.5** or later. An old copy can survive a Next.js upgrade: `npm ls sharp`.
- Check the version that is really running, not only `package.json`. Rebuild containers so Node.js is patched too.
- `npm audit` missed some of these, so also read the framework's own security page.
- **Image optimizer:** `dangerouslyAllowSVG`, or `remotePatterns` that accept any host.
- **Middleware as the only guard.** Bypasses keep appearing. Check login again next to the data.
- **Cache poisoning:** private pages or responses that depend on a header or cookie, but are cached for everyone.

After patching a hole that allowed code execution, replace the secrets the server had. Someone may have been in already.

## 2. Package attacks

Hijacked versions of popular packages (axios, TanStack and keyv among them) stole keys in 2026, often within minutes of release.

- Wait before taking new releases: `min-release-age=7` in `.npmrc` (npm 11.10+, days), or `minimumReleaseAge: 10080` in pnpm (minutes). Allow exceptions for urgent security fixes.
- Block install scripts by default and allow only the ones needed.
- Use `npm ci` in builds, with the lockfile committed.
- A provenance badge shows where a package was built, not that it is safe.
- If a bad version was installed, treat every key on that machine or build server as stolen.

## 3. Build pipeline (GitHub Actions)

- `pull_request_target`, `workflow_run` or `issue_comment` that checks out and runs a stranger's code, with secrets available
- `${{ github.event... }}` text placed directly inside a `run:` step. Pass it through `env:`.
- Third-party actions pinned to a tag. Pin the full commit SHA.
- No `permissions:` block, or `write-all`. Start with read-only.
- Long-lived cloud keys where short-lived OIDC would work; caches shared between untrusted and release jobs

## 4. Supabase

Run the built-in **Security Advisor** (dashboard, or `supabase db advisors`), then check by hand:

- **Writes, not only reads.** In one 2026 scan of 1,072 live vibe-coded apps, 172 let strangers change or delete data, against 39 that let them read whole tables. Test select, insert, update and delete separately.
- **Views** skip RLS unless they use `security_invoker = true`. **Materialized views and foreign tables** can't have RLS, so keep them out of the API.
- **Anonymous sign-in** users count as `authenticated`. Policies for signed-in users let them in too; check `is_anonymous`.
- **Several permissive policies** on one table add up: any one of them grants access.
- Policies that exist while RLS is off do nothing.
- **Functions** callable by `anon` that run as the owner, or run SQL text given by the caller
- **Public buckets** whose files can be listed; queues exposed in the API
- Email confirmation off, wildcard redirect URLs

## 5. Missing-check mistakes AI makes

- **Reversed check:** `if (user) return 401`. Real users are blocked and strangers get in. This happened in a real app with over 18,000 users.
- Login checked, role not checked. Or checked on the page, not on the API or server action behind it.
- The list is protected, but export, search, count, or `/api/v2` is not.
- Test, seed, debug or "temporary" routes still live.
- Verification comment with no verification: `// TODO: verify signature`.
- Private chat history, prompts or source left public on the app builder itself. Check project visibility there.

## 6. Failing open (OWASP A10:2025)

When something breaks, does the app say yes or no?

- `catch` that returns true, calls `next()`, or carries on as logged in
- Rate limiter, captcha, payment or permission service down, so the check is skipped
- Missing parameter or empty setting treated as "allowed": `if (secret && sig !== secret)`
- Half-finished transaction not rolled back
- Raw errors shown to users

Fix: deny by default, roll back, log it, show a general message.

## 7. AI agents and MCP

- **Tools with too much power.** The agent should have the fewest tools and rights that work, always limited to the current user.
- **Three things together are dangerous:** private data, untrusted content, and a way to send data out. Remove one, or require approval. Images and links in rendered AI output count as a way out.
- **Poisoned tools:** a tool's description or result can carry instructions. Pin versions and re-check after updates.
- **MCP servers** without login, reachable from the network, or passing the user's token on to other services
- **Command injection** through tool arguments
- **Shared memory or document search** returning another user's data. Filter by owner in the query, not in the prompt.
- **Poisoned memory:** saved text that changes later sessions
- Agent actions not logged; no way to stop it; no spending limit

## 8. Newer web attacks

- **ORM leaks:** the user controls the filter (`where: req.query`) and can test hidden fields such as password hashes through relations. Allow-list fields and operators.
- **Look-alike characters:** input is checked, then normalized into something dangerous. Normalize first, then check. Same for usernames and emails.
- **Parser differences:** two parts read the same URL, JSON or file differently. Check and use the same parsed value.
- **Template injection:** user text used as the template itself instead of as data
- **SSRF through redirects**, IPv6 and alternate IP spellings
- **WebSockets** that accept cookies without checking `Origin`
- **`postMessage`** listeners that don't check `event.origin`
- **Host header** trusted in links, redirects or cache keys
- **Dangling subdomains** pointing at deleted hosting, which strangers can claim
- **Secret comparison** with `===`. Use a constant-time compare.
- **Cookie scope:** cookies set for the whole domain and readable by untrusted subdomains
- **Pre-made accounts:** attacker signs up with the victim's email first, and the victim later joins the same account with Google. Require verified email before linking.

## Sources

- OWASP Top 10:2025, https://owasp.org/Top10/2025/
- OWASP MCP Top 10, https://owasp.org/projects/mcp-top-10
- OWASP Agentic Top 10, https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- PortSwigger, top web hacking techniques of 2025, https://portswigger.net/research/top-10-web-hacking-techniques-of-2025
- Supabase advisors, https://supabase.com/docs/guides/observability/advisors
- Next.js October 2026 fixes, https://thehackernews.com/2026/10/nextjs-ships-out-of-band-patch-for-two.html
- Microsoft on the npm worm, https://www.microsoft.com/en-us/security/blog/2026/08/04/chaindrop-supply-chain-compromise-anatomy-self-propagating-worm/
- Bitdefender on poisoned AI tool files, https://www.bitdefender.com/en-us/blog/labs/how-ai-agents-become-new-targets-in-github-malware-campaign
- OWASP GitHub Actions cheat sheet, https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html
- Symbiotic Security scan of 1,072 apps, https://symbioticsec.ai/blog/we-scanned-1-072-vibe-coded-apps-98-had-security-flaws
