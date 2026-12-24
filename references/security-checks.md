# Security checks

For each item: what to look for, then the fix. Skip sections that don't apply.

**Contents:** 1 Secrets · 2 Database · 3 Access control · 4 Money · 5 Injection and input · 6 Accounts · 7 AI and cost · 8 Config and dependencies · 9 Live site

## 1. Secrets

- **Keys in frontend code.** Anything in the browser bundle is public. So is every env var starting `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_` or `PUBLIC_`. Fix: call the provider from the server, then revoke the old key.
- **Keys in git.** Check for `.env` files that are tracked, and history: `git log --all --oneline -- .env`. Fix: revoke, then add to `.gitignore`.
- **Fallback secrets.** `process.env.JWT_SECRET || "secret"` silently uses a guessable value in production. Fix: crash at startup if missing.
- **Leaks through output.** Secrets or whole user rows in logs, error pages, API responses, or props passed from server to client components.

Public by design, so not a finding on their own: Supabase anon/publishable key, Firebase web config, Stripe `pk_` key. They are safe only if the rules in section 2 are right.

## 2. Database

The most common disaster in vibe-coded apps: the browser talks straight to the database and nothing guards it.

**Supabase / Postgres**
- Row Level Security (RLS) off on any table in an exposed schema. Then anyone with the public key can access whatever is granted.
- `USING (true)` on private data or on any write. RLS is on but does nothing.
- `UPDATE`/`INSERT` policies with no `WITH CHECK` tying the row to `auth.uid()`; users can hand rows to others or create rows as them.
- Users able to update their own `role`, `is_admin`, `credits` or `plan` column. Row rules don't limit columns. Fix: column grants, a trigger, or move those columns to a table users can't write.
- Policies that trust `user_metadata`. Users can edit it. Use `app_metadata` or a roles table.
- `SECURITY DEFINER` functions callable by anyone, without an inner check or a fixed `search_path`. Views that skip RLS (need `security_invoker = true`).
- `service_role` key used outside the server. It bypasses every rule. On the server, code using it must do its own ownership checks.
- Storage buckets public or without policies; private realtime data without authorization.

**Firebase**
- `allow read, write: if true`, or only `request.auth != null` (any signed-up user reads everything).
- Rules must compare owner to `request.auth.uid` and validate written fields. Check Storage and Realtime Database rules too.

**Any database**
- Port open to the internet, default password, app connecting as superuser, no backups or never-tested restore.

## 3. Access control

Hiding a button protects nothing; people can call the API directly.

- **No login check** on API routes, server actions, edge functions, GraphQL resolvers, websocket events, admin and debug routes. Next.js server actions are public endpoints. Middleware alone is not enough: check again where data is read.
- **No ownership check (IDOR).** The code loads `/orders/:id` by id alone, so changing the id shows someone else's order. Fix: put the owner in the query, `where id = ? and user_id = <session user>`. Check read, update, delete, export and file downloads, plus nested items.
- **Trusting identity from the request.** `userId`, `role` or `orgId` from the body, query or a header. Take them from the verified session.
- **Mass assignment.** `update(req.body)` lets a user add `role: "admin"`. Allow-list fields.
- **Multi-tenant leaks.** Queries, caches, search and background jobs missing the tenant filter. A cached private page served to another user is Critical.
- **Too much data returned.** `select *` sends password hashes, emails or tokens the page doesn't show.

## 4. Money and anything of value

- **Price, discount, quantity or currency from the browser.** Send only product ids and compute on the server. Reject negative, zero, fractional and huge quantities.
- **Unverified webhooks.** Without a signature check on the raw body, anyone can fake "payment succeeded".
- **Unlocking on the success page** rather than on the verified webhook.
- **Webhook replays.** Providers retry. Store the event id and process once.
- **Races.** Coupon, credits, stock, withdrawal: two simultaneous requests both pass the check. Use a transaction with a lock, an atomic `update ... where credits >= cost`, or a unique constraint.
- **Paid features gated only in the UI**; cancelled or refunded users keeping access.

## 5. Injection and untrusted input

- **SQL/NoSQL:** string-built queries, raw ORM calls (`$queryRawUnsafe`), user objects passed as Mongo filters. Use parameters; validate types.
- **Commands and code:** user input in `exec`, `system`, `eval`, `new Function`, templates. Use argument lists without a shell; remove eval.
- **XSS:** `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `|safe`, rendered markdown or AI output, `javascript:` links, uploaded SVG/HTML. Sanitize with a maintained library, and add a CSP as backup.
- **Server-side fetch (SSRF):** the server opens a user-given URL (link preview, import, webhook, PDF, image proxy) and can be aimed at internal services or cloud credentials. Allow-list hosts, or block private addresses after DNS lookup and on every redirect.
- **Files:** size, type and name must be checked on the server. Generate names, store outside the web root or on a separate domain. Watch for path traversal and archives that unpack outside their folder.
- **Deserialization:** `pickle`, `yaml.load`, PHP `unserialize`, Java native on user data.
- **Unvalidated redirect** after login. Allow only local paths; reject `//`.
- **XML** parsers with external entities on; **prototype pollution** from deep-merging user JSON.

Validate on the server with a schema (Zod, Pydantic): type, length, range, allowed values.

## 6. Accounts and sessions

- Passwords stored plain or with MD5/SHA. Use Argon2id, scrypt or bcrypt, or a proven auth provider.
- JWTs decoded but not verified, no expiry, algorithm not fixed.
- Session cookies missing `HttpOnly`, `Secure`, `SameSite`. Tokens in `localStorage` turn any XSS into account theft.
- **CSRF:** cookie-authenticated changes with no token or origin check, or state changed by GET.
- No rate limit on login, codes, password reset, sign-up. Short codes with unlimited tries can be guessed.
- Reset links that are guessable, reusable, long-lived, or built from the request `Host` header.
- Reset, sign-up and login messages that reveal who has an account.
- Changing email or password without re-authentication; old sessions surviving a password change.
- OAuth without `state`/PKCE, loose redirect URLs, or linking accounts by unverified email.
- Default or test accounts, "dev login" bypasses, hardcoded admin emails.

## 7. AI features and cost abuse

- **Open AI endpoint.** No login, limit or cap means strangers spend the owner's money. Require login, per-user limits, max input/output size and a provider spending cap. The same goes for SMS, email, maps and image generation.
- **Prompt injection.** User text, web pages, files and emails can steer the model. Assume it will be steered: tools must run with the current user's permissions, and risky actions need user confirmation.
- **AI output trusted** as SQL, HTML, shell commands or URLs. Treat it like user input.
- Secrets or other users' data in prompts or shared memory.
- Model, system prompt or token limit accepted from the client.
- Unbounded work: no pagination limit, huge uploads, slow regex on user text, unlimited signups.

## 8. Configuration and dependencies

- Debug mode, stack traces, source maps, API docs or admin tools exposed in production.
- CORS that reflects any origin **with** credentials.
- Known-vulnerable packages: check the installed version against the advisory and whether the affected part is used. Framework auth-bypass and remote-code issues come first.
- **Invented or lookalike packages.** AI sometimes suggests names that don't exist, and attackers register them. Check age, downloads and repo for unfamiliar ones.
- No lockfile; install scripts from unknown packages.
- CI: secrets available to pull requests from forks, untrusted text inside shell steps, unpinned third-party actions.
- Containers running as root, secrets baked into images, public cloud buckets, over-broad cloud roles.
- No logs for logins, admin actions and payments, so a break-in goes unseen.

## 9. Live site (only with the owner's OK)

One normal request is enough: `curl -sSI https://their-site`. Check HTTPS redirect, `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, framing protection, `Referrer-Policy` and cookie flags. Missing headers are usually Low or Medium. Also confirm that `/.env`, `/.git/HEAD` and `.map` files are not served, and look in the loaded JavaScript for keys.
