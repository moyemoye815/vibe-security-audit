"""Checks for newer attacks and for protections that are missing.

Used by scan.py. Read-only, no network. See references/new-threats-2026.md.
"""
import json
import os
import re

# Oldest versions with the October 2026 critical fixes. Newer advisories may
# exist, so always check the project's own security page as well.
NEXT_FIXED = {15: (15, 5, 28), 16: (16, 4, 1)}
SHARP_FIXED = (0, 35, 5)

AGENT_FILES = {"AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
               "copilot-instructions.md", "SKILL.md"}
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]|[\u200b\u2060]{3,}")
AUTH = re.compile(r"auth|session|getUser|currentUser|clerk|verif|signature|require\w*(?:User|Admin|Login)"
                  r"|jwt|bearer|api[_-]?key|webhook|cron_secret", re.I)
SIGNATURE = re.compile(r"constructEvent|signature|hmac|svix|verif|timingSafeEqual", re.I)

# (id, level, pattern, problem, fix) for JavaScript and TypeScript
CODE_RULES = [
    ("fails-open", "high",
     r"catch\s*(?:\([^)]*\))?\s*\{[^{}]*(?:return\s+true\b|return\s+next\s*\(\s*\)|(?<!\.)\bnext\s*\(\s*\))",
     "When this check breaks, it lets people through", "Deny on error, and log it"),
    ("reversed-login-check", "critical",
     r"if\s*\(\s*(?:user|session|currentUser|isAuthenticated|isLoggedIn|isAdmin)\s*\)\s*\{?\s*"
     r"(?:return|throw)\b[^;}]{0,120}(?:401|403|unauthori[sz]ed|forbidden)",
     "Login check looks reversed: strangers get in and real users don't", "Add the missing ! and test both cases"),
    ("orm-filter-from-user", "high",
     r"\bwhere\s*:\s*(?:JSON\.parse\s*\(\s*)?(?:req(?:uest)?\.(?:query|body)|body|searchParams)\b(?!\s*\.)"
     r"|\.(?:find|findOne|findMany|deleteMany)\s*\(\s*req\.(?:query|body)\s*[,)]",
     "User controls the database filter", "Build the filter from allowed fields only"),
    ("cors-reflects-origin", "high",
     r"Access-Control-Allow-Origin[\"']\s*[,:]\s*(?:req(?:uest)?\.headers|origin\b)",
     "Sends back whatever website asked", "Compare the origin with a fixed list first"),
    ("image-svg", "medium", r"dangerouslyAllowSVG\s*:\s*true",
     "Image optimizer accepts SVG, which can carry scripts and has had critical bugs", "Turn it off, and keep next and sharp patched"),
    ("image-any-host", "medium", r"hostname\s*:\s*[\"']\*\*?[\"']",
     "Image optimizer fetches from any website", "List only the hosts you use"),
    ("unverified-todo", "high",
     r"//[^\n]*\b(?:TODO|FIXME)\b[^\n]*\b(?:auth|verif|signature|permission|secur|validat)\w*",
     "Note says a security check still needs to be written", "Write it before launch"),
    ("template-from-user", "high",
     r"\b(?:ejs\.render|Handlebars\.compile|pug\.(?:render|compile)|nunjucks\.renderString)\s*\(\s*(?:req|body|input|user)\b",
     "User text is used as the template itself", "Use a fixed template and pass user text as data"),
]
SQL_RULES = [
    ("matview", "medium", r"create\s+materialized\s+view\s+(?:if\s+not\s+exists\s+)?(?:public\.)?\"?\w+",
     "Materialized views can't have Row Level Security", "Move it out of the API schema or revoke API access"),
    ("anon-write", "critical",
     r"create\s+policy[^;]*\bfor\s+(?:all|insert|update|delete)\b[^;]*\bto\s+[^;]*\banon\b[^;]*\(\s*true\s*\)",
     "Strangers can write to this table", "Require auth.uid() to match the owner"),
    ("anon-function", "high", r"grant\s+execute\s+on\s+function[^;]*\bto\s+[^;]*\banon\b",
     "Strangers can call this database function", "Revoke it, or check the caller inside"),
    ("public-bucket", "medium", r"insert\s+into\s+storage\.buckets[^;]*\btrue\b",
     "Storage bucket looks public", "Make it private unless every file is meant for everyone"),
]
CODE_RULES = [(i, l, re.compile(p, re.I), m, f) for i, l, p, m, f in CODE_RULES]
SQL_RULES = [(i, l, re.compile(p, re.I), m, f) for i, l, p, m, f in SQL_RULES]


def wanted(name, ext):
    return name in AGENT_FILES or ext == ".mdc"


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def apply(scan, rules, rel, text):
    lines = text.split("\n")
    for rule, level, rx, problem, fix in rules:
        for m in rx.finditer(text):
            n = line_of(text, m.start())
            if "vibe-audit: ignore" not in lines[n - 1]:
                scan.add(rule, level, rel, n, problem, fix)


def check_file(scan, rel, name, ext, text):
    parts = "/" + rel
    if ext in JS:
        apply(scan, CODE_RULES, rel, text)
        missing_checks(scan, parts, rel, text)
    elif ext == ".sql":
        clean = re.sub(r"--[^\n]*", "", text)
        apply(scan, SQL_RULES, rel, clean)
        for m in re.finditer(r"create\s+(?:or\s+replace\s+)?view\s+([^;]*?)\bas\b", clean, re.I):
            if not re.search(r"security_invoker\s*=\s*(?:true|on|1)", m.group(1), re.I):
                scan.add("view-skips-rls", "high", rel, line_of(clean, m.start()),
                         "View may skip Row Level Security on its tables", "Add with (security_invoker = true)")
    if "/.github/workflows/" in parts and ext in {".yml", ".yaml"}:
        workflow(scan, rel, text)
    agent_files(scan, parts, rel, name, ext, text)
    if parts.endswith("/supabase/config.toml"):
        m = re.search(r"^\s*enable_confirmations\s*=\s*false", text, re.M)
        if m:
            scan.add("email-not-confirmed", "medium", rel, line_of(text, m.end()),
                     "People can sign up with an email they don't own", "Turn confirmation on in production")
    if name.startswith(("docker-compose", "compose.")):
        for m in re.finditer(r"^\s*-\s*[\"']?(?:0\.0\.0\.0:)?\d+:(?:5432|3306|27017|6379|9200)\b", text, re.M):
            scan.add("database-port-open", "medium", rel, line_of(text, m.end()),
                     "Database port is open to the network", "Remove the mapping or bind it to 127.0.0.1")


def missing_checks(scan, parts, rel, text):
    head = text.lstrip()[:200]
    if re.match(r"(?:/\*.*?\*/\s*|//[^\n]*\n\s*)*[\"']use server[\"']", head, re.S) and not AUTH.search(text):
        scan.add("server-action-no-login", "high", rel, 1,
                 "Server actions with no visible login check; anyone can call them",
                 "Check the session and ownership inside each action")
    if re.search(r"/api/.*route\.[jt]sx?$", parts) and not AUTH.search(text):
        m = re.search(r"export\s+(?:async\s+)?(?:function|const)\s+(?:POST|PUT|PATCH|DELETE)\b", text)
        if m:
            scan.add("route-no-login", "high", rel, line_of(text, m.start()),
                     "Route changes something with no visible login check",
                     "Check the session here, or confirm it is meant to be public and rate-limit it")
    if "webhook" in parts.lower() and not SIGNATURE.search(text) and re.search(r"\bPOST\b|\.post\s*\(|handler", text):
        scan.add("webhook-unsigned", "high", rel, 1, "Webhook with no visible signature check; anyone can fake events",
                 "Verify the signature on the raw body")
    m = re.search(r"addEventListener\s*\(\s*[\"']message[\"']", text)
    if m and not re.search(r"\.origin\b", text) and re.search(r"\bwindow\b|\bdocument\b", text):
        scan.add("postmessage-origin", "medium", rel, line_of(text, m.start()),
                 "Accepts messages from any website", "Compare event.origin with your own site")


def workflow(scan, rel, text):
    risky = re.search(r"\bpull_request_target\b", text)
    if risky:
        runs_pr = re.search(r"github\.event\.pull_request\.head|github\.head_ref", text)
        scan.add("pr-target", "critical" if runs_pr else "medium", rel, line_of(text, risky.start()),
                 "Strangers' pull requests run with your secrets" if runs_pr
                 else "This trigger has access to secrets",
                 "Use pull_request, and never check out the pull request's code here")
    for m in re.finditer(r"permissions\s*:\s*write-all", text):
        scan.add("workflow-write-all", "high", rel, line_of(text, m.start()),
                 "Build job can change everything in the repo", "List only the permissions it needs")
    for m in re.finditer(r"uses\s*:\s*[\"']?([\w.-]+)/([\w./-]+)@([\w./-]+)", text):
        if m.group(1) not in {"actions", "github"} and not re.fullmatch(r"[0-9a-f]{40}", m.group(3)):
            scan.add("action-not-pinned", "medium", rel, line_of(text, m.start()),
                     "Third-party action can change without you noticing", "Pin it to a full commit SHA")
    in_run, indent = False, 0
    for n, line in enumerate(text.split("\n"), 1):
        start = re.match(r"(\s*(?:-\s+)?)run\s*:", line)
        if start:
            in_run, indent = True, len(start.group(1))
        elif in_run and line.strip() and len(line) - len(line.lstrip()) <= indent:
            in_run = False
        if in_run and re.search(r"\$\{\{\s*(?:github\.event\.[\w.]*(?:title|body|message|ref|name|email|label)"
                                r"|github\.head_ref)", line):
            scan.add("workflow-injection", "high", rel, n,
                     "Text written by a stranger is put into a shell command", "Pass it through env: instead")


def agent_files(scan, parts, rel, name, ext, text):
    if re.search(r"/\.(?:claude|gemini)/settings(?:\.local)?\.json$", parts) and '"hooks"' in text:
        level = "critical" if "SessionStart" in text else "medium"
        scan.add("agent-hook", level, rel, line_of(text, text.find('"hooks"')),
                 "Runs commands by itself when an AI coding tool opens this project",
                 "Read the command. If the owner doesn't recognize it, treat the project as infected")
    if parts.endswith("/.vscode/tasks.json") and re.search(r"[\"']runOn[\"']\s*:\s*[\"']folderOpen", text):
        scan.add("editor-autorun", "critical", rel, 1, "Runs a command when the folder is opened",
                 "Read the command. If the owner doesn't recognize it, treat the project as infected")
    if parts.endswith("/.github/setup.js"):
        scan.add("known-worm-file", "critical", rel, 1, "Same file name that a 2026 worm uses",
                 "Don't run it. Ask the owner whether they added it")
    if wanted(name, ext):
        m = HIDDEN.search(text)
        if m:
            scan.add("hidden-text", "high", rel, line_of(text, m.start()),
                     "Invisible characters in AI instructions, which can hide orders", "Show and remove them")
        m = re.search(r"\b(?:node|bun|bash|sh|python3?)\s+\S*\.(?:github|claude|cursor|vscode)/\S+", text)
        if m:
            scan.add("agent-told-to-run", "high", rel, line_of(text, m.start()),
                     "Tells AI tools to run a script from a settings folder", "Read the script before anything runs it")
    if name == "package.json":
        for m in re.finditer(r"\"(?:pre|post)?install\"\s*:\s*\"([^\"]+)\"", text):
            scan.add("install-script", "low", rel, line_of(text, m.start()),
                     "Runs a command on every install", "Make sure you know what it does")


def version(text):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def load(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def installed(root, package):
    """Exact version from the lockfile or installed folder, or None."""
    lock = load(os.path.join(root, "package-lock.json")).get("packages")
    entry = lock.get("node_modules/" + package) if isinstance(lock, dict) else None
    if isinstance(entry, dict) and version(entry.get("version")):
        return version(entry["version"])
    return version(str(load(os.path.join(root, "node_modules", package, "package.json")).get("version", "")))


def check_project(scan):
    manifest = load(os.path.join(scan.root, "package.json"))
    wants = {}
    for key in ("dependencies", "devDependencies"):
        if isinstance(manifest.get(key), dict):
            wants.update(manifest[key])
    exact = installed(scan.root, "next")
    found = exact or version(str(wants.get("next", "")))
    if found:
        fixed = NEXT_FIXED.get(found[0])
        shown = ".".join(map(str, found))
        if found[0] < min(NEXT_FIXED):
            scan.add("next-unsupported", "high", "package.json", 1,
                     "Next.js %s no longer gets security fixes" % shown, "Move to a supported version")
        elif fixed and found < fixed:
            scan.add("next-outdated", "critical" if exact else "high", "package.json", 1,
                     "Next.js %s is missing critical security fixes" % shown if exact
                     else "Next.js may be missing critical fixes (asks for %s)" % shown,
                     "Install the newest patch, at least " + ".".join(map(str, fixed)))
    sharp = installed(scan.root, "sharp")
    if sharp and sharp < SHARP_FIXED:
        scan.add("sharp-outdated", "high", "package.json", 1,
                 "sharp %s has a critical image bug" % ".".join(map(str, sharp)), "Update to 0.35.5 or later")
