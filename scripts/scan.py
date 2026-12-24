#!/usr/bin/env python3
"""Read-only scanner for common web app security problems and bugs.

Usage: python3 scan.py PROJECT_FOLDER [--json] [--min low|medium|high|critical]
Exit code: 0 = no critical/high leads, 1 = some found, 2 = could not run.
Hits are leads to confirm by reading the code, not proof. Secrets are masked.
Silence a reviewed line with a comment containing: vibe-audit: ignore
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import extra_checks  # noqa: E402

LEVELS = ["low", "medium", "high", "critical"]
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "__pycache__", ".next",
    ".nuxt", ".svelte-kit", ".turbo", ".cache", "coverage", "site-packages",
}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
              "composer.lock", "Cargo.lock", "bun.lock", "uv.lock"}
MAX_BYTES = 2_000_000
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro"}
PY = {".py"}
PHP = {".php"}
HTML = {".html", ".htm", ".ejs", ".hbs", ".jinja", ".j2", ".twig"}
CODE = JS | PY | PHP | {".rb", ".go", ".java", ".cs", ".kt"}
TEXT = CODE | HTML | {".sql", ".json", ".yml", ".yaml", ".toml", ".ini", ".rules",
                      ".sh", ".tf", ".env", ".cfg", ".conf", ".properties", ".xml"}
SECRET_WORD = r"(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|OPENAI|ANTHROPIC|DATABASE_URL)"

# (id, level, file types or None for all, pattern, problem, fix)
SECRETS = [
    ("stripe-live-key", r"\b[sr]k_live_[A-Za-z0-9]{16,}", "Live Stripe secret key"),
    ("aws-key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "AWS access key"),
    ("ai-key", r"\bsk-(?:ant-|proj-|svcacct-|or-)[A-Za-z0-9_-]{20,}", "AI provider key"),
    ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})", "GitHub token"),
    ("supabase-secret", r"\bsb_secret_[A-Za-z0-9_-]{16,}", "Supabase secret key"),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{20,}", "Slack token"),
    ("sendgrid-key", r"\bSG\.[\w-]{16,}\.[\w-]{30,}", "SendGrid key"),
    ("private-key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "Private key"),
    ("db-url-password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@'\"]+:"
     r"(?!\$|<|\{|password@|postgres@|pass@)[^\s@'\"]{4,}@(?!localhost|127\.0\.0\.1|db[:/])",
     "Database address with password"),
]
RULES = [
    ("public-env-secret", "critical", None,
     r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_\w*" + SECRET_WORD + r"\w*",
     "Secret-looking variable is sent to every visitor's browser",
     "Drop the public prefix, use it only on the server, and replace the key"),
    ("firebase-open", "critical", {".rules"}, r"allow\s+[\w,\s]+:\s*if\s+true|allow\s+[\w,\s]+;",
     "Firebase rule lets anyone in", "Compare the owner field to request.auth.uid"),
    ("firebase-any-user", "high", {".rules"}, r"if\s+request\.auth(?:\.uid)?\s*!=\s*null\s*;",
     "Any signed-up user passes this rule", "Also check that the user owns the document"),
    ("rls-disabled", "critical", {".sql"}, r"disable\s+row\s+level\s+security",
     "Row Level Security turned off", "Enable it and add owner policies"),
    ("rls-always-true", "high", {".sql"}, r"(?:using|with\s+check)\s*\(\s*true\s*\)",
     "Policy allows every row", "Tie it to auth.uid(), unless the data is meant to be public and this is read-only"),
    ("rls-user-metadata", "high", {".sql"}, r"user_metadata",
     "Users can edit user_metadata, so it can't decide permissions", "Use app_metadata or a roles table"),
    ("security-definer", "medium", {".sql"}, r"security\s+definer",
     "Function runs with its owner's rights", "Check the caller inside, set search_path, limit who can execute it"),
    ("sql-built-from-text", "high", CODE,
     r"(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\b(?:select|insert|update|delete)\b[^`]*\$\{"
     r"|f[\"'][^\n]*\b(?:select|insert|update|delete)\b[^\n]*\{"
     r"|[\"'][^\n]*\b(?:select|insert|update|delete)\b[^\n]*[\"']\s*(?:\+|%|\.\s*\$))",
     "SQL built by joining text", "Use query parameters"),
    ("unsafe-raw-query", "high", JS, r"\$(?:query|execute)RawUnsafe\s*\(",
     "Raw query helper that skips escaping", "Use $queryRaw with a tagged template"),
    ("command-injection", "high", JS,
     r"(?:(?<![\w.$])exec|child_process\.exec|\bexecSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"'\n]*[\"']\s*\+|req\.)",
     "Shell command includes a variable", "Use execFile with an argument list"),
    ("command-injection", "high", PY,
     r"os\.system\s*\(\s*(?:f[\"']|[^\"')\s])|subprocess\.\w+\([^\n]*shell\s*=\s*True",
     "Shell command may include user input", "Pass a list and leave shell off"),
    ("eval", "high", JS | PY | PHP, r"(?<![\w.$])eval\s*\(|new\s+Function\s*\(",
     "Text is run as code", "Parse the data instead (JSON.parse, ast.literal_eval)"),
    ("unsafe-load", "high", PY, r"\bpickle\.loads?\s*\(|yaml\.load\s*\((?![^\n]*Safe)",
     "Loading untrusted data this way can run code", "Use JSON or yaml.safe_load"),
    ("unsafe-load", "high", PHP, r"\bunserialize\s*\(\s*\$_",
     "Unserializing user input can run code", "Use json_decode"),
    ("xss", "medium", JS | HTML,
     r"dangerouslySetInnerHTML|\bv-html\s*=|\{@html\s|\.(?:inner|outer)HTML\s*=(?!=|\s*[\"'`]{2})|document\.write\s*\(|\|\s*safe\b",
     "HTML inserted without escaping", "Render as text, or sanitize first"),
    ("xss", "high", PHP, r"\becho\s+[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)(?![^;\n]*htmlspecialchars)",
     "User input printed into the page", "Wrap it in htmlspecialchars"),
    ("weak-secret-fallback", "high", JS | PY,
     r"(?:SECRET|JWT)\w*[\"']?\]?\s*(?:\|\||\?\?|,)\s*[\"'][^\"'\n]+[\"']",
     "Falls back to a guessable secret", "Stop the app at startup if the secret is missing"),
    ("jwt-not-verified", "high", JS | PY,
     r"\bjwt\.decode\s*\([^\n]*(?:verify_signature[\"']?\s*:\s*False)|algorithms?[\"']?\s*[:=]\s*\[?\s*[\"']none[\"']",
     "Login token accepted without checking its signature", "Verify it with a fixed algorithm"),
    ("jwt-decode-only", "medium", JS, r"\bjwt\.decode\s*\(|\bjwtDecode\s*\(",
     "decode does not verify the token", "On the server use verify; in the browser never base access on it"),
    ("mass-assignment", "high", JS,
     r"\.(?:create|update|insert|upsert|updateOne|findByIdAndUpdate)\s*\([^;\n]*(?:\.\.\.\s*(?:req\.)?body\b|\breq\.body\s*[,)}])",
     "Whole request body saved to the database", "Pick allowed fields by name"),
    ("client-identity", "high", JS, r"req(?:uest)?\.(?:body|query)\.(?:user_?id|role|is_?admin|org_?id)\b",
     "Identity or role taken from the request", "Read it from the verified session"),
    ("client-price", "high", JS,
     r"(?:unit_amount|amount)\s*:\s*[^,\n]*(?:req(?:uest)?\.body|\bbody\.)",
     "Price comes from the browser", "Look the price up on the server"),
    ("ssrf", "high", JS, r"\b(?:fetch|axios(?:\.\w+)?|got)\s*\(\s*(?:req(?:uest)?\.(?:body|query|params)|searchParams\.get)",
     "Server opens an address chosen by the user", "Allow-list hosts and block private addresses"),
    ("ssrf", "high", PY, r"\b(?:requests|httpx)\.\w+\s*\(\s*request\.",
     "Server opens an address chosen by the user", "Allow-list hosts and block private addresses"),
    ("open-redirect", "medium", JS, r"\bredirect\s*\(\s*(?:req(?:uest)?\.(?:query|body)|searchParams\.get)",
     "Redirects to an address chosen by the user", "Allow only local paths"),
    ("path-traversal", "high", JS,
     r"(?:readFile(?:Sync)?|createReadStream|sendFile|unlink(?:Sync)?)\s*\([^\n]*req\.(?:params|query|body)",
     "File path comes from the user", "Map ids to files, or check the resolved path stays inside the folder"),
    ("cors-any-credentials", "high", JS, r"origin\s*:\s*true\b[^}]*credentials\s*:\s*true|credentials\s*:\s*true[^}]*origin\s*:\s*true\b",
     "Any website can call this as the logged-in user", "List the allowed origins"),
    ("tls-off", "high", CODE, r"rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED",
     "Certificate checking is off", "Turn it back on"),
    ("weak-password-hash", "high", CODE,
     r"(?:createHash\s*\(\s*[\"'](?:md5|sha1|sha256)[\"']|hashlib\.(?:md5|sha1|sha256)|\b(?:md5|sha1)\s*\()[^\n]*passw",
     "Password stored with a fast hash", "Use Argon2id, scrypt or bcrypt"),
    ("token-localstorage", "medium", JS, r"localStorage\.setItem\s*\(\s*[\"'`][^\"'`]*(?:token|jwt|session)",
     "Login token readable by any script on the page", "Use an HttpOnly cookie"),
    ("weak-random", "medium", JS, r"(?:token|secret|password|otp|session|reset)\w*\s*[:=][^\n;]*Math\.random\s*\(",
     "Guessable random value used for security", "Use crypto.randomBytes or crypto.randomUUID"),
    ("ai-key-browser", "critical", JS, r"dangerouslyAllowBrowser\s*:\s*true",
     "AI key is used in the browser, where anyone can copy it", "Call the AI from your server"),
    ("debug-on", "medium", PY, r"^\s*DEBUG\s*=\s*True|\.run\s*\([^\n]*debug\s*=\s*True",
     "Debug mode on", "Turn it off in production"),
    ("csrf-off", "medium", PY, r"@csrf_exempt", "Forgery protection off for this route",
     "Fine for signature-checked webhooks, otherwise remove it"),
    ("build-errors-hidden", "medium", JS, r"ignoreBuildErrors\s*:\s*true",
     "Build hides type errors", "Remove it and fix the errors"),
    ("empty-catch", "low", JS, r"catch\s*(?:\([^)]*\))?\s*\{\s*\}|\.catch\s*\(\s*\(\w*\)\s*=>\s*\{\s*\}\s*\)",
     "Error silently swallowed", "Show or log it"),
    ("empty-except", "low", PY, r"except[^\n:]*:\s*(?:\n\s*)?pass\b", "Error silently swallowed", "Handle or log it"),
    ("async-foreach", "medium", JS, r"\.forEach\s*\(\s*async\b",
     "forEach does not wait for async work", "Use for...of with await, or Promise.all"),
    ("localhost-url", "low", JS, r"(?:fetch|axios(?:\.\w+)?)\s*\(\s*[\"'`]https?://(?:localhost|127\.0\.0\.1)",
     "Calls localhost, which breaks once deployed", "Use a relative path or a setting"),
]
FLAGS = re.I | re.M
SECRETS = [(i, re.compile(p), m) for i, p, m in SECRETS]
RULES = [(i, l, t, re.compile(p, FLAGS), m, f) for i, l, t, p, m, f in RULES]
JWT = re.compile(r"\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{10,}")


def is_env(name):
    return name == ".env" or name.startswith(".env.")


def is_example(name):
    return any(w in name.lower() for w in ("example", "sample", "template", "dist"))


def jwt_role(payload):
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        return json.loads(raw).get("role")
    except (ValueError, AttributeError):
        return None


class Scan:
    def __init__(self, root):
        self.root, self.hits, self.files = root, {}, 0
        self.unreadable = []
        self.tables, self.protected = {}, set()

    def add(self, rule, level, path, line, problem, fix, sample=""):
        key = (rule, path, line)
        self.hits.setdefault(key, dict(rule=rule, level=level, file=path, line=line,
                                       problem=problem, fix=fix, code=sample))

    def file(self, full):
        rel = os.path.relpath(full, self.root).replace(os.sep, "/")
        name = os.path.basename(full)
        ext = os.path.splitext(name)[1].lower()
        if not (ext in TEXT or is_env(name) or name == "Dockerfile" or extra_checks.wanted(name, ext)):
            return
        try:
            if os.path.getsize(full) > MAX_BYTES:
                self.unreadable.append(rel + " (too large)")
                return
            with open(full, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            self.unreadable.append(rel)
            return
        self.files += 1
        lines = text.split("\n")

        def where(pos):
            n = text.count("\n", 0, pos) + 1
            return n, lines[n - 1]

        env_local = is_env(name) and not is_example(name)
        for rule, rx, label in SECRETS:
            for m in rx.finditer(text):
                n, src = where(m.start())
                if "vibe-audit: ignore" not in src and not env_local:
                    self.add(rule, "critical", rel, n, label + " written in a file",
                             "Revoke it at the provider, then load a new one from server settings",
                             m.group()[:4] + "...")
        for m in JWT.finditer(text):
            if jwt_role(m.group(1)) == "service_role" and not env_local:
                n, _ = where(m.start())
                self.add("supabase-service-role", "critical", rel, n,
                         "Supabase service_role key, which bypasses all database rules",
                         "Rotate it and keep it on the server", "eyJ...")
        for rule, level, types, rx, problem, fix in RULES:
            if types is not None and ext not in types:
                continue
            for m in rx.finditer(text):
                n, src = where(m.start())
                stripped = src.strip()
                if "vibe-audit: ignore" in src or stripped.startswith(("//", "#", "--", "* ")):
                    continue
                # Never echo values from settings files; they may be secrets.
                sample = m.group()[:40] if is_env(name) else self.mask(stripped)[:110]
                if rule == "weak-secret-fallback":
                    sample = re.sub(r"[\"'][^\"']*[\"']$", '"..."', m.group())
                self.add(rule, level, rel, n, problem, fix, sample)
        if ext == ".sql":
            self.sql(text, rel)
        extra_checks.check_file(self, rel, name, ext, text)

    @staticmethod
    def mask(src):
        for _, rx, _ in SECRETS:
            src = rx.sub(lambda m: m.group()[:4] + "...", src)
        src = JWT.sub("eyJ...", src)
        return re.sub(r"([\"'])([^\"'\s]{4})[^\"'\s]{16,}\1", r"\1\2...\1", src)

    def sql(self, text, rel):
        text = re.sub(r"--[^\n]*", "", text)
        ident = r"((?:\"?\w+\"?\.)?\"?\w+\"?)"

        def clean(t):
            t = t.replace('"', "").lower()
            return t if "." in t else "public." + t
        for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?" + ident, text, re.I):
            self.tables.setdefault(clean(m.group(1)), (rel, text.count("\n", 0, m.start()) + 1))
        for m in re.finditer(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + ident
                             + r"\s+(?:enable|force)\s+row\s+level\s+security", text, re.I):
            self.protected.add(clean(m.group(1)))

    def project(self):
        extra_checks.check_project(self)
        supabase = os.path.isdir(os.path.join(self.root, "supabase")) or any(
            "supabase" in h["rule"] for h in self.hits.values())
        manifest = os.path.join(self.root, "package.json")
        if os.path.isfile(manifest):
            with open(manifest, encoding="utf-8", errors="replace") as fh:
                supabase = supabase or "@supabase/" in fh.read()
            locks = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
            if not any(os.path.exists(os.path.join(self.root, x)) for x in locks):
                self.add("no-lockfile", "low", "package.json", 1, "No lockfile, so installs can change",
                         "Commit the lockfile")
        if supabase:
            for table, (rel, line) in self.tables.items():
                if table.startswith("public.") and table not in self.protected:
                    self.add("rls-missing", "critical", rel, line,
                             "Table %s has no Row Level Security in these files" % table,
                             "Enable it and add owner policies, and check the dashboard too")
        try:
            out = subprocess.run(["git", "-C", self.root, "ls-files", "-z"],
                                 capture_output=True, text=True, timeout=30)
            tracked = out.stdout.split("\0") if out.returncode == 0 else []
        except (OSError, subprocess.SubprocessError):
            tracked = []
        for path in tracked:
            name = os.path.basename(path)
            if is_env(name) and not is_example(name):
                self.add("env-in-git", "critical", path, 1, "Settings file with secrets is saved in git",
                         "Replace every key in it, remove it from git and add it to .gitignore")

    def run(self):
        mine = {os.path.realpath(__file__), os.path.realpath(extra_checks.__file__)}
        for folder, dirs, files in os.walk(self.root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                full = os.path.join(folder, name)
                if name in SKIP_FILES or os.path.islink(full) or os.path.realpath(full) in mine:
                    continue
                self.file(full)
        self.project()
        return sorted(self.hits.values(),
                      key=lambda h: (-LEVELS.index(h["level"]), h["file"], h["line"]))


def main():
    ap = argparse.ArgumentParser(description="Read-only web app security and bug scanner")
    ap.add_argument("folder")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min", choices=LEVELS, default="low")
    args = ap.parse_args()
    if not os.path.isdir(args.folder):
        print("Not a folder: " + args.folder, file=sys.stderr)
        return 2
    scan = Scan(os.path.abspath(args.folder))
    everything = scan.run()
    hits = [h for h in everything if LEVELS.index(h["level"]) >= LEVELS.index(args.min)]
    count = {l: sum(h["level"] == l for h in hits) for l in reversed(LEVELS)}
    if args.json:
        print(json.dumps(dict(files=scan.files, count=count, findings=hits,
                              skipped=scan.unreadable), indent=2))
    else:
        for h in hits:
            print("[%s] %s:%d  %s" % (h["level"].upper(), h["file"], h["line"], h["problem"]))
            if h["code"]:
                print("    code: " + h["code"])
            print("    fix:  %s  (%s)" % (h["fix"], h["rule"]))
        print("\n%d files scanned. %s" % (scan.files, ", ".join("%d %s" % (n, l) for l, n in count.items())))
        for item in scan.unreadable:
            print("Not scanned: " + item)
        print("These are leads to confirm. Missing login and ownership checks need a manual review.")
    return 1 if any(LEVELS.index(h["level"]) >= 2 for h in everything) else 0


if __name__ == "__main__":
    sys.exit(main())
