#!/usr/bin/env python3
"""Env Doctor — audit .env files against your code and .env.example.

One file, standard library only, Python 3.8+. Never prints a full secret:
every value shown in a report is redacted.

Commands:
  check    Compare code usage vs .env vs .env.example (+ hygiene checks)
  scan     Find hardcoded secrets in source files (redacted)
  example  Generate a safe .env.example from .env + code usage

Exit codes: 0 = clean, 1 = findings (errors, or warnings with --strict),
2 = usage / IO error. Built for pre-commit hooks and CI.
"""
import argparse
import json
import os
import re
import stat
import sys

__version__ = "1.0.0"

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist",
             "build", ".next", "target", "vendor", ".idea", ".tox", "coverage"}
CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb",
             ".php", ".java", ".kt", ".rs", ".sh", ".bash", ".zsh", ".yml",
             ".yaml", ".toml", ".json", ".cfg", ".ini"}
MAX_FILE_BYTES = 1_000_000

KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PLACEHOLDERS = {
    "", "changeme", "change-me", "change_me", "secret", "password", "passwd",
    "password123", "123456", "12345678", "test", "testing", "example",
    "placeholder", "todo", "xxx", "xxxx", "your-key-here", "your_key_here",
    "your-api-key", "your_api_key", "replace-me", "replace_me", "dummy",
    "sample", "default", "admin", "letmein", "qwerty", "null", "none",
}
SECRET_NAME_RE = re.compile(
    r"(SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|PRIVATE|CREDENTIAL|AUTH)", re.I)

# How each language reads an environment variable.
USAGE_PATTERNS = [
    re.compile(r"""os\.environ(?:\.get)?\s*[\[(]\s*['"]([A-Z][A-Z0-9_]*)['"]"""),
    re.compile(r"""os\.getenv\s*\(\s*['"]([A-Z][A-Z0-9_]*)['"]"""),
    re.compile(r"""environ\.get\s*\(\s*['"]([A-Z][A-Z0-9_]*)['"]"""),
    re.compile(r"process\.env\.([A-Z][A-Z0-9_]*)"),
    re.compile(r"""process\.env\[\s*['"]([A-Z][A-Z0-9_]*)['"]\s*\]"""),
    re.compile(r"import\.meta\.env\.([A-Z][A-Z0-9_]*)"),
    re.compile(r"""os\.Getenv\s*\(\s*"([A-Z][A-Z0-9_]*)\""""),
    re.compile(r"""os\.LookupEnv\s*\(\s*"([A-Z][A-Z0-9_]*)\""""),
    re.compile(r"""ENV\[\s*['"]([A-Z][A-Z0-9_]*)['"]\s*\]"""),
    re.compile(r"""getenv\s*\(\s*['"]([A-Z][A-Z0-9_]*)['"]"""),
    re.compile(r"""\$_(?:ENV|SERVER)\[\s*['"]([A-Z][A-Z0-9_]*)['"]\s*\]"""),
    re.compile(r"""System\.getenv\s*\(\s*"([A-Z][A-Z0-9_]*)\""""),
    re.compile(r"""env::var\s*\(\s*"([A-Z][A-Z0-9_]*)\""""),
    re.compile(r"\$\{([A-Z][A-Z0-9_]*)(?:[:\-?][^}]*)?\}"),
]

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Stripe live secret", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Stripe test secret", re.compile(r"\bsk_test_[A-Za-z0-9]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("Bearer token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.]{24,}")),
]
GENERIC_ASSIGN_RE = re.compile(
    r"""(?i)\b(api[_-]?key|secret|password|passwd|token|auth[_-]?key)\b\s*[:=]\s*['"]([^'"]{8,})['"]""")


def redact(value):
    v = (value or "").strip()
    if len(v) <= 4:
        return "****" if v else "(empty)"
    return v[:2] + "…" + "****" + f" ({len(v)} chars)"


def is_placeholder(value):
    v = (value or "").strip().strip("'\"").lower()
    if v in PLACEHOLDERS:
        return True
    if v.startswith(("your-", "your_", "<", "replace", "example", "changeme", "placeholder")):
        return True
    if re.fullmatch(r"[x\*\-_\.]+", v):
        return True
    return False


def parse_env_file(path):
    """Return (entries, problems). entries: key -> (value, lineno)."""
    entries, problems = {}, []
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            problems.append(("error", "malformed", path, i,
                             f"line has no '=': {line[:40]!r}"))
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not KEY_RE.match(key):
            problems.append(("error", "invalid-key", path, i,
                             f"invalid variable name {key!r}"))
            continue
        if key in entries:
            problems.append(("warning", "duplicate", path, i,
                             f"{key} defined again (first on line {entries[key][1]}); "
                             "most loaders keep only one"))
        quoted = len(value) >= 2 and value[0] == value[-1] and value[0] in "'\""
        if quoted:
            value = value[1:-1]
        else:
            # Unquoted: an inline ' #comment' is stripped by most loaders.
            if " #" in value:
                value = value.split(" #", 1)[0].rstrip()
            if " " in value:
                problems.append(("warning", "unquoted-space", path, i,
                                 f"{key} value contains a space but is not quoted; "
                                 "some loaders will truncate it"))
        entries[key] = (value, i)
    return entries, problems


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield os.path.join(dirpath, name)


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")


def find_code_usage(root):
    """key -> list of 'file:line' where code reads it."""
    usage = {}
    for path in iter_files(root):
        if os.path.splitext(path)[1].lower() not in CODE_EXTS:
            continue
        if os.path.basename(path).startswith(".env"):
            continue
        text = read_text(path)
        if text is None:
            continue
        rel = os.path.relpath(path, root)
        for i, line in enumerate(text.splitlines(), 1):
            found = set()
            for pat in USAGE_PATTERNS:
                for m in pat.finditer(line):
                    found.add(m.group(1))
            for key in sorted(found):
                usage.setdefault(key, []).append(f"{rel}:{i}")
    return usage


def gitignore_covers_env(root):
    gi = os.path.join(root, ".gitignore")
    if not os.path.isfile(gi):
        return False
    text = read_text(gi) or ""
    for raw in text.splitlines():
        line = raw.strip()
        if line in (".env", ".env*", "*.env", "/.env", ".env.*"):
            # '.env.*' with a negation for example is the common good pattern.
            return True
    return False


def check(root, env_name=".env", example_name=".env.example"):
    findings = []  # (severity, code, location, message)
    env_path = os.path.join(root, env_name)
    ex_path = os.path.join(root, example_name)
    env, example = {}, {}

    if os.path.isfile(env_path):
        env, probs = parse_env_file(env_path)
        findings += [(s, c, f"{env_name}:{ln}", msg) for s, c, _p, ln, msg in probs]
    else:
        findings.append(("warning", "no-env-file", env_name,
                         f"{env_name} not found — checking code/example only"))
    if os.path.isfile(ex_path):
        example, probs = parse_env_file(ex_path)
        findings += [(s, c, f"{example_name}:{ln}", msg) for s, c, _p, ln, msg in probs]
        for key, (value, ln) in sorted(example.items()):
            if value and not is_placeholder(value) and SECRET_NAME_RE.search(key) \
                    and len(value) >= 12:
                findings.append(("error", "secret-in-example", f"{example_name}:{ln}",
                                 f"{key} looks like a real secret ({redact(value)}) "
                                 "in the example file that gets committed"))
    else:
        findings.append(("info", "no-example-file", example_name,
                         f"no {example_name}; run `env-doctor example` to generate one"))

    usage = find_code_usage(root)

    for key in sorted(usage):
        where = usage[key][0] + (f" (+{len(usage[key]) - 1} more)"
                                 if len(usage[key]) > 1 else "")
        if env and key not in env:
            findings.append(("error", "missing-in-env", where,
                             f"{key} is read by code but missing from {env_name}"))
        if example and key not in example:
            findings.append(("warning", "missing-in-example", where,
                             f"{key} is read by code but not documented in {example_name}"))

    for key, (value, ln) in sorted(env.items()):
        if value == "":
            findings.append(("warning", "empty-value", f"{env_name}:{ln}",
                             f"{key} is set but empty"))
        elif is_placeholder(value):
            findings.append(("error", "placeholder-value", f"{env_name}:{ln}",
                             f"{key} still has a placeholder/weak value ({redact(value)})"))
        if key not in usage and key not in example:
            findings.append(("info", "unused", f"{env_name}:{ln}",
                             f"{key} is defined but never read by code and not in {example_name}"))
        if example and key not in example:
            findings.append(("warning", "undocumented", f"{env_name}:{ln}",
                             f"{key} is in {env_name} but not in {example_name}"))

    for key, (_value, ln) in sorted(example.items()):
        if env and key not in env:
            findings.append(("error", "missing-in-env", f"{example_name}:{ln}",
                             f"{key} is in {example_name} but missing from {env_name}"))

    if os.path.isfile(env_path):
        if os.path.isdir(os.path.join(root, ".git")) and not gitignore_covers_env(root):
            findings.append(("error", "env-not-ignored", ".gitignore",
                             f"{env_name} is not covered by .gitignore — one `git add .` "
                             "away from leaking every secret"))
        if os.name == "posix":
            mode = stat.S_IMODE(os.stat(env_path).st_mode)
            if mode & 0o077:
                findings.append(("warning", "env-permissions", env_name,
                                 f"{env_name} is readable by group/others "
                                 f"(mode {oct(mode)}); chmod 600 recommended"))

    return findings, {"used_in_code": sorted(usage), "in_env": sorted(env),
                      "in_example": sorted(example)}


def scan(root):
    findings = []
    for path in iter_files(root):
        name = os.path.basename(path)
        if name.startswith(".env") and name not in (".env.example", ".env.sample"):
            continue  # real .env is supposed to hold secrets; check() audits it
        if os.path.splitext(path)[1].lower() not in CODE_EXTS | {".md", ".txt", ".html"} \
                and name not in (".env.example", ".env.sample", "Dockerfile"):
            continue
        text = read_text(path)
        if text is None:
            continue
        rel = os.path.relpath(path, root)
        for i, line in enumerate(text.splitlines(), 1):
            if "env-doctor:allow" in line:
                continue
            matched_values = []
            for label, pat in SECRET_PATTERNS:
                for m in pat.finditer(line):
                    findings.append(("error", "hardcoded-secret", f"{rel}:{i}",
                                     f"{label} hardcoded: {redact(m.group(0))}"))
                    matched_values.append(m.group(0))
            for m in GENERIC_ASSIGN_RE.finditer(line):
                if any(m.group(2) in v or v in m.group(2) for v in matched_values):
                    continue
                if not is_placeholder(m.group(2)):
                    findings.append(("warning", "hardcoded-credential", f"{rel}:{i}",
                                     f"{m.group(1)} assigned a literal value: "
                                     f"{redact(m.group(2))} (move it to .env)"))
    return findings


def generate_example(root, env_name=".env"):
    env_path = os.path.join(root, env_name)
    env = {}
    if os.path.isfile(env_path):
        env, _ = parse_env_file(env_path)
    usage = find_code_usage(root)
    keys = sorted(set(env) | set(usage))
    lines = ["# Generated by Env Doctor — fill in real values in .env, never here.",
             "# Secret values are intentionally blank."]
    for key in keys:
        if SECRET_NAME_RE.search(key):
            lines.append(f"{key}=")
        elif key in env and env[key][0] and not is_placeholder(env[key][0]) \
                and len(env[key][0]) <= 60 and " " not in env[key][0]:
            # Non-secret defaults (ports, URLs, flags) are safe + helpful.
            lines.append(f"{key}={env[key][0]}")
        else:
            lines.append(f"{key}=")
    return "\n".join(lines) + "\n", keys


def report(findings, as_json, extra=None):
    counts = {"error": 0, "warning": 0, "info": 0}
    for sev, *_ in findings:
        counts[sev] = counts.get(sev, 0) + 1
    if as_json:
        print(json.dumps({
            "findings": [{"severity": s, "code": c, "location": loc, "message": msg}
                         for s, c, loc, msg in findings],
            "counts": counts, **(extra or {})}, indent=2))
    else:
        icon = {"error": "✗", "warning": "!", "info": "i"}
        for sev, code, loc, msg in sorted(
                findings, key=lambda f: ({"error": 0, "warning": 1, "info": 2}[f[0]], f[2])):
            print(f"{icon[sev]} [{sev}] {loc} — {msg}")
        if findings:
            print(f"\n{counts['error']} error(s), {counts['warning']} warning(s), "
                  f"{counts['info']} info")
        else:
            print("✓ clean — no findings")
    return counts


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="env-doctor",
        description="Audit .env against your code and .env.example; "
                    "scan for hardcoded secrets. Reports never print full secrets.")
    p.add_argument("--version", action="version", version=f"env-doctor {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name, helptext in [("check", "compare code usage vs .env vs .env.example"),
                           ("scan", "find hardcoded secrets in source files")]:
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("path", nargs="?", default=".", help="project folder (default: .)")
        sp.add_argument("--json", action="store_true", help="JSON output for CI")
        sp.add_argument("--strict", action="store_true",
                        help="warnings also fail (exit 1)")
        if name == "check":
            sp.add_argument("--env", default=".env", help="env file name (default .env)")
            sp.add_argument("--example", default=".env.example",
                            help="example file name (default .env.example)")

    ep = sub.add_parser("example", help="generate a safe .env.example")
    ep.add_argument("path", nargs="?", default=".", help="project folder (default: .)")
    ep.add_argument("--env", default=".env")
    ep.add_argument("--write", action="store_true",
                    help="write .env.example instead of printing it")
    ep.add_argument("--force", action="store_true",
                    help="overwrite an existing .env.example (with --write)")

    args = p.parse_args(argv)
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"error: not a directory: {args.path}", file=sys.stderr)
        return 2

    if args.cmd == "example":
        content, keys = generate_example(root, args.env)
        if not keys:
            print("error: no variables found in .env or code", file=sys.stderr)
            return 2
        if args.write:
            dest = os.path.join(root, ".env.example")
            if os.path.exists(dest) and not args.force:
                print("error: .env.example exists (use --force to overwrite)",
                      file=sys.stderr)
                return 2
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write(content)
            print(f"wrote {dest} ({len(keys)} variables, secrets blanked)")
        else:
            sys.stdout.write(content)
        return 0

    if args.cmd == "check":
        findings, extra = check(root, args.env, args.example)
    else:
        findings, extra = scan(root), None
    counts = report(findings, args.json, extra)
    if counts["error"] or (args.strict and counts["warning"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
