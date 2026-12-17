# Env Doctor CLI — $12

**Your `.env`, your code, and your `.env.example` disagree. Env Doctor finds
where — before production does.**

One Python file, standard library only, Python 3.8+. No API keys, no
subscriptions, no pip installs required. Reports **never print a full
secret** — every value is redacted, so output is safe for CI logs.

**Buy: https://www.paypal.me/FadhlurRahman185/12** ($12 one-time, MIT licensed)

## Why

The classic deploy failures: code reads `STRIPE_KEY` but nobody added it to
`.env`; `.env.example` drifted months ago; a real secret got pasted into the
example file that *is* committed; `.env` isn't in `.gitignore`; the value is
still `changeme`. Env Doctor cross-checks all three sources — **code usage,
`.env`, and `.env.example`** — which plain secret scanners don't do.

## Install

```bash
# just run it
python3 env_doctor.py --help

# or install the `env-doctor` command
pip install .
env-doctor --help
```

## Usage

### `check` — code vs .env vs .env.example

```bash
python3 env_doctor.py check .
python3 env_doctor.py check . --json --strict   # CI mode
```

Finds: variables read by code but missing from `.env` / undocumented in
`.env.example`, example entries missing from `.env`, empty and
placeholder/weak values (`changeme`, `password123`, …), duplicate keys,
malformed lines, invalid names, unquoted values with spaces, real-looking
secrets inside `.env.example`, `.env` not covered by `.gitignore`, and
world-readable `.env` permissions.

Code usage is detected for Python (`os.environ`, `os.getenv`), JS/TS
(`process.env`, `import.meta.env`), Go (`os.Getenv`), Ruby/PHP (`ENV[]`,
`getenv`), Java (`System.getenv`), Rust (`env::var`), and shell `${VAR}`.

### `scan` — hardcoded secrets in source

```bash
python3 env_doctor.py scan .
```

Detects AWS keys, GitHub tokens, OpenAI-style keys, Stripe live/test
secrets, Slack tokens, Google API keys, JWTs, private-key blocks, bearer
tokens, and generic `api_key = "…"` / `password = "…"` literals — all
redacted. Skips `.git`, `node_modules`, venvs, binaries, and your real
`.env` (that's where secrets belong). Silence a false positive with an
`env-doctor:allow` comment on the line.

### `example` — generate a safe .env.example

```bash
python3 env_doctor.py example .            # print it
python3 env_doctor.py example . --write    # write .env.example (refuses to overwrite; --force to replace)
```

Merges variables from `.env` **and** code usage. Secret-looking values are
always blanked; harmless defaults (ports, flags) are kept.

## Exit codes (pre-commit / CI ready)

| Code | Meaning |
|---|---|
| 0 | clean |
| 1 | errors found (or warnings too, with `--strict`) |
| 2 | usage / IO error |

```yaml
# GitHub Actions
- run: python3 env_doctor.py check . --strict
- run: python3 env_doctor.py scan .
```

## Honest limitations

Env Doctor is a local auditor, not a vault: it doesn't store or rotate
secrets, doesn't scan git history, and pattern scanning can miss novel token
formats. Pair it with a real secret manager for production.

## License

MIT — see `LICENSE`. By Fadhlur Rahman.
Repo: https://github.com/boyreceipt-beep/env-doctor-cli
Store: https://boyreceipt-beep.github.io/env-doctor-cli/
