<p align="center">
  <a href="https://www.sinnon.net"><img src=".github/logo.svg" width="84" height="84" alt="SINNON.NET AGI"></a>
</p>

<h1 align="center">Secret Guard</h1>

<p align="center"><b>Stop API keys, tokens and passwords from leaking: find them in your code and git history, and block them before your agent sends or commits them. All on your PC.</b></p>

<p align="center">
  <a href="../../actions/workflows/ci.yml"><img src="../../actions/workflows/ci.yml/badge.svg" alt="Tests"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
  <a href="https://www.sinnon.net"><img src="https://img.shields.io/badge/for-SINNON.NET%20AGI-1f5fbf?logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNiAyNiI+PGRlZnM+PHJhZGlhbEdyYWRpZW50IGlkPSJjb3JlIiBjeD0iNTAlIiBjeT0iNTAlIiByPSI1MCUiPjxzdG9wIG9mZnNldD0iMCIgc3RvcC1jb2xvcj0iI2ZmZmZmZiIvPjxzdG9wIG9mZnNldD0iLjM1IiBzdG9wLWNvbG9yPSIjOWZkMGZmIi8+PHN0b3Agb2Zmc2V0PSIxIiBzdG9wLWNvbG9yPSIjNGQ5ZmZmIiBzdG9wLW9wYWNpdHk9IjAiLz48L3JhZGlhbEdyYWRpZW50PjwvZGVmcz48cGF0aCBmaWxsPSIjZTlmMWZmIiBzdHJva2U9IiMwMDAwMDAzZCIgc3Ryb2tlLXdpZHRoPSIuMzUiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik0xMyAuMyAyNCA2LjY1IDEzIDEzIDIgNi42NVoiLz48cGF0aCBmaWxsPSIjMGExNDI2IiBkPSJNMiAxOS4zNSAxMyAyNS43IDEzIDEzIDIgNi42NVoiLz48cGF0aCBmaWxsPSIjMWY1ZmJmIiBkPSJNMjQgMTkuMzUgMTMgMjUuNyAxMyAxMyAyNCA2LjY1WiIvPjxwYXRoIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzRkOWZmZiIgc3Ryb2tlLXdpZHRoPSIuNyIgZD0iTTQuMiA5LjZ2Ni44TTYuNiAxMXY2LjhNOC45IDEyLjR2Ni44TTE3LjEgMTIuNHY2LjhNMTkuNCAxMXY2LjhNMjEuOCA5LjZ2Ni44IiBvcGFjaXR5PSIuNTUiLz48Y2lyY2xlIGN4PSIxMyIgY3k9IjEzIiByPSI1IiBmaWxsPSJ1cmwoI2NvcmUpIi8+PGNpcmNsZSBjeD0iMTMiIGN5PSIxMyIgcj0iMS42IiBmaWxsPSIjZmZmIi8+PC9zdmc+Cg==" alt="For SINNON.NET AGI"></a>
</p>

<p align="center">
  <a href="https://www.sinnon.net"><b>sinnon.net</b></a> ·
  <a href="https://www.sinnon.net/support">Request a module or a feature</a> ·
  <a href="https://www.sinnon.net/support">Something does not work</a>
</p>

<p align="center">
  <img src="docs/screenshot.png" width="900" alt="Secrets found in a repository's git history, by detector and by file">
</p>

<p align="center">
  <img src="docs/check-text.png" width="900" alt="Checking a message before sharing it: the key and the password are marked">
</p>

A leaked cloud key can cost thousands before you notice, and agents copy
keys into code, prompts and commits as readily as people do. Secret Guard
does what paid secret scanners do, locally and for free:

- **Finds secrets in any folder**: 86 provider detectors (AWS, GitHub
  classic and fine-grained, GitLab, Slack, Stripe, OpenAI, Anthropic,
  Google and GCP service accounts, Azure, Twilio, SendGrid, Mailgun, npm,
  PyPI, Docker Hub, Discord, Telegram, Shopify, Square, Heroku,
  DigitalOcean, Vault, Hugging Face, private keys, JWTs, connection URLs,
  `.env` files, hard-coded passwords…) plus an entropy check for random
  strings next to words like *key*, *secret* or *token*.
- **Digs through git history**: a key deleted last year is still in every
  clone. It reads every commit of every branch and tells you which commit
  and when.
- **Stops your agent leaking them**: as a hook before a message or a tool
  call, it blocks text that holds a live key and warns on likely ones.
- **Stops commits**: a pre-commit hook for any repo, with the detectors
  built in, so it works in any terminal or editor even when the AGI is off.
- **Few false alarms**: checksums (GitHub tokens), structure checks (JWTs,
  PEM keys, service-account JSON), and filters for placeholders, UUIDs,
  hashes, lockfiles and test fixtures. Accept the rest once, by fingerprint.
- **Never shows the secret again**: findings carry a preview (first 4 and
  last 2 characters) and a fingerprint, never the key itself.

## Try it

Ask your AGI:

- "Scan C:\code\my-app for leaked keys."
- "Check the whole git history of my-app for secrets, and put the
  pre-commit hook in it."
- "Before you post that log to the issue, redact any secrets in it."

Or open its page: **Scan a folder**, paste text into **Check text**, and
switch the hook on per repo under **Pre-commit**.

## Tools

| Tool | What it does |
|---|---|
| `scan_path` | Scans a file or folder (skips binaries, dependency and build folders); a job with progress. |
| `scan_git_history` | Scans every commit (`git log -p --all`); each finding with its commit and author date. Needs git. |
| `scan_text` | Checks a text before it is sent, saved or committed. |
| `redact_text` | Gives the text back with each secret replaced by `[REDACTED:<detector>]`. |
| `check_message` | Hook (before_message / before_tool): blocks high-confidence secrets, notes medium ones, allows the rest. |
| `add_to_baseline` | Accepts a false positive by its fingerprint. |
| `list_baseline` | Lists the accepted findings. |
| `install_precommit` | Puts a standalone pre-commit hook in a repo; an existing hook is chained (`chain=true`) or left alone. |
| `remove_precommit` | Takes its hook out and puts the repo's own hook back. |
| `get_status` | The open findings, worst first, with filters and paging; recent scans; hooks. |
| `get_job`, `cancel_job` | Follow or stop a long scan. |

To use it as a hook: in the AGI, **Hooks** → **Before your message reaches
the AGI** (or **Before the AGI uses a tool**) → run tool
`secret-guard__check_message` with arguments
`{"text": "{{text}}", "tool": "{{tool}}", "args": "{{args}}"}`.

## Settings

| Setting | Default | What it does |
|---|---|---|
| Block at | `high` | How sure a finding must be before the hook and new pre-commit hooks block it (`medium` also blocks generic passwords). |
| Entropy check | on | Also report random-looking strings next to secret words. |
| Largest file (KB) | 2048 | Bigger files are skipped by folder scans. |
| Also skip | | More file or folder names to skip, comma separated, `*` wildcards. |

A line with `secret-guard: allow` (or `pragma: allowlist secret`) is never
reported. In a repo, a `.secret-guard-baseline` file (one fingerprint per
line) is honoured by the pre-commit hook for everyone who clones it.

## Events

| Event | When |
|---|---|
| `secret_found` | A scan found a secret it had not reported before. `key` is the fingerprint, so an automation runs once per secret. |

## Privacy

Everything runs on your PC; nothing is sent anywhere. It keeps scans,
findings (detector, file, line, commit, preview, fingerprint), the baseline
and the repos with its hook in a SQLite file in its data folder. The
secrets themselves are never stored, logged or shown: only a 4+2 character
preview and a truncated SHA-256 fingerprint. Text checked with
`scan_text`, `redact_text`, `check_message` or the page's paste box is not
kept.

## Layout

```
main.py              composition root: store, git, service, tools, page
module.json          id, run, page, settings, events
app/
  detect/            stdlib-only engine, also embedded in the pre-commit hook
    patterns.py      the detector library (id, name, severity, regex, validator)
    checks.py        checksums, JWT/PEM checks, entropy, false-positive filters
    engine.py        scan, preview, fingerprint, redact
    diff.py          reads git log -p / git diff into added text per file
  guard.py           the service: scans, findings, events, verdicts, baseline
  store.py           SQLite: scans, findings, baseline, repos
  files.py           which files a folder scan reads
  gitcli.py          the git CLI as a subprocess
  precommit.py       builds, installs, chains and removes the hook
  report.py          compact answers for the agent
  routes.py          the page's JSON routes
  tools/             the tools
ui/                  the page (app.js, app.css)
kit/                 the module kit (a copy)
tests/               unittest, with fake secrets built at run time
```

## Tests

```
python -m unittest -v
```

The fake secrets are assembled at run time, so this repository itself
holds nothing a scanner would flag (a test checks that). Git tests run in
a temp repo with your git config ignored, and are skipped without git.

## License

MIT, see `LICENSE`.
