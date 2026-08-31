# Contributing to AISecLab

Thanks for looking at this project. It is a research lab that measures whether an
autonomous AI offensive agent can be distinguished from a human pentester, and
whether a SOC agent can triage alerts on its own. Read [README.md](README.md) for
what it does and [SECURITY.md](SECURITY.md) for the responsible-use boundary
before contributing. This project follows a
[Code of Conduct](CODE_OF_CONDUCT.md); by participating you agree to uphold it.

## Ground rules

1. **This repository auto-deploys.** Every push to `main` triggers a webhook that
   runs the test suite on the production VPS and swaps the live service. A commit
   that breaks the tests keeps production on the old code; a commit that breaks
   something the tests do not cover takes the service down. Open a pull request
   rather than pushing to `main` unless you own the deployment.
2. **Never commit secrets.** All credentials come from `os.getenv(...)`;
   `.env` is gitignored and must stay that way. See
   [.env.example](.env.example) for the full variable surface. Provider keys,
   webhooks and quotas can be set at runtime from the Settings page instead.
3. **Offensive code stays pointed at the lab.** The attacker only targets this
   project's own honeypot. Do not add capabilities aimed at third-party
   infrastructure, and do not remove the target guards.

## Setup

```bash
python -m venv .venv && . .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env   # then fill in at least DS_SECRET_KEY and DS_ADMIN_HASH
```

Generate an admin password hash:

```bash
python -c "import bcrypt; print(bcrypt.hashpw(b'yourpassword', bcrypt.gensalt()).decode())"
```

Production and CI install the hash-pinned `requirements.lock` with
`--require-hashes`. That lock is resolved for Linux only and is not installable
on Windows; use `requirements.txt` for local development. After bumping
`requirements.txt`, regenerate the lock (command in its header); a drift test
guards the two staying in sync.

## Running the tests

```bash
python -m pytest tests/ -q
```

The suite is self-isolating: `tests/conftest.py` redirects the database to
`.pytest-data/` and the `.env` writer to a throwaway file **before** any project
module is imported, so a test run can never touch production data. Do not defeat
that isolation, and do not point `AISEC_DB_PATH` at the live database.

Coverage for the SIEM package:

```bash
python -m pytest tests/ -q --cov=defensestack --cov-report=term-missing
```

## Conventions

- **Code and comments in English.** The two deliberate exceptions are the SOC
  triage prompts and the honeypot decoy text, which must read as native French
  because they are functional content.
- Comments explain *why*, not *what*. No decorative separator rows.
- Match the style, naming and comment density of the surrounding code.
- Frontend work has four hard rules, each of which has already cost a cycle:
  colours only from theme tokens (never a literal hex); third-party assets
  self-hosted under `static/vendor/` (the CSP allows `'self'` and nothing else,
  and must not be widened); bump the cache-buster in **both** `base.html` and
  `login.html`; grep `tests/` before renaming a CSS class or template id.
- The interface is English-only. Every user-visible string still goes through
  `t('English text')` in templates or `window.t('English text')` in JavaScript:
  both are the identity function today, and keeping the seam means a future
  locale can be added in one place instead of fifteen templates.

## Pull requests

1. Branch from `main`.
2. Keep the change scoped; one concern per PR.
3. Add or update tests. New routes get the standard quartet: unauthenticated
   redirect/403, authenticated success, payload shape, and parameter bounds.
4. Run the full suite locally and say so in the PR description.
5. For a research cycle, describe the method and result in the PR. The
   maintainer keeps a dated operations journal and RAG corpus in the private
   working repository; it is not part of this public release.

## Reporting a vulnerability

Do not open a public issue. Follow the process in [SECURITY.md](SECURITY.md).
