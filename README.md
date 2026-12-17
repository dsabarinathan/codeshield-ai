# CodeShield AI

**Read-only security audits for public GitHub repositories and HTTPS websites, with optional multi-agent AI review.**

CodeShield downloads a public repository or fetches one website response and checks it with 82 static and passive rules plus 4 credential patterns. It then shows the findings with their OWASP Top 10 (2025) categories, likely future attacks and recommended fixes. It never runs the code it reviews and never changes the target. It works fully offline with no AI key. Adding a key brings in six specialist AI agents that review finding labels only, never code or secrets.

It runs as a local Flask and React web app, or as a single Windows exe.

**Author:** Sabarinathan ([@dsabarinathan](https://github.com/dsabarinathan)) · **License:** Apache 2.0

![New Audit screen](docs/screenshots/new-audit.png)

---

## Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Quick start](#quick-start)
- [Try the demos](#try-the-demos)
- [Audit your own target](#audit-your-own-target)
- [AI agents (optional)](#ai-agents-optional)
- [Safety and privacy](#safety-and-privacy)
- [How it works](#how-it-works)
- [API](#api)
- [Tests](#tests)
- [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)

---

## Screenshots

All screenshots were taken from the running app with no AI key set.

### Live audit of a public repository

An audit of [prateep07/vulnbank](https://github.com/prateep07/vulnbank), a deliberately vulnerable banking app. CodeShield inventoried 52 files, gave 29 of them a full source review and reported 25 findings, 2 of them critical.

![GitHub audit overview with file inventory](docs/screenshots/github-overview.png)

Opening a finding shows its recommendation, rule, CWE, OWASP category, evidence and business impact.

![GitHub audit findings with an expanded SQL injection finding](docs/screenshots/github-findings.png)

### Built-in Python sample

The dashboard for the bundled sample `demo_project/app.py`. It shows the risk index, severity mix, OWASP heat map, hotspot files and predicted attacks.

![Overview of the Python sample audit](docs/screenshots/overview-python-sample.png)

| Future Threats | Recommended Fixes |
|---|---|
| ![Attack forecast and timeline](docs/screenshots/future-threats.png) | ![Recommended fixes with source line](docs/screenshots/recommended-fixes.png) |

### Website checks and OWASP review

| Saved HTTPS website test | OWASP Top 10 (2025) review |
|---|---|
| ![Website audit before fixes](docs/screenshots/website-report.png) | ![OWASP review tab](docs/screenshots/owasp-review.png) |

---

## Features

**Three audit modes**
- **GitHub repository:** downloads the default branch as a ZIP and inventories every file. Python files get syntax and AST rules, while JavaScript, templates, configuration, CI workflows, Dockerfiles and dependency files get pattern checks.
- **Live website:** makes one passive GET request and checks TLS, security headers, cookie attributes, mixed content, third-party scripts, subresource integrity (SRI) and exposed secrets.
- **Combined:** runs both and keeps the source and website results separate.

**What it detects** (examples from the 82 rules)
- **Injection:** SQL injection, command injection, code injection, server-side template injection (SSTI), NoSQL injection, path traversal.
- **Request flaws:** server-side request forgery (SSRF), open redirect, cross-site scripting (XSS).
- **Data handling:** insecure deserialization, mass assignment, insecure direct object references (IDOR), missing authorization, missing CSRF protection.
- **Secrets and crypto:** hardcoded secrets, leaked credentials, weak hashes, insecure randomness, disabled TLS verification, unverified JWTs.
- **Privacy:** personal data in logs, public email addresses, tracking scripts.
- **CI and containers:** script injection in GitHub Actions, unpinned actions, privileged or root containers, piping `curl` to a shell.
- **AI apps:** LLM prompt injection, executing LLM output.
- **Website settings:** missing Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options or Referrer-Policy headers, insecure cookies, clickjacking.
- **Code quality:** bare `except`, mutable default arguments, debug mode, unvalidated numeric input.

**Analysis and reporting**
- Each finding gets its severity, confidence, CWE, OWASP Top 10 (2025) category, evidence, recommendation, business impact and future risk.
- **Future Threats:** an attack forecast with likelihood, a timeline (0–30 days, 1–3 months, 3–12 months), and a "prevent first" plan that shows how much risk each fix removes.
- **OWASP Review:** findings grouped by category, with a manual status and an evidence reference you can record for each one.
- **File inventory:** every file with the checks it received. Files that couldn't be fully reviewed are marked *Limited*, with the reason.
- **Honest coverage:** each category reports *Off*, *No applicable input*, *No matches* or *Incomplete*. An audit is never presented as more complete than it was.
- **Reports** download as Markdown, PDF or text.

---

## Quick start

### Option A: Windows app

1. Build it with `powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1`. This produces `release\CodeShield.exe`.
2. Copy `CodeShield.exe` into a folder of its own and double-click it.
3. The app starts a local server on `127.0.0.1` (port 5000, or a free port if that's taken) and opens the dashboard in your browser. Close the console window to stop it.

On first launch the app writes a `.env` settings file beside the exe, or in `%APPDATA%\CodeShield` if that folder is read-only. Settings and keys are never bundled into the exe.

> **Before rebuilding**, save any settings and reports kept in `release\`. The build script deletes and recreates that folder.

### Option B: Run from source

Requirements: Python 3.11 or later, and Node 24 (only to rebuild the UI). Run these from the project root:

```powershell
py -3.11 -m venv backend/.venv
& ./backend/.venv/Scripts/python.exe -m pip install -r backend/requirements.txt
if (-not (Test-Path backend/.env)) { Copy-Item backend/.env.example backend/.env }

# Build the UI (needed once, and after any UI change)
Set-Location frontend; npm.cmd ci; npm.cmd run build; Set-Location ..

# Start the app
$env:FLASK_PORT = "5001"
& ./backend/.venv/Scripts/python.exe backend/app.py
```

Then open http://127.0.0.1:5001.

**For UI development**, run Flask on its default port 5000, and run `npm run dev` in `frontend` in a second terminal. Vite serves http://localhost:5173 and forwards `/api` to Flask.

### Option C: Docker

With Docker Desktop running Linux containers, run `docker compose up --build`, then open http://127.0.0.1:5002. Stop it with `docker compose down`.

The container has a read-only filesystem and doesn't run as root. Compose reads `backend/.env` at runtime, and the image never includes it. The container hosts the app only and never runs scanned projects.

---

## Try the demos

The **Credential-free demos** bar on New Audit needs no key and no network.

| Demo | What it shows |
|---|---|
| **Python before fixes** | Checks `demo_project/app.py` live and finds 4 issues: personal data in logs, debug mode, a shared default list and an ignored exception. |
| **Python after fixes** | The same checks on `demo_project/corrected.py`, with 0 matches. |
| **Website before fixes** | A saved HTTPS test result with 7 findings: four security headers and three cookie attributes are missing. |
| **Website after fixes** | The same page with those headers and cookie attributes added. |

The website results come from `backend/tests/test_sample_site.py`. The test runs a temporary HTTPS server with its own trusted test certificate.

You can link to a saved result directly, for example `?demo=before`, `?demo=before&view=owasp` or `?demo=after&view=threats`.

---

## Audit your own target

> Only scan repositories and websites you own or are authorized to test. CodeShield asks you to confirm this before each audit.

Choose which targets are allowed in the settings file. That is `backend/.env` when running from source, or the `.env` beside the exe. The dashboard shows the file's exact path under **Allowed targets**. Restart the app after editing it.

```dotenv
# "*" allows any public target. Other names appear as quick picks. Blank allows nothing.
ALLOWED_REPOS=*,your-org/your-public-project
ALLOWED_HOSTS=*,your-site.example
```

Enter a GitHub URL or a website address (`https://` is added if it's missing), tick the authorization box, choose categories and click **Start Security Audit**.

**Limits**
| Target | Limits |
|---|---|
| Repository | 5 MB compressed, 5,000 files, 10 MB expanded, and 100 KB per file for source review. Larger files get format or integrity checks only. |
| Website | Port 443 with trusted TLS and a public IPv4 address. One GET of up to 512,000 bytes per hop, and up to three redirects, each checked again. No crawling and no JavaScript execution. |

---

## AI agents (optional)

**Without a key** (the default), CodeShield uses its predefined rules and analysis: static rules, dependency checks, website checks, threat scenarios and the attack forecast. The report states this, and a missing key doesn't make an audit "incomplete".

**With a key**, tick **Multi-agent review for this audit** on New Audit. Six specialist agents then review the findings in parallel. Each agent follows its own skill file in [`backend/agent_skills/`](backend/agent_skills):

| Agent | Reviews |
|---|---|
| Test planning | Proposes an offline check and its expected result for each finding |
| Functional review | Logic and reliability findings |
| Security review (code) | Security findings from source code |
| Website review | Findings from the website check |
| Privacy review | Personal-data findings |
| Threat assessment | Threat scenarios and their likelihood |

Add one of these to the settings file:

```dotenv
ANTHROPIC_API_KEY=            # Claude; ANTHROPIC_MODEL defaults to claude-sonnet-5-5
ANTHROPIC_MODEL=claude-sonnet-5-5
OPENAI_API_KEY=               # or OpenAI: set both of these
OPENAI_MODEL=
AI_PROVIDER=                  # anthropic | openai, if both keys are set (Anthropic is used first)
```

For the lowest cost, use `ANTHROPIC_MODEL=claude-haiku-5-5`.

**What the agents receive:** only each finding's ID, rule name, category, severity and confidence. They never receive code, file paths, URLs, page content or secrets. Each answer is checked: it must cover every ID it was sent, and an unknown ID is rejected.

**Batching:** batches hold up to 8 findings, and each batch is one model call. Up to 4 calls run at once within a 40-second budget, and the first 32 findings by severity are reviewed. If AI fails, the local findings stay, and the report shows the review as partial.

**What the agents don't do:** they don't run tests, contact the target or create new findings. Only the local checks count as evidence.

AI consent covers one audit only. Changing the target, mode, categories or model clears it.

**Testing the agents without a key:**
1. `backend\tests\agent_harness.py dump <owner/repo | https://site | demo> <dir>` records the exact request each agent would receive.
2. Separate model sessions answer those requests.
3. `collect <dir> <name>` validates the answers with the app's own checks and saves them as `backend/tests/fixtures/agent_review_<name>.json`.
4. `test_agent_replay.py` replays them through the real Anthropic SDK path, offline.

The saved fixtures cover two public repositories and two websites.

---

## Safety and privacy

- **Read-only:** submitted code is never executed, and nothing is sent to the target except one passive GET.
- **Network protections:** private, loopback, link-local and cloud-metadata addresses are always blocked, on every request and every redirect. URLs that contain credentials and compressed HTTP responses are rejected. No cookies or credentials are sent.
- **No secret values in output:** detected secrets are redacted, and query strings are never stored or shown in reports. Restricted paths (for example `.env` or `credentials`) are masked and excluded from source review.
- **Keys stay local:** the dashboard shows which settings are missing but never displays a key. AI SDK tracing is off, and response storage is disabled.
- **Local server:** a single-user development server bound to `127.0.0.1`. Reports are kept in memory only, up to 40 scans, so download any you need before you stop the app.

Reports can include repository paths and approved URLs, so check them before sharing. CodeShield is an aid to review, not a penetration test or a compliance certificate.

---

## How it works

```
Browser (React + Vite)
   │  /api
   ▼
Flask API (backend/app.py) ── job queue: 2 workers, up to 6 pending jobs
   │
   ├─ scanners/github_scanner.py   ZIP download, inventory, integrity, restricted-path masking
   ├─ scanners/website_scanner.py  one GET, redirects checked by url_validator.py
   ├─ sast_python.py / sast_text.py / deps.py / scanners/secrets.py   detection rules
   ├─ review.py / risk_context.py / catalog.py   severity, CWE, OWASP mapping, threat scenarios
   ├─ orchestrator.py              optional AI agents (Anthropic or OpenAI), labels only
   └─ report.py                    Markdown report
```

---

## API

| Method and path | Purpose |
|---|---|
| `GET /api/health` | Status, allowed targets, AI configuration (whether a key is present, never the key itself) |
| `POST /api/scan` | Start an audit. Body: `mode` (`github`, `website` or `combined`), `github_url`, `website_url`, `authorized: true`, optional `categories`, `ai_consent`, `multi_agent` |
| `GET /api/scan/{id}` | Poll until `completed` or `failed`, then check `incomplete`, `warnings` and `errors`. Findings, summary and threats are under this path. |
| `GET /api/report/{id}` | Download the Markdown report |
| `POST /api/demo` | `{}` or `{"sample":"after"}` runs a sample. `{"sample":"before","ai_consent":true}` adds AI advice. |
| `POST /api/fix` | The recommendation for a `scan_id` and `finding_id` |
| `POST /api/page-check` | With `PUBLIC_PAGE_DEMO=1`, an extra accessibility and page-quality review of a listed public page. Requires `authorized: true`. |

---

## Tests

```powershell
Set-Location backend;  & ./.venv/Scripts/python.exe -m pytest -q   # 182 passed, 2 expected failures
Set-Location ../frontend; npm.cmd test                              # 27 passed
```

The tests use synthetic archives, a loopback TLS server, the bundled samples, simulated SDK responses, replayed agent answers and React rendering. They make no external requests.

To regenerate the saved website results, set `SAVE_SAMPLE_REPORTS=1` and run `test_sample_site.py`, then rebuild the UI.

---

## Project layout

```
backend/            Flask API, scanners, rules, AI orchestrator, tests
  agent_skills/     one skill file per AI agent
  scanners/         GitHub, website, URL validation, secrets, format checks
  tests/            pytest suite and replayed agent fixtures
frontend/           React dashboard (Vite)
demo_project/       Python sample before (app.py) and after (corrected.py) fixes
evidence/           saved results of the sample runs
packaging/          Windows exe build script
docs/screenshots/   images used in this README
```

---

## Troubleshooting

- **"API connected" but GitHub downloads fail:** the indicator only checks the local API. Windows error **10013** means outbound HTTPS was blocked, so allow `codeload.github.com` in your firewall or proxy policy. A longer timeout or a different AI key won't fix it.
- **Audit marked Incomplete:** open **File inventory**, then **Limited**, to see which files were skipped and why. Restricted or oversized files and blocked redirects all count as incomplete coverage.
- **No AI advice:** the key or model is missing (the dashboard names which), or the AI opt-in wasn't ticked for this audit.
