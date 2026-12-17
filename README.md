# CodeShield AI

**Before rebuilding the Windows app**, save any local settings and reports outside `release\`. The packaging script deletes and recreates that folder. Run the EXE from its own installation folder so a later build cannot remove your settings.

A local Flask and React workspace, also packaged as a Windows app, for reviewing public repositories and individual HTTPS responses. This workspace includes the React build, two Python samples and two measured website test reports.

**Author:** Sabarinathan ([@dsabarinathan](https://github.com/dsabarinathan))

## Run on Windows

For a new checkout, use Python 3.11 or later. Run these commands from the project root. Skip this step if the environment is already installed.

```powershell
py -3.11 -m venv backend/.venv
& ./backend/.venv/Scripts/python.exe -m pip install -r backend/requirements.txt
if (-not (Test-Path backend/.env)) { Copy-Item backend/.env.example backend/.env }
```

If frontend/dist is absent or you edited the UI, build it first with Node 24.

```powershell
Set-Location frontend
npm.cmd ci
npm.cmd run build
Set-Location ..
```

To start the application on this PC with the existing environment, run the following from the project root.

```powershell
$env:FLASK_PORT = "5001"
& ./backend/.venv/Scripts/python.exe backend/app.py
```

Open [CodeShield AI](http://127.0.0.1:5001). For development use Flask on its default port 5000 and run `npm run dev` inside frontend in another terminal. Vite serves [localhost:5173](http://localhost:5173) and forwards /api to Flask on 5000.

## Try the sample

Choose **Python before fixes**. The server parses `demo_project/app.py` on each run. The sample has four review items spanning a mutable default, personal logging, debug configuration and ignored exceptions. Expand a finding to see the sample line, classification and remediation. Use Future Threats for linked scenarios and Download Markdown for the actual report. Return to New Audit and choose **Python after fixes** to run the same checks on `demo_project/corrected.py`. The corrected sample has zero matches under the current rules. Both samples run offline.

**HTTPS test reports** on New Audit downloads the two saved results of tests/test_sample_site.py. A temporary HTTPS server returns the same page twice. The second response adds Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options and Referrer-Policy and sets Secure, HttpOnly and SameSite on one cookie. Both runs verify the temporary certificate against a test trust store. The test redirects only its own test process to loopback and leaves normal URL protections intact. Zero findings means the active rules did not flag the response.

## Review an authorized target

Target access is set in the settings file (backend/.env from source, or the `.env` beside CodeShield.exe). The dashboard shows its exact path under **Allowed targets**. Restart after editing. Only scan assets you own or are authorized to test.

```dotenv
# "*" = any public target. Other names are quick picks. Blank allows nothing.
ALLOWED_REPOS=*,your-org/your-public-project
ALLOWED_HOSTS=*,your-site.example
# Optional AI agents. Leave all keys empty to use the predefined rules and analysis only.
ANTHROPIC_API_KEY=
ANTHROPIC_MODEL=claude-sonnet-5-5
OPENAI_API_KEY=
OPENAI_MODEL=
AI_PROVIDER=
```

The shipped defaults use `*`, so any public GitHub repository or HTTPS website can be entered. Remove `*` and list bare names to restrict scans, or leave a list blank to disable that target type. Private, loopback, link-local and cloud-metadata addresses are always blocked, for every request and every redirect hop. Enter a GitHub or website address in the form (`https://` is added if missing) and confirm authorization. Trusted TLS on port 443 and a public IPv4 address are required. Up to three redirects are followed; each destination must pass the same checks. Query strings are sent with the request but are never stored or shown in scans and reports. Credential-bearing URLs and compressed HTTP responses are rejected. No cookies or credentials are sent. The website check makes one GET of up to 512,000 bytes per hop and evaluates the final response only. It does not crawl or execute JavaScript.

Repository ingestion inventories the default branch ZIP. Limits are 5 MB compressed, 5,000 files and 10 MB expanded. Within budget, readable entries receive ZIP integrity checks. Restricted paths are masked and excluded from source review. The default source limit is 100 KB per file. Larger files may receive format or integrity checks only. No submitted code runs. Combined reports keep source and website observations separate. A redirect that cannot be followed safely produces an incomplete result with its status code.

## Windows app (CodeShield.exe)

Build with `powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1`. The script builds the dashboard, packages `release\CodeShield.exe` and adds `settings.example.env`. Copy the exe to its own folder and double-click it: it starts the local server on 127.0.0.1 (port 5000, or a free port) and opens the dashboard. On first launch it writes a `.env` beside the exe, or in `%APPDATA%\CodeShield` when that folder is read-only. Settings and keys are never bundled into the exe or the release folder. Close the console window to stop.

## File coverage

Open File inventory on Overview or Audit Report to search by path, check type or finding ID. Each reviewed file has a check label. Existing checks vary by file type and include Python syntax and rules, JS and template text patterns, selected configuration patterns and dependency declarations. Some languages only receive credential pattern checks. Offline dependency data is partial and may be stale. Verify the resolved version and current advisory independently. Format includes documentation and eligible lockfiles up to the configured format limit. Limited includes compiled caches, restricted entries and parser failures. Archive integrity alone gives no assurance about code behavior.

## Troubleshooting GitHub downloads

The dashboard connection indicator checks the local Flask API. It cannot confirm access to GitHub. Windows error 10013 means the server was denied permission to open a connection. Increasing the timeout or changing the AI key will not resolve that denial. Check the server environment’s approved outbound HTTPS policy for `codeload.github.com`. Keep certificate validation enabled.

If retrieval fails before any input is available, no local or AI review runs. A combined job can still report website observations, with repository coverage marked incomplete. Reports are held in memory by each server instance. Download any reports you need before stopping that instance.

## AI and privacy

**Without any key** CodeShield runs on its predefined rules and analysis: static code rules, dependency checks, website checks, threat scenarios and the attack forecast. The dashboard, the scan (`analysis_engine`, `ai_status: "local rules"`) and the report say so, and the audit is not marked incomplete for the missing key.

**Multi-agent review** uses low-cost models. Six specialist agents (test planning, functional, security, website, privacy, threat assessment) review batches of up to 8 finding labels in parallel (at most 4 at a time). Each agent follows its own skill file in `backend/agent_skills/`. GitHub findings go to the code specialists and website findings to the website specialist.
- **Anthropic:** set `ANTHROPIC_API_KEY`. The model defaults to `claude-sonnet-5-5`; set `ANTHROPIC_MODEL=claude-haiku-5-5` for the lowest cost. Answers come back through a forced tool call and are validated.
- **OpenAI:** set both `OPENAI_API_KEY` and `OPENAI_MODEL`. GPT-6 models run with low reasoning effort and `store=false`.
- **Both keys:** `AI_PROVIDER=anthropic|openai` chooses; Anthropic is used first otherwise.

The dashboard identifies missing settings without displaying the key.

**Testing without keys:** `backend\tests\agent_harness.py dump <owner/repo|https://site|demo> <dir>` records the exact request each agent receives. Separate model agents answer them, and `collect <dir> <name>` validates the answers with the app's own checks into `tests\fixtures\agent_review_<name>.json`. `test_agent_replay.py` replays those real answers through the Anthropic SDK path offline. The fixtures cover two public repositories and two websites, answered by Claude Sonnet sub-agents. A configured model still needs a successful request to establish access. Existing local settings take precedence over the example file.

The offline sample buttons never request AI. When both settings are present, **Send sample labels for AI advice** runs the original example with a separate opt-in. It sends the same limited metadata described below. Up to four calls may incur charges. For API clients, the equivalent request is `POST /api/demo` with `{"sample":"before","ai_consent":true}`. Consent requires an explicit sample name and a JSON boolean.

Reports distinguish disabled, unavailable, partial and completed advice. Each completed role must return exactly one valid response for every representative ID it received. An incomplete response is discarded for that role. Other successful roles and local findings remain available. Repository results omit raw snippets. Reports may contain paths, identifiers and URLs, so review exports before sharing.

The OWASP Review tab groups existing evidence under the [OWASP Top 10 for 2025](https://top10.owasp.org/2025/). These are associations only. Record a manual status and a non-sensitive evidence reference such as a ticket ID to include them in dashboard Markdown, PDF and text exports. The dashboard warns and excludes that review if the reference contains a URL with credentials, a query or a fragment, or a recognized credential assignment. This check cannot identify every secret. Notes stay in tab memory until refresh or a new scan. The direct API report and original saved files exclude this interactive appendix. Run `node --test tests/owasp.test.mjs` from frontend to verify mappings.

AI advice requires a fresh opt-in for each audit. Submitting a job or changing targets or mode clears both selections. Changing categories, model or AI availability clears the AI opt-in.

Set an AI key as described above. Select **Multi-agent review for this audit** on New Audit for a website, GitHub repository or combined audit. The corresponding `POST /api/scan` fields are `"ai_consent": true` and `"multi_agent": true`. Consent applies to one submission. Without consent the dashboard uses local checks only.

Each of the first 32 findings in severity order goes to a functional, security, website or privacy specialist and an independent test planner. Repeated matches retain their own finding IDs. When Future Threats is selected, the threat analyst also reviews scenario representatives within that limit. Expand a finding for its proposed offline check and expected result. These are suggestions. The agents do not execute tests or interact with the target.

The dashboard and reports show the number of findings with both reviews, plus assigned and reviewed counts for each role. Batches contain up to eight IDs. Each batch is one model call. Up to four calls run concurrently within a shared AI time budget of up to 40 seconds. Failed batches do not erase successful results. Findings beyond the cap receive local checks only and the report flags the partial review.

Only finding IDs, rule names, categories, severity and confidence are supplied. No raw code, comments, URL, path or website body is supplied. SDK tracing is disabled and response storage is set to false. The demo and older API clients using only `"ai_consent": true` retain the original representative review with up to four calls and no separate test planner.

AI reviews add advisory context to referenced findings and scenarios. Unrecognized IDs are rejected. Only the local checks establish evidence. AI cannot infer new source defects from labels. With no evidence no agent runs. Failure preserves local results and marks the audit incomplete. Threat likelihood is a qualitative heuristic unless labeled AI review. No patching, isolated verification or compliance certification is provided.

## Local API and checks

The dashboard, scan JSON, summary endpoint and Markdown export use the same category coverage. **Off** means the category was excluded. **No applicable input** means the completed inputs did not support that category. **Incomplete** marks limited coverage, including blocked redirects, failed retrieval or skipped source files. Successfully followed redirects are recorded as informational history. **No matches** applies only to the reviewed inputs. Category labels describe groups of checks and cannot establish that every individual vulnerability class was tested.

Use GET /api/health to see configured target names and key presence. POST /api/demo accepts `{}` for the original sample and `{"sample":"after"}` for the corrected one. POST /api/scan accepts `mode` (github, website or combined), `github_url`, `website_url`, `authorized: true`, optional `categories`, and optional `ai_consent` and `multi_agent`. With `PUBLIC_PAGE_DEMO=1`, POST /api/page-check runs an extra accessibility and page-quality review of a listed public page and requires `authorized: true`. Poll GET /api/scan/{id} until completed or failed. Check incomplete, warnings and errors even when the job completes. Findings, summary and threats are available under that path. GET /api/report/{id} downloads Markdown. POST /api/fix returns the recommendation for scan_id and finding_id. POST /api/verify returns 501.

Two workers accept up to six outstanding jobs. Up to 40 scans stay in memory until eviction or shutdown. Refreshing the dashboard clears its current selection. Keep this single-user development server bound to loopback. Reports may include approved URLs and repository paths.

```powershell
Set-Location backend
& ./.venv/Scripts/python.exe -m pytest -q
Set-Location ../frontend
npm.cmd test
Set-Location ..
```

The suite uses synthetic archives, a loopback TLS server, bundled samples, simulated SDK responses and React rendering tests. It makes no external requests. To regenerate website evidence set SAVE_SAMPLE_REPORTS=1 when running the HTTPS test. It writes to evidence and frontend/public. Rebuild the frontend afterward.

## Optional Docker fallback

With Docker Desktop running Linux containers and a recent Compose plugin, run `docker compose up --build` from the project root. Open [127.0.0.1:5002](http://127.0.0.1:5002). The build excludes .env and local environments. Compose optionally reads backend/.env at runtime. The container uses a read-only filesystem and runs without root privileges. Stop it with `docker compose down`. This container hosts the application only. It does not run submitted projects.
