// Attack forecast: predicts which attacks the current findings make likely, how soon,
// and which fixes remove the most predicted risk. Heuristic and rule-based: it estimates
// exposure from findings only and is not evidence that an attack has happened.

const SEVERITY = { critical: 1, high: 0.8, medium: 0.55, low: 0.3, informational: 0.15 };
const CONFIDENCE = { high: 1, medium: 0.8, low: 0.6 };
const IMPACT = { critical: 4, high: 3, medium: 2, low: 1 };

// primary: findings that open the attack. boost: findings that make it easier or worse.
export const ATTACKS = [
  {
    id: "rce", name: "Server takeover through remote code execution", impact: "critical",
    technique: "MITRE ATT&CK T1190 Exploit Public-Facing Application, T1059 Command and Scripting Interpreter",
    primary: ["command_injection", "shell_dynamic", "code_injection", "dynamic_eval", "ssti",
      "insecure_deserialization", "unsafe_deserializer", "llm_output_execution"],
    boost: ["debug_mode", "container_root", "container_privileged", "bind_all_interfaces"],
    path: "Attacker sends crafted input → input reaches a shell, eval or deserializer → attacker runs code on the server.",
    prevent: ["Never pass request data to shell, eval or deserializers", "Use argument lists instead of shell=True",
      "Use yaml.safe_load and JSON instead of pickle", "Run the app as a non-root user"],
    monitor: "Unexpected child processes, outbound connections from the app server, new files in the web root.",
  },
  {
    id: "db_breach", name: "Database breach through injection", impact: "critical",
    technique: "MITRE ATT&CK T1190 Exploit Public-Facing Application, T1213 Data from Information Repositories",
    primary: ["sql_injection", "sql_dynamic", "nosql_injection"],
    boost: ["weak_hash", "stack_trace_exposure", "error_detail_exposure", "debug_mode"],
    path: "Attacker injects query syntax → dumps tables → cracks weakly hashed passwords offline.",
    prevent: ["Use parameterized queries or an ORM everywhere", "Hash passwords with bcrypt, scrypt or Argon2",
      "Return generic error messages"],
    monitor: "Database errors in logs, unusually large result sets, quotes or UNION keywords in parameters.",
  },
  {
    id: "cloud_creds", name: "Cloud credential theft through SSRF", impact: "critical",
    technique: "MITRE ATT&CK T1552.005 Cloud Instance Metadata API",
    primary: ["ssrf"],
    boost: ["hardcoded_secret", "leaked_credential", "bind_all_interfaces", "tls_verify_disabled"],
    path: "Attacker supplies an internal URL → server fetches the cloud metadata service → attacker gets cloud keys.",
    prevent: ["Allowlist outbound hosts and resolve and check addresses before connecting",
      "Block link-local and private ranges", "Require IMDSv2 or the equivalent on the cloud host"],
    monitor: "Outbound requests to 169.254.169.254, private ranges or unexpected hosts.",
  },
  {
    id: "secret_abuse", name: "Impersonation with leaked secrets and forged sessions", impact: "critical",
    technique: "MITRE ATT&CK T1552.001 Credentials In Files, T1606 Forge Web Credentials, T1078 Valid Accounts",
    primary: ["hardcoded_secret", "leaked_credential", "committed_env_file", "page_secret", "jwt_unverified"],
    boost: ["weak_hash", "insecure_random"],
    path: "Attacker reads a key from the repository or page → signs session cookies or JWTs, or calls paid APIs as you.",
    prevent: ["Revoke and rotate every exposed key now", "Load secrets from the environment or a vault",
      "Verify JWT signatures and pin algorithms", "Add secret scanning to CI"],
    monitor: "Use of rotated keys, sessions without a matching login, API billing spikes.",
  },
  {
    id: "session_hijack", name: "Account takeover through XSS and session hijacking", impact: "high",
    technique: "MITRE ATT&CK T1539 Steal Web Session Cookie, T1185 Browser Session Hijacking",
    primary: ["reflected_xss", "dom_xss", "template_unescaped", "token_in_localstorage", "postmessage_wildcard"],
    boost: ["cookies_without_httponly", "absent_content-security-policy", "weak_csp", "cookies_without_samesite"],
    path: "Victim opens a crafted link → injected script runs → script reads tokens or acts as the victim.",
    prevent: ["Escape output by context and avoid innerHTML and |safe", "Set HttpOnly, Secure and SameSite on cookies",
      "Deploy a strict Content-Security-Policy", "Keep tokens out of localStorage"],
    monitor: "CSP violation reports, sessions used from two locations, script tags in parameters.",
  },
  {
    id: "web_session", name: "Session theft through weak cookie and transport settings", impact: "high",
    technique: "MITRE ATT&CK T1539 Steal Web Session Cookie",
    primary: ["cookies_without_secure", "cookies_without_httponly", "cookies_without_samesite",
      "absent_strict-transport-security", "weak_hsts", "insecure_transport"],
    boost: ["reflected_xss", "dom_xss", "absent_content-security-policy", "mixed_content"],
    path: "Victim uses public Wi-Fi or a page runs injected script → session cookie is read or sent cross-site → attacker reuses the session.",
    prevent: ["Set Secure, HttpOnly and SameSite=Lax or Strict on session cookies",
      "Send Strict-Transport-Security with a max-age of at least one year", "Redirect all HTTP to HTTPS"],
    monitor: "The same session used from two IPs, cookies sent on cross-site requests.",
  },
  {
    id: "client_injection", name: "Malicious script injection in the browser", impact: "medium",
    technique: "MITRE ATT&CK T1189 Drive-by Compromise",
    primary: ["absent_content-security-policy", "weak_csp", "absent_x-content-type-options"],
    boost: ["missing_sri", "third_party_scripts", "reflected_xss", "dom_xss", "template_unescaped"],
    path: "A third-party script or injected markup is changed → nothing restricts what runs → visitors get skimmers or fake forms.",
    prevent: ["Deploy a Content-Security-Policy without unsafe-inline", "Send X-Content-Type-Options: nosniff",
      "Add integrity attributes to external scripts"],
    monitor: "CSP violation reports, unexpected script domains on checkout or login pages.",
  },
  {
    id: "access_control", name: "Mass data exposure through broken access control", impact: "high",
    technique: "MITRE ATT&CK T1190 Exploit Public-Facing Application, T1213 Data from Information Repositories",
    primary: ["missing_authorization", "idor", "mass_assignment", "cors_wildcard", "cors_wildcard_response",
      "csrf_missing", "form_without_csrf"],
    boost: ["no_login_rate_limit", "sensitive_data_exposure"],
    path: "Attacker changes an ID or calls an admin route → reads or edits other users' records in bulk.",
    prevent: ["Check ownership on every object lookup", "Require role checks on admin routes",
      "Allowlist writable fields", "Add CSRF tokens to state-changing forms"],
    monitor: "One account reading many sequential IDs, admin routes called by non-admin sessions.",
  },
  {
    id: "credential_attack", name: "Credential stuffing and password cracking", impact: "high",
    technique: "MITRE ATT&CK T1110 Brute Force",
    primary: ["no_login_rate_limit", "weak_hash", "insecure_random"],
    boost: ["sql_injection", "absent_strict-transport-security", "weak_hsts"],
    path: "Attacker replays breached passwords at scale → no rate limit stops them → fast hashes crack offline after any leak.",
    prevent: ["Rate limit and lock out login attempts", "Use bcrypt, scrypt or Argon2", "Use the secrets module for tokens",
      "Offer MFA"],
    monitor: "Many failed logins per IP or account, logins from new countries.",
  },
  {
    id: "known_cve", name: "Automated exploitation of known dependency CVEs", impact: "high", emerging: true,
    technique: "MITRE ATT&CK T1190 Exploit Public-Facing Application",
    primary: ["vulnerable_dependency"],
    boost: ["floating_dependency", "version_disclosure"],
    path: "A CVE is published → scanners and AI-assisted tooling find versions in use → exploit runs within days.",
    prevent: ["Upgrade to the fixed versions listed", "Commit lockfiles and enable automated dependency updates",
      "Hide framework versions in headers"],
    monitor: "New advisories for your dependencies, scanning traffic for known exploit paths.",
  },
  {
    id: "supply_chain", name: "Supply-chain and CI pipeline compromise", impact: "critical", emerging: true,
    technique: "MITRE ATT&CK T1195 Supply Chain Compromise",
    primary: ["ci_script_injection", "ci_pull_request_target", "ci_unpinned_action", "curl_pipe_shell",
      "missing_sri", "third_party_scripts"],
    boost: ["floating_dependency", "committed_env_file"],
    path: "Attacker poisons an issue title, action tag or CDN script → your build or page runs their code with your secrets.",
    prevent: ["Pin actions to commit SHAs", "Pass event data through env vars, not ${{ }} in run:",
      "Avoid pull_request_target with checkout", "Add integrity attributes to external scripts"],
    monitor: "Workflow runs from forks, changes to pinned hashes, new outbound domains in builds.",
  },
  {
    id: "llm_abuse", name: "Prompt injection against AI features", impact: "high", emerging: true,
    technique: "OWASP Top 10 for LLM Applications: LLM01 Prompt Injection",
    primary: ["llm_prompt_injection", "llm_output_execution"],
    boost: ["sensitive_data_exposure", "hardcoded_secret"],
    path: "Attacker hides instructions in user or document text → model leaks data or triggers tools and code.",
    prevent: ["Keep user text out of system prompts", "Never execute model output", "Give tools least privilege",
      "Filter and validate model output"],
    monitor: "Prompts containing instruction-like phrases, unusual tool calls, output containing secrets.",
  },
  {
    id: "file_attack", name: "File theft and web-shell upload", impact: "high",
    technique: "MITRE ATT&CK T1190 Exploit Public-Facing Application, T1505.003 Web Shell",
    primary: ["path_traversal", "unrestricted_upload", "xxe", "temp_file_race"],
    boost: ["container_root", "debug_mode"],
    path: "Attacker requests ../ paths or uploads a script → reads config and keys, or plants a web shell.",
    prevent: ["Resolve paths and check they stay in the base folder", "Use secure_filename and an extension allowlist",
      "Disable XML external entities"],
    monitor: "../ in parameters, new executable files in upload folders.",
  },
  {
    id: "phishing", name: "Phishing and clickjacking using your domain", impact: "medium",
    technique: "MITRE ATT&CK T1566.002 Spearphishing Link",
    primary: ["open_redirect", "clickjacking", "reverse_tabnabbing", "insecure_form_action"],
    boost: ["absent_content-security-policy", "absent_strict-transport-security"],
    path: "Attacker sends a link on your trusted domain → victim is redirected or framed into a fake login.",
    prevent: ["Allowlist redirect targets", "Send frame-ancestors or X-Frame-Options", "Add rel=noopener to external links"],
    monitor: "Redirect parameters pointing off-site, your pages framed by unknown origins.",
  },
  {
    id: "container_escape", name: "Container escape to the host", impact: "high",
    technique: "MITRE ATT&CK T1611 Escape to Host",
    primary: ["container_privileged", "container_root"],
    boost: ["command_injection", "code_injection", "bind_all_interfaces"],
    path: "Attacker gets code execution in the container → privileged or root settings let them reach the host.",
    prevent: ["Add a non-root USER", "Remove privileged mode and extra capabilities", "Use read-only file systems"],
    monitor: "Processes mounting host paths, capability changes, container restarts.",
  },
  {
    id: "dos", name: "Service outage through denial of service", impact: "medium",
    technique: "MITRE ATT&CK T1499 Endpoint Denial of Service",
    primary: ["regex_dos", "unvalidated_number", "zero_divisor"],
    boost: ["no_login_rate_limit", "debug_mode"],
    path: "Attacker sends crafted strings or numbers → CPU spikes or crashes take the service down.",
    prevent: ["Rewrite nested-quantifier regexes", "Validate numeric ranges", "Add request rate limits and timeouts"],
    monitor: "Slow requests, CPU saturation, repeated 500 errors from one client.",
  },
  {
    id: "privacy_leak", name: "Personal data leak and regulatory exposure", impact: "medium",
    technique: "Privacy: data minimization failures (GDPR Art. 5, APPI)",
    primary: ["personal_log", "sensitive_data_exposure", "stack_trace_exposure", "public_emails", "tracking_scripts",
      "mixed_content", "absent_referrer-policy"],
    boost: ["cookies_without_secure", "insecure_transport"],
    path: "Personal data lands in logs, errors or third-party scripts → a leak triggers breach notification duties.",
    prevent: ["Mask personal data before logging", "Return generic errors", "Serve everything over HTTPS",
      "Review third-party trackers"],
    monitor: "Personal data patterns in logs, new third-party domains on pages.",
  },
];

const score = (f) => (SEVERITY[f.severity] ?? 0.3) * (CONFIDENCE[f.confidence] ?? 0.8);

function evaluate(attack, findings) {
  const hits = findings.filter((f) => attack.primary.includes(f.rule));
  if (!hits.length) return null;
  const boosters = findings.filter((f) => attack.boost.includes(f.rule));
  const boostRules = [...new Set(boosters.map((f) => f.rule))];
  const observed = hits.some((f) => f.source === "website");
  let value = Math.max(...hits.map(score));
  value += Math.min(0.15, 0.03 * (hits.length - 1));
  value += Math.min(0.2, 0.08 * boostRules.length);
  if (observed) value += 0.1;
  const likelihood = Math.max(5, Math.min(95, Math.round(value * 100)));
  const window = likelihood >= 75 ? "now" : likelihood >= 50 ? "soon" : "later";
  return {
    ...attack, likelihood, window, observed, hits, boosters, boostRules,
    risk: likelihood * IMPACT[attack.impact],
  };
}

export function forecast(findings = []) {
  return ATTACKS.map((a) => evaluate(a, findings)).filter(Boolean)
    .sort((a, b) => b.risk - a.risk || b.likelihood - a.likelihood);
}

export const WINDOWS = {
  now: { label: "0–30 days", hint: "Likely already being probed" },
  soon: { label: "1–3 months", hint: "Expected as scanners find it" },
  later: { label: "3–12 months", hint: "Needs extra conditions" },
};

// Which rule, if fixed everywhere, removes the most predicted risk.
export function preventionPlan(findings = [], limit = 6) {
  const base = forecast(findings);
  const total = base.reduce((sum, p) => sum + p.risk, 0);
  if (!total) return [];
  const rules = [...new Set(base.flatMap((p) => [...p.hits, ...p.boosters].map((f) => f.rule)))];
  return rules.map((rule) => {
    const remaining = forecast(findings.filter((f) => f.rule !== rule)).reduce((s, p) => s + p.risk, 0);
    const sample = findings.find((f) => f.rule === rule);
    return {
      rule, title: sample?.title || rule, count: findings.filter((f) => f.rule === rule).length,
      reduction: Math.round(((total - remaining) / total) * 100),
      blocks: base.filter((p) => p.hits.some((f) => f.rule === rule)).map((p) => p.name),
    };
  }).filter((r) => r.reduction > 0).sort((a, b) => b.reduction - a.reduction).slice(0, limit);
}

// Heuristic exposure index 0–100 from severity and confidence. Not a security score.
export function riskIndex(findings = []) {
  const weight = { critical: 10, high: 6, medium: 3, low: 1, informational: 0 };
  const sum = findings.reduce((s, f) => s + (weight[f.severity] ?? 1) * (CONFIDENCE[f.confidence] ?? 0.8), 0);
  const value = Math.round(100 * (1 - Math.exp(-sum / 40)));
  const grade = value >= 80 ? "Critical" : value >= 60 ? "High" : value >= 35 ? "Elevated" : value >= 10 ? "Guarded" : "Low";
  return { value, grade };
}
