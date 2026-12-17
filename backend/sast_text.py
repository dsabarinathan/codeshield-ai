"""Line-oriented rules for JavaScript/TypeScript, templates and infrastructure files.

These are pattern checks, not data-flow proofs, so confidence is set accordingly."""
import re
from pathlib import PurePosixPath

JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
TEMPLATE_EXT = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".hbs", ".handlebars", ".ejs", ".njk", ".twig",
                ".vue", ".svelte", ".erb", ".php", ".jsp", ".cshtml")
USER_INPUT = r"(?:req|request|ctx\.request)\.(?:query|body|params|cookies|headers)"

JS_RULES = [
    ("code_injection", re.compile(rf"\b(?:eval|Function)\s*\([^)]*{USER_INPUT}"), "eval/Function runs request input.", {}),
    ("dynamic_eval", re.compile(r"(?<![.\w])eval\s*\(\s*(?!['\"`][^'\"`]*['\"`]\s*\))"), "eval() runs a non-constant value.", {}),
    ("dynamic_eval", re.compile(r"\bnew\s+Function\s*\("), "new Function() compiles code from a string.", {}),
    ("dynamic_eval", re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]"), "setTimeout/setInterval is given code as a string.", {}),
    ("dom_xss", re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)"), "Markup is assigned to innerHTML/outerHTML.", {}),
    ("dom_xss", re.compile(r"\bdocument\.write(?:ln)?\s*\("), "document.write() writes markup.", {}),
    ("dom_xss", re.compile(r"\.insertAdjacentHTML\s*\("), "insertAdjacentHTML() inserts markup.", {}),
    ("dom_xss", re.compile(r"dangerouslySetInnerHTML"), "dangerouslySetInnerHTML renders raw markup.", {}),
    ("dom_xss", re.compile(r"\$\([^)]*\)\.(?:html|append|prepend)\(\s*(?!['\"`])[^)]"), "jQuery inserts non-literal markup.",
     dict(confidence="low")),
    ("reflected_xss", re.compile(rf"\bres\.(?:send|write|end)\s*\([^)]*{USER_INPUT}"), "Request input is written into the response.", {}),
    ("command_injection", re.compile(rf"\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\([^)]*{USER_INPUT}"),
     "A child process command includes request input.", {}),
    ("shell_dynamic", re.compile(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"),
     "A shell command is built with string interpolation.", {}),
    ("sql_injection", re.compile(rf"\.(?:query|execute|raw|run|all|get)\s*\(\s*(?:`[^`]*\$\{{[^}}]*{USER_INPUT}|['\"][^'\"]*['\"]\s*\+\s*{USER_INPUT})"),
     "SQL is built from request input.", {}),
    ("sql_dynamic", re.compile(r"(?i)\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*\b(?:select|insert|update|delete)\b[^`]*\$\{|['\"][^'\"]*\b(?:select|insert|update|delete)\b[^'\"]*['\"]\s*\+)"),
     "SQL is built with string interpolation.", {}),
    ("nosql_injection", re.compile(rf"\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|where)\s*\(\s*{USER_INPUT}"),
     "A query object is taken directly from the request.", {}),
    ("open_redirect", re.compile(rf"\bres\.redirect\s*\([^)]*{USER_INPUT}"), "res.redirect() uses request input.", {}),
    ("open_redirect", re.compile(r"(?:window\.)?location(?:\.href)?\s*=\s*[^;]*(?:location\.(?:hash|search)|URLSearchParams|searchParams\.get)"),
     "Navigation target is read from the URL.", dict(confidence="medium")),
    ("path_traversal", re.compile(rf"\b(?:sendFile|readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|download)\s*\([^)]*{USER_INPUT}"),
     "A file path includes request input.", {}),
    ("ssrf", re.compile(rf"\b(?:fetch|axios(?:\.\w+)?|got|request|needle|superagent\.\w+|http\.get|https\.get)\s*\(\s*{USER_INPUT}"),
     "A server-side request uses a URL from the request.", {}),
    ("insecure_random", re.compile(r"(?i)(token|secret|passw|otp|nonce|salt|session|reset|code|key)\w*\s*[:=][^;\n]*Math\.random\(\)"),
     "Math.random() generates a security-sensitive value.", {}),
    ("jwt_unverified", re.compile(r"(?i)algorithms\s*:\s*\[[^\]]*['\"]none['\"]|ignoreExpiration\s*:\s*true|\bjwt\.decode\s*\("),
     "JWT handling skips verification or allows 'none'.", dict(confidence="medium")),
    ("tls_verify_disabled", re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
     "TLS certificate verification is disabled.", {}),
    ("cors_wildcard", re.compile(r"""origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]\s*,\s*['"]\*|\bcors\(\s*\)"""),
     "CORS allows every origin.", {}),
    ("token_in_localstorage", re.compile(r"(?i)localStorage\.setItem\(\s*['\"`][^'\"`]*(token|jwt|auth|session|secret)"),
     "An auth token is stored in localStorage.", {}),
    ("postmessage_wildcard", re.compile(r"postMessage\([^;]*,\s*['\"]\*['\"]"), "postMessage targets '*'.", {}),
    ("insecure_transport", re.compile(r"""(?:fetch|axios(?:\.\w+)?|open)\s*\(\s*['"`]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)"""),
     "A request is made over plain HTTP.", {}),
    ("weak_hash", re.compile(r"createHash\(\s*['\"](?:md5|sha1)['\"]"), "crypto.createHash uses MD5 or SHA-1.", {}),
    ("personal_log", re.compile(r"(?i)console\.(?:log|info|debug|warn|error)\([^)]*\b(password|passwd|token|secret|ssn|credit_?card|card_?number)\b"),
     "A console call logs a credential or personal field.", {}),
    ("regex_dos", re.compile(r"new RegExp\(\s*" + USER_INPUT), "A regular expression is compiled from request input.", {}),
    ("llm_prompt_injection", re.compile(rf"(?:chat\.completions\.create|messages\.create|responses\.create|generateContent)\s*\([^)]*{USER_INPUT}"),
     "Request input is sent directly into an LLM prompt.", {}),
    ("hardcoded_secret", re.compile(r"""(?i)\b(?:password|passwd|secret|api_?key|apiKey|auth_?token|access_?token|client_?secret|private_?key)\w*\s*[:=]\s*['"`](?![^'"`]*(?:\$\{|process\.env|your|example|xxx|<))[^'"`\s]{6,}['"`]"""),
     "A credential is assigned a literal value.", {}),
]

TEMPLATE_RULES = [
    ("template_unescaped", re.compile(r"\{\{[^}]*\|\s*safe\b"), "Template output uses |safe.", {}),
    ("template_unescaped", re.compile(r"\{%-?\s*autoescape\s+(?:false|off)"), "Autoescaping is turned off.", {}),
    ("template_unescaped", re.compile(r"\{\{\{[^}]+\}\}\}|\{\{&"), "Handlebars/Mustache triple-stash renders raw HTML.", {}),
    ("template_unescaped", re.compile(r"<%-"), "EJS <%- renders unescaped output.", {}),
    ("template_unescaped", re.compile(r"\bv-html\s*="), "Vue v-html renders raw HTML.", {}),
    ("template_unescaped", re.compile(r"\{@html\s"), "Svelte {@html} renders raw HTML.", {}),
    ("template_unescaped", re.compile(r"\|\s*raw\b"), "Twig/Nunjucks |raw renders unescaped output.", {}),
    ("dom_xss", re.compile(r"<script[^>]*>[^<]*\{\{[^}]+\}\}"), "Template data is injected inside a script block.", dict(confidence="low")),
    ("insecure_transport", re.compile(r"""<(?:script|link|iframe|img)[^>]+(?:src|href)\s*=\s*['"]http://(?!localhost|127\.)""", re.I),
     "A resource is loaded over plain HTTP.", {}),
    ("insecure_form_action", re.compile(r"""<form[^>]+action\s*=\s*['"]http://""", re.I), "A form submits over plain HTTP.", {}),
]

SECRET_FILE = re.compile(r"(?i)(^|/)(\.env(\.[\w-]+)?|\.?credentials(\.json)?|secrets?\.(json|ya?ml|toml|ini)|"
                         r"id_rsa|id_dsa|id_ecdsa|id_ed25519|\.npmrc|\.pypirc|\.netrc|.+\.(pem|key|pfx|p12|jks|keystore|ppk))$")
EXAMPLE_FILE = re.compile(r"(?i)\.(example|sample|template|dist|defaults?)$|example|sample")


def _lines(text):
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 3000:
            line = line[:3000]
        yield number, line


def _comment(line):
    s = line.lstrip()
    return s.startswith(("//", "*", "/*", "#", "<!--"))


def check_js(path, text):
    out, seen = [], set()
    for number, line in _lines(text):
        if _comment(line):
            continue
        for rule, pattern, evidence, override in JS_RULES:
            if (rule, number) in seen or (rule == "dynamic_eval" and ("code_injection", number) in seen):
                continue
            if pattern.search(line):
                if rule in ("sql_dynamic",) and ("sql_injection", number) in seen:
                    continue
                if rule == "shell_dynamic" and ("command_injection", number) in seen:
                    continue
                if rule == "shell_dynamic" and "child_process" not in text:
                    continue
                if rule == "jwt_unverified" and "jwt.decode" in line and "jsonwebtoken" not in text:
                    continue
                seen.add((rule, number))
                out.append(dict(rule=rule, line=number, evidence=evidence, **override))
    return out + check_template_links(text)


def check_template(path, text):
    out = []
    for number, line in _lines(text):
        for rule, pattern, evidence, override in TEMPLATE_RULES:
            if pattern.search(line):
                out.append(dict(rule=rule, line=number, evidence=evidence, **override))
    lower = text.lower()
    for m in re.finditer(r"<form\b[^>]*>", text, re.I):
        tag = m.group(0)
        if not re.search(r"method\s*=\s*['\"]?post", tag, re.I):
            continue
        end = lower.find("</form", m.end())
        body = lower[m.end(): end if end != -1 else m.end() + 4000]
        if not re.search(r"csrf|_token|authenticity_token|__requestverificationtoken|xsrf", body):
            out.append(dict(rule="form_without_csrf", line=text.count("\n", 0, m.start()) + 1,
                            evidence="A POST form has no CSRF token field."))
    if PurePosixPath(path).suffix.lower() in (".html", ".htm", ".php", ".erb", ".jsp", ".cshtml", ".ejs", ".hbs", ".jinja", ".j2", ".njk", ".twig"):
        out += check_template_links(text)
    return out


def check_template_links(text):
    out = []
    for m in re.finditer(r"<script\b[^>]*\bsrc\s*=\s*['\"](https?:)?//[^'\"]+['\"][^>]*>", text, re.I):
        if "integrity=" not in m.group(0).lower():
            out.append(dict(rule="missing_sri", line=text.count("\n", 0, m.start()) + 1,
                            evidence="An external script is loaded without an integrity hash."))
    for m in re.finditer(r"<a\b[^>]*target\s*=\s*['\"{]?_blank[^>]*>", text, re.I):
        if "noopener" not in m.group(0).lower() and "noreferrer" not in m.group(0).lower():
            out.append(dict(rule="reverse_tabnabbing", line=text.count("\n", 0, m.start()) + 1,
                            evidence="A target=_blank link lacks rel=noopener."))
    return out


def check_infra(path, text):
    name = PurePosixPath(path).name.lower()
    out = []
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        if not re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", text):
            out.append(dict(rule="container_root", line=1, evidence="No non-root USER instruction."))
        for number, line in _lines(text):
            if re.search(r"(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b", line):
                out.append(dict(rule="curl_pipe_shell", line=number, evidence="A downloaded script is piped to a shell."))
            if re.search(r"(?i)^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_?KEY)\w*[= ]\s*\S{3,}", line):
                out.append(dict(rule="hardcoded_secret", line=number, evidence="A secret is baked into the image via ENV/ARG."))
            if re.search(r"(?i)^\s*FROM\s+\S+:latest\b|^\s*FROM\s+[^:@\s]+\s*$", line) and "scratch" not in line:
                out.append(dict(rule="floating_dependency", line=number, evidence="Base image is not pinned to a version or digest."))
    workflow = "/.github/workflows/" in "/" + path.lower() and name.endswith((".yml", ".yaml"))
    if workflow:
        for number, line in _lines(text):
            if re.search(r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|discussion|head_commit|pages)"
                         r"[\w.]*\.(title|body|message|name|email|label|ref)|head_ref)\s*\}\}", line):
                out.append(dict(rule="ci_script_injection", line=number,
                                evidence="An untrusted GitHub event field is interpolated into the workflow."))
            if re.search(r"^\s*pull_request_target\s*:|on:\s*\[?[^\]\n]*pull_request_target", line):
                out.append(dict(rule="ci_pull_request_target", line=number, evidence="Workflow triggers on pull_request_target."))
            m = re.search(r"uses:\s*([\w.-]+/[\w./-]+)@([\w.-]+)", line)
            if m and not m.group(1).startswith(("actions/", "github/")) and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                out.append(dict(rule="ci_unpinned_action", line=number, evidence=f"{m.group(1)} is referenced by tag or branch."))
            if re.search(r"permissions:\s*write-all", line):
                out.append(dict(rule="ci_pull_request_target", line=number, evidence="Workflow grants write-all permissions.",
                                severity="medium"))
    if name.endswith((".yml", ".yaml")) and not workflow:
        for number, line in _lines(text):
            if re.search(r"(?i)^\s*(privileged|allowPrivilegeEscalation|hostNetwork|hostPID)\s*:\s*true\b", line) or \
                    re.search(r"(?i)^\s*network_mode\s*:\s*['\"]?host", line):
                out.append(dict(rule="container_privileged", line=number, evidence="Privileged or host-level access is enabled."))
            if re.search(r"(?i)^\s*runAsUser\s*:\s*0\b", line):
                out.append(dict(rule="container_root", line=number, evidence="Container is configured to run as UID 0."))
    return out


def is_secret_file(path):
    return bool(SECRET_FILE.search(path)) and not EXAMPLE_FILE.search(PurePosixPath(path).name)
