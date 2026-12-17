"""Read-only review dispatcher. Source is parsed as data and never imported or executed."""
from __future__ import annotations

import re
from pathlib import PurePosixPath

import deps
import sast_python
import sast_text
from catalog import RULES, SECRET_RULES
from scanners import secrets

MAX_FINDINGS = 100
PY_EXT = (".py", ".pyw")
CONFIG_EXT = (".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".properties", ".env", ".xml", ".tf",
              ".tfvars", ".sh", ".bash", ".ps1", ".gradle", ".npmrc", ".pypirc", ".netrc")
OTHER_CODE = (".java", ".go", ".rb", ".cs", ".kt", ".swift", ".rs", ".c", ".cpp", ".h", ".scala", ".sql", ".pl", ".lua")
CONFIG_NAMES = re.compile(r"(?i)^(dockerfile.*|.*\.dockerfile|docker-compose.*\.ya?ml|compose\.ya?ml|\.env(\..*)?|"
                          r"pipfile|requirements[\w.-]*\.(txt|in)|package\.json|pyproject\.toml|makefile|procfile|"
                          r"id_rsa|id_dsa|id_ecdsa|id_ed25519|credentials|\.htaccess|web\.config)$")
KEY_MATERIAL = (".pem", ".key", ".pfx", ".p12", ".jks", ".keystore", ".ppk")


def kind(path: str) -> str | None:
    name = PurePosixPath(path).name.lower()
    lower = path.lower()
    if lower.endswith(PY_EXT):
        return "python"
    if lower.endswith(sast_text.JS_EXT) and not lower.endswith((".min.js", ".bundle.js")):
        return "js"
    if lower.endswith(sast_text.TEMPLATE_EXT):
        return "template"
    if deps.is_manifest(path):
        return "manifest"
    if CONFIG_NAMES.match(name) or lower.endswith(CONFIG_EXT) or lower.endswith(KEY_MATERIAL):
        return "config"
    if lower.endswith(OTHER_CODE):
        return "code"
    return None


def supported(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return kind(path) is not None and name not in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock")


CHECK_LABELS = {
    "python": "Python syntax and static rules",
    "js": "JavaScript and TypeScript text rules",
    "template": "Template text rules",
    "manifest": "Dependency declarations (offline checks)",
    "config": "Selected configuration and credential patterns",
    "code": "Credential patterns only",
}


def check_label(path):
    return CHECK_LABELS.get(kind(path), "Limited text checks")


_DECLARATION = re.compile(
    r"([a-zA-Z0-9][a-zA-Z0-9_.-]{0,79})\s*((?:==|>=|<=|~=|>|<)\s*\d{1,6}(?:\.\d{1,6}){0,3})?"
)


def declaration_evidence(line, title):
    """Only retain simple declarations. Never serialize raw resolver messages or source URLs."""
    if "://" in line or "@" in line or "git+" in line:
        return f"{title} in a dependency declaration. [url redacted]"
    match = _DECLARATION.fullmatch(line.partition("#")[0].strip())
    if match and not list(secrets.scan(match[0], config_style=True)):
        name, constraint = match.groups()
        return f"{title}. Declared package: {name}{constraint or ''}."
    return f"{title} in a dependency declaration. Value withheld."


def sample_snippet(line, rule):
    """Display a bounded excerpt only for the bundled examples."""
    if rule in SECRET_RULES or "://" in line or any(secrets.scan(line, config_style=True)):
        return None
    return secrets.redact(line.strip())[:220] or None


def _raw_checks(path, source):
    k = kind(path)
    out = []
    if k == "python":
        out += sast_python.check(path, source)
    elif k == "js":
        out += sast_text.check_js(path, source)
        if path.lower().endswith((".vue", ".svelte")):
            out += sast_text.check_template(path, source)
    elif k == "template":
        out += sast_text.check_template(path, source)
    elif k == "manifest":
        out += deps.check(path, source)
    out += sast_text.check_infra(path, source)
    config_style = k in ("config", "manifest") or path.lower().endswith(CONFIG_EXT)
    taken = {r["line"] for r in out if r["rule"] in SECRET_RULES}
    for line, label, severity, _ in secrets.scan(source, config_style=config_style):
        if line in taken:
            continue
        if label.startswith("Secret-named") and k not in ("config", "manifest"):
            continue
        rule = "leaked_credential" if not label.startswith("Secret-named") else "hardcoded_secret"
        out.append(dict(rule=rule, line=line, severity=severity, evidence=f"{label} detected (value redacted)."))
    if sast_text.is_secret_file(path):
        has_values = any(l.strip() and not l.lstrip().startswith("#") for l in source.splitlines())
        if has_values or path.lower().endswith(KEY_MATERIAL):
            out.append(dict(rule="committed_env_file", line=None,
                            evidence=f"{PurePosixPath(path).name} is tracked in the repository."))
    return out


def analyze(files: dict[str, str]) -> tuple[list[dict], list[str]]:
    """Inspect text files and return location-based findings and safe warnings."""
    results, notices = [], []
    for path, source in files.items():
        try:
            raw = _raw_checks(path, source)
        except (SyntaxError, ValueError, RecursionError, OverflowError, TypeError, AttributeError):
            notices.append(f"Could not parse {path}. Its checks are incomplete.")
            continue
        seen = set()
        lines = source.splitlines() if deps.is_manifest(path) else []
        hidden = {row["line"] for row in raw if row["rule"] in SECRET_RULES}
        for item in sorted(raw, key=lambda r: (r["line"] or 0)):
            key = (item["rule"], item["line"])
            if key in seen:
                continue
            seen.add(key)
            if len(results) >= MAX_FINDINGS:
                notices.append(f"Source review stopped at {MAX_FINDINGS} findings. Coverage is incomplete.")
                return results, notices
            meta = RULES[item["rule"]]
            threat = meta.get("threat")
            # Manifest values can contain private registry URLs, tokens or arbitrary text.
            evidence = item["evidence"]
            if item["rule"] in SECRET_RULES:
                evidence = f"{meta['title']}. Name and value withheld."
            elif deps.is_manifest(path):
                number = item["line"]
                safe_line = number and number not in hidden and 0 < number <= len(lines)
                evidence = declaration_evidence(lines[number - 1] if safe_line else "", meta["title"])
            elif item["rule"] in {"missing_authorization", "idor", "ci_unpinned_action"}:
                evidence = f"{meta['title']}. Source identifiers withheld."
            results.append(dict(
                rule=item["rule"], category=meta["category"],
                severity=item.get("severity", meta["severity"]),
                confidence=item.get("confidence", meta["confidence"]),
                title=meta["title"], evidence=evidence, description=meta["description"],
                business_impact=meta["business_impact"],
                future_risk=threat[1] if threat else meta["business_impact"],
                recommendation=meta["recommendation"], cwe=meta["cwe"], owasp=meta["owasp"],
                source="github", file=path, line=item["line"], url=None, snippet=None,
                status="requires_review", suggested_fix=None, origin="rule"))
    return results, notices
