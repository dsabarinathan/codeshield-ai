"""Credential pattern detection and redaction. Matched values never leave this module unmasked."""
import re

PATTERNS = [
    ("AWS access key id", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS secret access key", "critical", re.compile(r"(?i)aws_?secret_?access_?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})")),
    ("GitHub token", "critical", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("Private key block", "critical", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("Stripe live key", "critical", re.compile(r"\b[rs]k_live_[0-9a-zA-Z]{20,}\b")),
    ("Slack token", "high", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Slack webhook", "high", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}")),
    ("Google API key", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Anthropic API key", "high", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI API key", "high", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),
    ("SendGrid API key", "high", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}")),
    ("Credentialed connection URL", "high",
     re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@'\"<>]{1,64}:([^\s@'\"<>/]{3,128})@[\w.-]+")),
    ("JSON Web Token", "medium", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
]

_ASSIGN = re.compile(
    r"""(?ix)^\s*(?:export\s+)?["']?([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|
    access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key|credentials?)[a-z0-9_.-]*)["']?\s*[:=]\s*["']?([^\s"'#,]{4,})""")
_PLACEHOLDER = re.compile(r"(?i)^(?:x{3,}|\*+|<.*>|\$\{.*\}|\$[A-Z_]+|%\(.*\)s|changeme|change_me|your[_-].*|example.*|"
                          r"placeholder|dummy|none|null|true|false|undefined|redacted|todo|\{\{.*\}\}|os\.environ.*|process\.env.*|"
                          r"env\(.*|getenv.*|settings\..*|config\..*)$")


def mask(value: str) -> str:
    value = str(value)
    return (value[:4] if len(value) > 8 else "") + "…[redacted]"


def redact(text: str) -> str:
    """Mask every credential-looking value in a line of text."""
    for _, _, pattern in PATTERNS:
        text = pattern.sub(lambda m: mask(m.group(0)), text)

    def assignment(m):
        return m.group(0).replace(m.group(2), mask(m.group(2))) if not _PLACEHOLDER.match(m.group(2)) else m.group(0)
    text = _ASSIGN.sub(assignment, text)
    return re.sub(r"""(?i)((?:password|passwd|secret|token|api_?key)\w*\s*[:=]\s*['"])([^'"]{3,})(['"])""",
                  lambda m: m.group(1) + mask(m.group(2)) + m.group(3), text)


def scan(text: str, config_style: bool = False):
    """Yield (line, label, severity, redacted_line) for credential patterns.

    config_style also reports key=value assignments of secret-named keys (for .env, yaml, ini, json)."""
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        hit = None
        for label, severity, pattern in PATTERNS:
            m = pattern.search(line)
            if m:
                if label == "Credentialed connection URL" and _PLACEHOLDER.match(m.group(1) or ""):
                    continue
                hit = (label, severity)
                break
        if not hit and config_style:
            m = _ASSIGN.search(line)
            if m and not _PLACEHOLDER.match(m.group(2)) and not line.lstrip().startswith(("#", "//", ";")):
                hit = (f"Secret-named setting '{m.group(1)[:60]}'", "high")
        if hit:
            yield number, hit[0], hit[1], redact(line.strip())[:200]
