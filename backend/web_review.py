"""Interpret measured response properties. Never inspect backend behavior."""
from catalog import RULES

HEADERS = {
    "content-security-policy": ("Content-Security-Policy", "Start with a report-only policy, then enforce trusted content sources.", "Unexpected page content may have broader permissions."),
    "strict-transport-security": ("Strict-Transport-Security", "Confirm full HTTPS support and roll out an HSTS policy.", "Returning browsers may still attempt plaintext connections."),
    "x-content-type-options": ("X-Content-Type-Options", "Serve accurate MIME types and add X-Content-Type-Options: nosniff.", "Browsers may interpret files differently than intended."),
    "referrer-policy": ("Referrer-Policy", "Set an explicit policy such as strict-origin-when-cross-origin.", "Referrer sharing depends on browser defaults."),
}


def interpret(url, data):
    rows = []

    def add(rule, title, evidence, fix, risk, category="web", severity="low"):
        meta = RULES.get(rule, {})
        rows.append(dict(rule=rule, title=title, source="website", url=url,
                         cwe=meta.get("cwe"), owasp=meta.get("owasp"),
                         category=category, severity=severity, confidence="high",
                         evidence=evidence, description=f"On this HTTPS response only: {evidence}.",
                         business_impact=risk, future_risk=risk, recommendation=fix,
                         status="observed"))

    for key, (name, fix, risk) in HEADERS.items():
        if not data["headers"].get(key):
            add("absent_" + key, f"Missing {name}", f"{name} header absent", fix, risk,
                "privacy" if key == "referrer-policy" else "web")
    for attr in ("Secure", "HttpOnly", "SameSite"):
        key = "cookies_without_" + attr.lower()
        if data[key]:
            add(key, f"Cookie without {attr}", f"{data[key]} Set-Cookie entries lack {attr}",
                f"Check cookie purpose and apply {attr} where appropriate.",
                "Cookie handling may fall outside the intended session policy.", "security", "medium")
    if data["mixed_content"]:
        add("mixed_content", "HTTP resource references", f"{data['mixed_content']} HTTP references",
            "Use HTTPS for all resources.", "Browsers may block content and degrade the page.", severity="medium")
    if data["third_party_scripts"]:
        add("third_party_scripts", "External scripts referenced", f"{data['third_party_scripts']} external scripts",
            "Review provider permissions, data sharing and retention.",
            "External providers may receive visitor metadata.", "privacy", "informational")
    if data["tracking_scripts"]:
        add("tracking_scripts", "Review consent for analytics", f"{data['tracking_scripts']} script references match analytics patterns",
            "Check consent controls and disclosures with a privacy reviewer.",
            "Unclear disclosures may reduce customer trust.", "compliance")
        rows[-1].update(status="requires_review", confidence="medium")
    return rows
