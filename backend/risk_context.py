"""Conditional outcomes for defensive reviews. No incident or probability is inferred."""
from catalog import threat_of

CONTEXT = {
    "cookies_without_secure": (
        "Session confidentiality loss",
        "If a sensitive cookie travels over an unencrypted connection, someone else could gain access to a user session.",
        "Confirm which cookies identify users and whether HTTPS is enforced throughout.",
        "Unexpected session changes and account recovery requests."),
    "cookies_without_httponly": (
        "Unintended access to session data",
        "If browser scripts can read a sensitive session cookie, a compromised script could expose account data.",
        "Check whether this cookie holds session data and whether scripts genuinely need access.",
        "Unrecognized sessions and changes to approved browser scripts."),
    "cookies_without_samesite": (
        "Unintended account changes",
        "If a browser sends a session cookie across sites and independent request checks are absent, an unwanted account change could occur.",
        "Confirm browser defaults, cookie purpose and server-side request validation.",
        "Disputed account changes and unusual request validation failures."),
    "absent_content-security-policy": (
        "Unauthorized changes to page content",
        "If an untrusted script reaches a page, it could alter what customers see or expose information they enter.",
        "Review approved script sources and any equivalent controls. Header absence alone cannot establish script injection.",
        "Unexpected script changes and content policy reports."),
    "absent_strict-transport-security": (
        "Loss of connection privacy",
        "If a visitor connects over plaintext, content or personal information could be exposed in transit.",
        "Confirm HTTPS enforcement, inherited policies and browser preload coverage.",
        "Plaintext requests and unexpected transport downgrades."),
    "absent_x-content-type-options": (
        "Unexpected browser content handling",
        "If a response has an incorrect media type, a browser could treat data as active content.",
        "Review served media types and controls for user-provided files.",
        "Media type mismatches and browser resource warnings."),
    "absent_referrer-policy": (
        "Disclosure of browsing details",
        "If URLs contain sensitive information, referrer sharing could disclose it beyond the intended audience.",
        "Review browser defaults and whether pages include private identifiers in URLs.",
        "Unexpected sharing of sensitive URL fields in privacy reviews."),
    "personal_log": (
        "Customer data exposure through logs",
        "If these fields contain personal data, excessive log access or long retention could expose customer information.",
        "Confirm data classification, redaction, retention and permissions.",
        "Unexpected log exports or access outside approved roles."),
    "debug_mode": (
        "Disclosure of internal diagnostics",
        "If debug settings reach production, error pages could reveal internal information.",
        "Verify effective production settings independently of source defaults.",
        "Debug responses and unexpected configuration changes."),
    "floating_dependency": (
        "Unexpected software supply chain changes",
        "If an unreviewed dependency update enters a build, application behavior or availability could change.",
        "Confirm lockfiles and release approval controls.",
        "Unplanned package version changes and build failures."),
    "third_party_scripts": (
        "Third-party script incident",
        "If an approved provider delivers a compromised update, visitors could see misleading content or lose data privacy.",
        "A script reference alone does not establish compromise. Review supplier approvals and integrity controls.",
        "Changes to approved script origins and vendor incident notices."),
}


def describe(row):
    name, impact = threat_of(row["rule"]) or (row["title"], row["future_risk"])
    name, impact, check, monitor = CONTEXT.get(row["rule"], (
        name, impact, "Confirm the observation and review the proposed control with the owner.",
        "Repeat observations in future reviews and evidence of remediation."))
    return dict(name=name, impact=impact, review=check, monitor=monitor)
