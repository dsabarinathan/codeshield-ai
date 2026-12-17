> Controlled HTTPS test on loopback using a temporary test certificate. Test routing replaces public DNS. No external site was contacted.

# CodeShield AI

## Executive summary
Completed within selected scope. 7 findings and 7 potential scenarios.

### Issues by location

| ID | Severity | File and line or URL | Issue | Recommended fix |
| --- | --- | --- | --- | --- |
| CS-001 | medium | `https://sample.test/` | Cookie without Secure | Check cookie purpose and apply Secure where appropriate. |
| CS-002 | medium | `https://sample.test/` | Cookie without HttpOnly | Check cookie purpose and apply HttpOnly where appropriate. |
| CS-003 | medium | `https://sample.test/` | Cookie without SameSite | Check cookie purpose and apply SameSite where appropriate. |
| CS-004 | low | `https://sample.test/` | Missing Content-Security-Policy | Start with a report-only policy, then enforce trusted content sources. |
| CS-005 | low | `https://sample.test/` | Missing Strict-Transport-Security | Confirm full HTTPS support and roll out an HSTS policy. |
| CS-006 | low | `https://sample.test/` | Missing X-Content-Type-Options | Serve accurate MIME types and add X-Content-Type-Options: nosniff. |
| CS-007 | low | `https://sample.test/` | Missing Referrer-Policy | Set an explicit policy such as strict-origin-when-cross-origin. |

## Project details
dc328420d2264df98ff58ec3ee4e03e9
2026-12-17T02:32:04.029566+00:00

## Analysis mode
website
bugs, security, privacy, quality, dependencies, web, compliance, threats

## Scan coverage
Files analyzed: 0
AI status: disabled
Completed AI reviews: none
Completed roles: none
AI review model: No completed AI review

    {
      "website": {
        "status": 200,
        "tls_valid": true,
        "headers": {
          "content-security-policy": false,
          "strict-transport-security": false,
          "x-content-type-options": false,
          "referrer-policy": false,
          "x-frame-options": false
        },
        "cookies": 1,
        "cookies_without_secure": 1,
        "cookies_without_httponly": 1,
        "cookies_without_samesite": 1,
        "mixed_content": 0,
        "third_party_scripts": 0,
        "tracking_scripts": 0,
        "html": true,
        "bytes": 65,
        "url": "https://sample.test/"
      }
    }

### Category coverage

| Category | Local review |
| --- | --- |
| Functional bugs | No applicable input |
| Cybersecurity | 3 findings |
| Data privacy | 1 finding |
| Code quality | No applicable input |
| Dependencies | No applicable input |
| Web security | 3 findings |
| Compliance risks | No matches |

### Checks performed

| Check | Completed inputs |
| --- | --- |
| Header presence and cookie attributes | 1 response |
| HTML resource references | 1 response |

Only completed input groups are listed. Selected categories filter the reported findings. A zero count gives no assurance about untested behavior.

## Severity distribution
- Critical: 0
- High: 0
- Medium: 3
- Low: 4
- Informational: 0

## Functional bugs
- Functional bugs — No applicable input

## Cybersecurity findings

### CS-001 · Cookie without Secure
- **Rule** cookies\_without\_secure
- **Category** security
- **Severity** medium
- **Confidence** high
- **Source** website
- **Url** https://sample.test/
- **Evidence** 1 Set-Cookie entries lack Secure
- **Description** On this HTTPS response only: 1 Set-Cookie entries lack Secure.
- **Business impact** Cookie handling may fall outside the intended session policy.
- **Future risk** Cookie handling may fall outside the intended session policy.
- **Recommendation** Check cookie purpose and apply Secure where appropriate.
- **Status** observed
- **CWE** CWE-614
- **OWASP** A02
- **Origin** rule

### CS-002 · Cookie without HttpOnly
- **Rule** cookies\_without\_httponly
- **Category** security
- **Severity** medium
- **Confidence** high
- **Source** website
- **Url** https://sample.test/
- **Evidence** 1 Set-Cookie entries lack HttpOnly
- **Description** On this HTTPS response only: 1 Set-Cookie entries lack HttpOnly.
- **Business impact** Cookie handling may fall outside the intended session policy.
- **Future risk** Cookie handling may fall outside the intended session policy.
- **Recommendation** Check cookie purpose and apply HttpOnly where appropriate.
- **Status** observed
- **CWE** CWE-1004
- **OWASP** A02
- **Origin** rule

### CS-003 · Cookie without SameSite
- **Rule** cookies\_without\_samesite
- **Category** security
- **Severity** medium
- **Confidence** high
- **Source** website
- **Url** https://sample.test/
- **Evidence** 1 Set-Cookie entries lack SameSite
- **Description** On this HTTPS response only: 1 Set-Cookie entries lack SameSite.
- **Business impact** Cookie handling may fall outside the intended session policy.
- **Future risk** Cookie handling may fall outside the intended session policy.
- **Recommendation** Check cookie purpose and apply SameSite where appropriate.
- **Status** observed
- **CWE** CWE-1275
- **OWASP** A01
- **Origin** rule

### CS-004 · Missing Content-Security-Policy
- **Rule** absent\_content-security-policy
- **Category** web
- **Severity** low
- **Confidence** high
- **Source** website
- **Url** https://sample.test/
- **Evidence** Content-Security-Policy header absent
- **Description** On this HTTPS response only: Content-Security-Policy header absent.
- **Business impact** Unexpected page content may have broader permissions.
- **Future risk** Unexpected page content may have broader permissions.
- **Recommendation** Start with a report-only policy, then enforce trusted content sources.
- **Status** observed
- **CWE** CWE-1021
- **OWASP** A02
- **Origin** rule

### CS-005 · Missing Strict-Transport-Security
- **Rule** absent\_strict-transport-security
- **Category** web
- **Severity** low
- **Confidence** high
- **Source** website
- **Url** https://sample.test/
- **Evidence** Strict-Transport-Security header absent
- **Description** On this HTTPS response only: Strict-Transport-Security header absent.
- **Business impact** Returning browsers may still attempt plaintext connections.
- **Future risk** Returning browsers may still attempt plaintext connections.
- **Recommendation** Confirm full HTTPS support and roll out an HSTS policy.
- **Status** observed
- **CWE** CWE-319
- **OWASP** A02
- **Origin** rule

### CS-006 · Missing X-Content-Type-Options
- **Rule** absent\_x-content-type-options
- **Category** web
- **Severity** low
- **Confidence** high
- **Source** website
- **Url** https://sample.test/
- **Evidence** X-Content-Type-Options header absent
- **Description** On this HTTPS response only: X-Content-Type-Options header absent.
- **Business impact** Browsers may interpret files differently than intended.
- **Future risk** Browsers may interpret files differently than intended.
- **Recommendation** Serve accurate MIME types and add X-Content-Type-Options: nosniff.
- **Status** observed
- **CWE** CWE-16
- **OWASP** A02
- **Origin** rule

## Privacy findings

### CS-007 · Missing Referrer-Policy
- **Rule** absent\_referrer-policy
- **Category** privacy
- **Severity** low
- **Confidence** high
- **Source** website
- **Url** https://sample.test/
- **Evidence** Referrer-Policy header absent
- **Description** On this HTTPS response only: Referrer-Policy header absent.
- **Business impact** Referrer sharing depends on browser defaults.
- **Future risk** Referrer sharing depends on browser defaults.
- **Recommendation** Set an explicit policy such as strict-origin-when-cross-origin.
- **Status** observed
- **CWE** CWE-200
- **OWASP** A02
- **Origin** rule

## Code quality and dependencies
- Code quality — No applicable input
- Dependencies — No applicable input

## Potential future threats
These conditional scenarios do not establish that an attack occurred. Rule-based likelihood is a rough priority estimate derived from severity.

### Session confidentiality loss
- **Review** Confirm which cookies identify users and whether HTTPS is enforced throughout.
- **Monitor** Unexpected session changes and account recovery requests.
- **Finding ids** CS-001
- **Assets** https://sample.test/
- **Likelihood** medium
- **Impact** If a sensitive cookie travels over an unencrypted connection, someone else could gain access to a user session.
- **Consequences** Cookie handling may fall outside the intended session policy.
- **Controls** Check cookie purpose and apply Secure where appropriate.
- **Confidence** low
- **Severity** medium
- **Origin** rule

### Unintended access to session data
- **Review** Check whether this cookie holds session data and whether scripts genuinely need access.
- **Monitor** Unrecognized sessions and changes to approved browser scripts.
- **Finding ids** CS-002
- **Assets** https://sample.test/
- **Likelihood** medium
- **Impact** If browser scripts can read a sensitive session cookie, a compromised script could expose account data.
- **Consequences** Cookie handling may fall outside the intended session policy.
- **Controls** Check cookie purpose and apply HttpOnly where appropriate.
- **Confidence** low
- **Severity** medium
- **Origin** rule

### Unintended account changes
- **Review** Confirm browser defaults, cookie purpose and server-side request validation.
- **Monitor** Disputed account changes and unusual request validation failures.
- **Finding ids** CS-003
- **Assets** https://sample.test/
- **Likelihood** medium
- **Impact** If a browser sends a session cookie across sites and independent request checks are absent, an unwanted account change could occur.
- **Consequences** Cookie handling may fall outside the intended session policy.
- **Controls** Check cookie purpose and apply SameSite where appropriate.
- **Confidence** low
- **Severity** medium
- **Origin** rule

### Unauthorized changes to page content
- **Review** Review approved script sources and any equivalent controls. Header absence alone cannot establish script injection.
- **Monitor** Unexpected script changes and content policy reports.
- **Finding ids** CS-004
- **Assets** https://sample.test/
- **Likelihood** low
- **Impact** If an untrusted script reaches a page, it could alter what customers see or expose information they enter.
- **Consequences** Unexpected page content may have broader permissions.
- **Controls** Start with a report-only policy, then enforce trusted content sources.
- **Confidence** low
- **Severity** low
- **Origin** rule

### Loss of connection privacy
- **Review** Confirm HTTPS enforcement, inherited policies and browser preload coverage.
- **Monitor** Plaintext requests and unexpected transport downgrades.
- **Finding ids** CS-005
- **Assets** https://sample.test/
- **Likelihood** low
- **Impact** If a visitor connects over plaintext, content or personal information could be exposed in transit.
- **Consequences** Returning browsers may still attempt plaintext connections.
- **Controls** Confirm full HTTPS support and roll out an HSTS policy.
- **Confidence** low
- **Severity** low
- **Origin** rule

### Unexpected browser content handling
- **Review** Review served media types and controls for user-provided files.
- **Monitor** Media type mismatches and browser resource warnings.
- **Finding ids** CS-006
- **Assets** https://sample.test/
- **Likelihood** low
- **Impact** If a response has an incorrect media type, a browser could treat data as active content.
- **Consequences** Browsers may interpret files differently than intended.
- **Controls** Serve accurate MIME types and add X-Content-Type-Options: nosniff.
- **Confidence** low
- **Severity** low
- **Origin** rule

### Disclosure of browsing details
- **Review** Review browser defaults and whether pages include private identifiers in URLs.
- **Monitor** Unexpected sharing of sensitive URL fields in privacy reviews.
- **Finding ids** CS-007
- **Assets** https://sample.test/
- **Likelihood** low
- **Impact** If URLs contain sensitive information, referrer sharing could disclose it beyond the intended audience.
- **Consequences** Referrer sharing depends on browser defaults.
- **Controls** Set an explicit policy such as strict-origin-when-cross-origin.
- **Confidence** low
- **Severity** low
- **Origin** rule

## Recommended fixes
- CS-001 · Check cookie purpose and apply Secure where appropriate.
- CS-002 · Check cookie purpose and apply HttpOnly where appropriate.
- CS-003 · Check cookie purpose and apply SameSite where appropriate.
- CS-004 · Start with a report-only policy, then enforce trusted content sources.
- CS-005 · Confirm full HTTPS support and roll out an HSTS policy.
- CS-006 · Serve accurate MIME types and add X-Content-Type-Options: nosniff.
- CS-007 · Set an explicit policy such as strict-origin-when-cross-origin.

## Verification results
No changes applied or isolated verification performed.

## Prioritized remediation plan
1. `https://sample.test/` · CS-001 (medium) · Cookie without Secure
2. `https://sample.test/` · CS-002 (medium) · Cookie without HttpOnly
3. `https://sample.test/` · CS-003 (medium) · Cookie without SameSite
4. `https://sample.test/` · CS-004 (low) · Missing Content-Security-Policy
5. `https://sample.test/` · CS-005 (low) · Missing Strict-Transport-Security
6. `https://sample.test/` · CS-006 (low) · Missing X-Content-Type-Options
7. `https://sample.test/` · CS-007 (low) · Missing Referrer-Policy

## Scan errors and warnings
- None

## Limitations
Limited static rules and single-response observations can miss issues. Website evidence cannot establish backend behavior or deployment identity. Scenarios and likelihoods are qualitative estimates. AI advice requires review. No compliance certification.
