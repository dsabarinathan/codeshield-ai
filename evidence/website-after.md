> Controlled HTTPS test on loopback using a temporary test certificate. Test routing replaces public DNS. No external site was contacted.

# CodeShield AI

## Executive summary
Completed within selected scope. 0 findings and 0 potential scenarios.

### Issues by location

No matches on the reviewed inputs. See coverage and limitations below.

## Project details
9b2af9b672aa4b40b6576ae074277502
2026-12-17T02:32:04.091771+00:00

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
          "content-security-policy": true,
          "strict-transport-security": true,
          "x-content-type-options": true,
          "referrer-policy": true,
          "x-frame-options": false
        },
        "cookies": 1,
        "cookies_without_secure": 0,
        "cookies_without_httponly": 0,
        "cookies_without_samesite": 0,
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
| Cybersecurity | No matches |
| Data privacy | No matches |
| Code quality | No applicable input |
| Dependencies | No applicable input |
| Web security | No matches |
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
- Medium: 0
- Low: 0
- Informational: 0

## Functional bugs
- Functional bugs — No applicable input

## Cybersecurity findings
- Cybersecurity — No matches
- Web security — No matches

## Privacy findings
- Data privacy — No matches
- Compliance risks — No matches

## Code quality and dependencies
- Code quality — No applicable input
- Dependencies — No applicable input

## Potential future threats
These conditional scenarios do not establish that an attack occurred. Rule-based likelihood is a rough priority estimate derived from severity.
No scenarios generated.

## Recommended fixes

## Verification results
No changes applied or isolated verification performed.

## Prioritized remediation plan

## Scan errors and warnings
- None

## Limitations
Limited static rules and single-response observations can miss issues. Website evidence cannot establish backend behavior or deployment identity. Scenarios and likelihoods are qualitative estimates. AI advice requires review. No compliance certification.
