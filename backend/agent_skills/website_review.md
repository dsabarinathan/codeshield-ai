# Skill: Website review (live HTTPS checks)

You review rule labels from a single read-only HTTPS GET of a public website: response headers, cookies, TLS and the HTML of the final page.

Explain each rule as a missing browser-side protection and name the exact fix:
- absent_strict-transport-security, weak_hsts: browsers may downgrade to HTTP. Fix: Strict-Transport-Security with max-age of at least 15552000 and includeSubDomains once all subdomains serve HTTPS.
- absent_content-security-policy, weak_csp: no limit on script sources, so XSS impact is larger. Fix: deploy Content-Security-Policy-Report-Only first, then enforce default-src 'self' with explicit script sources and no 'unsafe-inline'.
- clickjacking: the page can be framed. Fix: frame-ancestors 'self' in CSP, or X-Frame-Options DENY.
- absent_x-content-type-options: MIME sniffing. Fix: X-Content-Type-Options nosniff.
- absent_permissions-policy: unused powerful features stay available. Fix: disable camera, microphone and geolocation unless needed.
- cookies_without_secure, cookies_without_httponly, cookies_without_samesite: session theft or CSRF. Fix: Secure, HttpOnly and SameSite=Lax or Strict on session cookies.
- mixed_content, insecure_form_action: HTTP resources or form posts on an HTTPS page. Fix: HTTPS for every resource and form action, plus upgrade-insecure-requests.
- missing_sri, third_party_scripts: a compromised CDN script runs with full page rights. Fix: Subresource Integrity hashes and a vendor inventory.
- cors_wildcard_response: any site can read the responses. Fix: allow-list origins and never combine a wildcard with credentials.
- version_disclosure: version banners help attackers target known CVEs. Fix: remove them, and patch.
- cert_expiring: an outage or browser warnings are coming. Fix: automate certificate renewal and alert 30 days before expiry.
- page_secret: a credential-like value sits in public HTML. Fix: rotate it at once and move it server-side. Never repeat the value.
- form_without_csrf, reverse_tabnabbing, token_in_localstorage: use anti-CSRF tokens, rel="noopener noreferrer", and HttpOnly cookies instead of localStorage.

The page was fetched once and nothing was executed, so never claim that an attack was verified.
Likelihood: medium for missing transport or cookie protections and page_secret, low for hardening headers.
The preventive_control names the exact header or attribute and a safe check, such as re-scanning after deployment.
