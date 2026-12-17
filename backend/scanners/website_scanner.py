"""Collect response metadata from one page, following up to 3 validated redirects. Never follow page references."""

import os
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .url_validator import RedirectBlocked, fetch, validate_website

_HEADERS = ("content-security-policy", "strict-transport-security", "x-content-type-options",
            "referrer-policy", "x-frame-options")
_TRACKERS = ("googletagmanager.com", "google-analytics.com", "connect.facebook.net",
             "static.hotjar.com", "cdn.segment.com")


class _Page(HTMLParser):
    def __init__(self, url: str):
        super().__init__()
        self.url = url
        self.external = self.mixed = self.tracking = 0

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "link" and "stylesheet" in (fields.get("rel") or "").lower().split():
            ref = fields.get("href")
        elif tag in ("script", "img", "iframe", "video", "audio", "source"):
            ref = fields.get("src")
        else:
            return
        if not ref:
            return
        try:
            target = urlsplit(urljoin(self.url, ref.strip()))
            host = target.hostname
        except ValueError:
            return
        if not host or target.scheme not in ("http", "https"):
            return
        self.mixed += int(target.scheme == "http")
        if tag == "script" and host != urlsplit(self.url).hostname:
            self.external += 1
            self.tracking += int(any(host == domain or host.endswith("." + domain)
                                     for domain in _TRACKERS))


MAX_REDIRECTS = 3


def max_bytes() -> int:
    """Page bytes analysed per response (WEBSITE_MAX_BYTES, default 2 MB, 64 KB to 10 MB).
    Larger pages are cut, not rejected: headers, cookies and TLS are always complete."""
    try:
        value = int(os.getenv("WEBSITE_MAX_BYTES") or 2_000_000)
    except ValueError:
        value = 2_000_000
    return max(65_536, min(value, 10_000_000))


def public_metadata(data):
    """Project only approved counts and flags into persisted scan coverage."""
    public = {key: data[key] for key in (
        "status", "cookies", "cookies_without_secure", "cookies_without_httponly",
        "cookies_without_samesite", "mixed_content", "third_party_scripts",
        "tracking_scripts", "bytes", "redirects",
    ) if type(data.get(key)) is int}
    public.update({key: data[key] for key in ("tls_valid", "html", "truncated") if type(data.get(key)) is bool})
    public["headers"] = {name: bool(data["headers"].get(name)) for name in _HEADERS}
    return public


def _follow(url: str, timeout: int):
    """Fetch, following up to MAX_REDIRECTS redirects. Every hop must pass validate_website()
    (HTTPS, public hostname, optional allowlist) and fetch() re-resolves and re-checks the IP."""
    chain = []
    for _ in range(MAX_REDIRECTS + 1):
        try:
            status, headers, body = fetch(url, max_bytes(), timeout, True)
            return url, chain, status, headers, body
        except RedirectBlocked as hop:
            # Unfollowable redirects stay RedirectBlocked so the audit completes as partial, not failed.
            if not hop.location:
                raise RedirectBlocked(hop.status, None, f"HTTP {hop.status} redirect without a destination.") from None
            if len(chain) >= MAX_REDIRECTS:
                raise RedirectBlocked(hop.status, hop.location, f"Too many redirects (more than {MAX_REDIRECTS}).") from None
            try:
                nxt = validate_website(urljoin(url, hop.location.strip()))
            except ValueError as reason:
                raise RedirectBlocked(hop.status, hop.location,
                                      f"HTTP {hop.status} redirect leads to a target that cannot be checked: {reason}") from None
            if nxt == url or nxt in chain:
                raise RedirectBlocked(hop.status, hop.location, f"HTTP {hop.status} redirect loop detected.") from None
            chain.append(url)
            url = nxt
    raise ValueError("Too many redirects.")


def collect(url: str) -> dict:
    """Return presence flags and counts. Discard header values and HTML."""
    url = validate_website(url)
    timeout = max(1, min(int(os.getenv("WEBSITE_TIMEOUT_SECONDS") or 10), 20))
    url, chain, status, headers, body = _follow(url, timeout)
    cookies = [{part.partition("=")[0].strip().lower() for part in cookie.split(";")[1:]}
               for cookie in headers.get_all("set-cookie", [])]
    html = headers.get_content_type() in ("text/html", "application/xhtml+xml")
    page = _Page(url)
    if html:
        try:
            page.feed(body.decode("utf-8", errors="replace"))
            page.close()
        except (AssertionError, ValueError):
            raise ValueError("Unable to parse page metadata.") from None
    return {
        "status": status,
        "tls_valid": True,
        "headers": {name: bool(headers.get(name, "").strip()) for name in _HEADERS},
        "cookies": len(cookies),
        **{f"cookies_without_{attr}": sum(attr not in cookie for cookie in cookies)
           for attr in ("secure", "httponly", "samesite")},
        "mixed_content": page.mixed,
        "third_party_scripts": page.external,
        "tracking_scripts": page.tracking,
        "html": html,
        "bytes": len(body),
        "truncated": len(body) >= max_bytes(),
        "final_url": url,
        "redirects": len(chain),
    }
