"""Regression tests: query values are never stored or reported, and a successful
redirect is as complete as a direct response."""
from email.message import Message

from scanners import website_scanner
from scanners.url_validator import RedirectBlocked
from test_workflow import client, submit  # noqa: F401  (fixture)


def _page():
    headers = Message()
    headers["Content-Type"] = "text/html"
    return 200, headers, b"<p>ok</p>"


def _exports(client, scan):
    return str(scan) + client.get("/api/report/" + scan["scan_id"]).text


def test_coverage_excludes_transport_fields(client, monkeypatch):
    collect = website_scanner.collect

    def extra_fields(url):
        result = collect(url)
        result["headers"]["set-cookie"] = "demo=PRIVATE_MARKER"
        result["headers"]["x-frame-options"] = "PRIVATE_MARKER"
        result["debug_headers"] = {"Authorization": "PRIVATE_MARKER"}
        result["body"] = "PRIVATE_MARKER"
        return result

    monkeypatch.setattr(website_scanner, "collect", extra_fields)
    scan = submit(client, mode="website")
    assert scan["status"] == "completed" and not scan["incomplete"]
    assert "PRIVATE_MARKER" not in _exports(client, scan)
    headers = scan["coverage"]["website"]["headers"]
    assert "set-cookie" not in headers and all(type(flag) is bool for flag in headers.values())


def test_direct_and_redirected_success_are_equally_complete_and_hide_queries(client, monkeypatch):
    direct = submit(client, mode="website", website_url="https://audit.example/a?token=ORIGINAL_MARKER")
    assert direct["status"] == "completed" and not direct["incomplete"]
    assert "ORIGINAL_MARKER" not in _exports(client, direct)

    def redirecting(url, *_):
        if "next" not in url:
            raise RedirectBlocked(302, "/next?session=REDIRECT_MARKER")
        return _page()

    monkeypatch.setattr(website_scanner, "fetch", redirecting)
    moved = submit(client, mode="website", website_url="https://audit.example/a?token=ORIGINAL_MARKER")
    assert moved["status"] == "completed" and moved["incomplete"] == direct["incomplete"] is False
    assert moved["coverage"]["website"]["redirects"] == 1
    assert moved["coverage"]["website"]["url"] == "https://audit.example/next"
    text = _exports(client, moved)
    assert "ORIGINAL_MARKER" not in text and "REDIRECT_MARKER" not in text
    assert all("?" not in (f["url"] or "") for f in moved["findings"])


def test_blocked_redirect_is_still_incomplete_and_hides_queries(client, monkeypatch):
    def blocked(url, *_):
        raise RedirectBlocked(302, "https://elsewhere.example/?k=REDIRECT_MARKER")

    monkeypatch.setattr(website_scanner, "fetch", blocked)
    scan = submit(client, mode="website", website_url="https://audit.example/?token=ORIGINAL_MARKER")
    assert scan["status"] == "completed" and scan["incomplete"]
    assert scan["coverage"]["website"]["response_reviewed"] is False
    text = _exports(client, scan)
    assert "ORIGINAL_MARKER" not in text and "REDIRECT_MARKER" not in text
