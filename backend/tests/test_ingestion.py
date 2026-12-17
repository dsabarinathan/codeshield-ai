"""Offline tests with no outbound HTTP."""

import io
import socket
import stat
import zipfile
from email.message import Message
from unittest.mock import MagicMock

import pytest

from scanners import github_scanner, url_validator, website_scanner


@pytest.fixture(autouse=True)
def allowlist(monkeypatch):
    monkeypatch.setenv("ALLOWED_HOSTS", "example.com")
    monkeypatch.setenv("ALLOWED_REPOS", "owner/project")


@pytest.mark.parametrize("url", [
    "http://example.com", "https://localhost", "https://example.com:5000/",
    "https://example.com@other.test", "https://test@example.com",
    "https://example.com/../file", "https://example.com//other", "https://example.com/a b",
    "https://example.com/a\r\nHost: evil", "https://site.local/", "https://10.0.0.1/",
    "https://example.com.fake.net", "https://127.0.0.1", "https://[::1]", None,
])
def test_invalid_websites(url):
    with pytest.raises(ValueError):
        url_validator.validate_website(url)


def test_approved_urls():
    assert url_validator.validate_website("https://EXAMPLE.com:443/path") == "https://example.com/path"
    assert url_validator.validate_github("https://github.com/owner/project.git") == "owner/project"
    with pytest.raises(ValueError):
        url_validator.validate_github("https://github.com/owner/other")


def test_restricted_mode_rejects_unlisted_host():
    with pytest.raises(ValueError, match="ALLOWED_HOSTS"):
        url_validator.validate_website("https://other.example/")


@pytest.mark.parametrize("name", ["ALLOWED_HOSTS", "ALLOWED_REPOS"])
def test_blank_allowlist_allows_nothing(monkeypatch, name):
    monkeypatch.setenv(name, "")
    assert not url_validator.open_targets(name)
    with pytest.raises(ValueError):
        if name == "ALLOWED_HOSTS":
            url_validator.validate_website("https://example.com/")
        else:
            url_validator.validate_github("https://github.com/owner/project")


@pytest.mark.parametrize("value", ["*", "*,example.com"])
def test_open_mode_allows_any_public_target(monkeypatch, value):
    monkeypatch.setenv("ALLOWED_HOSTS", value)
    monkeypatch.setenv("ALLOWED_REPOS", value)
    assert url_validator.validate_website("https://Shop.Example.org/shop/default.aspx?lang=en#top") == \
        "https://shop.example.org/shop/default.aspx?lang=en"
    assert url_validator.validate_github("https://github.com/Some-Org/Some.Repo/tree/main") == "some-org/some.repo"
    with pytest.raises(ValueError):
        url_validator.validate_website("https://127.0.0.1/")


def test_redirects_followed_and_revalidated(monkeypatch):
    monkeypatch.setenv("ALLOWED_HOSTS", "*")
    headers = Message()
    headers["Content-Type"] = "text/html"
    calls = []

    def fake_fetch(url, *a):
        calls.append(url)
        if url == "https://example.com/":
            raise url_validator.RedirectBlocked(301, "/shop/")
        if url == "https://example.com/shop/":
            raise url_validator.RedirectBlocked(302, "https://www.example.com/shop/home")
        return 200, headers, b"<p>ok</p>"

    monkeypatch.setattr(website_scanner, "fetch", fake_fetch)
    result = website_scanner.collect("https://example.com/")
    assert result["final_url"] == "https://www.example.com/shop/home" and result["redirects"] == 2
    assert calls == ["https://example.com/", "https://example.com/shop/", "https://www.example.com/shop/home"]


@pytest.mark.parametrize("location,match", [
    ("http://example.com/", "cannot be checked"), ("https://localhost/", "cannot be checked"),
    ("https://user:pw@example.com/", "cannot be checked"), ("/", "loop"), (None, "destination"),
])
def test_unsafe_redirects_refused(monkeypatch, location, match):
    monkeypatch.setenv("ALLOWED_HOSTS", "*")

    def fake_fetch(url, *a):
        raise url_validator.RedirectBlocked(301, location)

    monkeypatch.setattr(website_scanner, "fetch", fake_fetch)
    with pytest.raises(ValueError, match=match):
        website_scanner.collect("https://example.com/")


def test_redirect_limit(monkeypatch):
    monkeypatch.setenv("ALLOWED_HOSTS", "*")
    hops = iter(range(10))
    monkeypatch.setattr(website_scanner, "fetch",
                        lambda url, *a: (_ for _ in ()).throw(url_validator.RedirectBlocked(302, f"/p{next(hops)}")))
    with pytest.raises(ValueError, match="Too many"):
        website_scanner.collect("https://example.com/")


def _fake_transport(monkeypatch, body):
    raw, context, response = MagicMock(), MagicMock(), MagicMock()
    response.__enter__.return_value.status = 200
    response.__enter__.return_value.headers = Message()
    response.__enter__.return_value.length = None
    response.__enter__.return_value.read.side_effect = lambda n: body[:n]
    monkeypatch.setattr(url_validator, "_resolve", lambda *a: "1.1.1.1")
    monkeypatch.setattr(socket, "socket", lambda *a: raw)
    monkeypatch.setattr(url_validator.ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(url_validator.http.client, "HTTPResponse", lambda _: response)


def test_large_page_is_truncated_but_archives_are_rejected(monkeypatch):
    _fake_transport(monkeypatch, b"0123456789")
    assert url_validator.fetch("https://example.com/", 4, 2, True)[2] == b"0123"
    with pytest.raises(ValueError, match="size limit"):
        url_validator.fetch("https://example.com/", 4, 2)


def test_large_website_completes_with_partial_body_warning(monkeypatch):
    monkeypatch.setenv("ALLOWED_HOSTS", "*")
    monkeypatch.setenv("WEBSITE_MAX_BYTES", "70000")
    headers = Message()
    headers["Content-Type"] = "text/html"
    big = b'<script src="http://cdn.example.org/a.js"></script>' + b"x" * 200_000
    calls = []

    def fake_fetch(url, limit, timeout, truncate=False):
        calls.append((limit, truncate))
        return 200, headers, big[:limit]

    monkeypatch.setattr(website_scanner, "fetch", fake_fetch)
    result = website_scanner.collect("https://example.com/")
    assert calls == [(70000, True)] and result["truncated"] and result["bytes"] == 70000
    assert result["mixed_content"] == 1  # the analysed part was still checked


def test_mixed_resolution_denied(monkeypatch):
    answers = [(None, None, None, None, (ip, 443)) for ip in ("1.1.1.1", "169.254.169.254")]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: answers)
    with pytest.raises(ValueError, match="restricted"):
        url_validator._resolve("example.com", 1)


def test_dns_failure_then_recovery(monkeypatch):
    dns = MagicMock(side_effect=[socket.gaierror(), [(None, None, None, None, ("1.1.1.1", 443))]])
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    with pytest.raises(ValueError, match="DNS lookup failed"):
        url_validator._resolve("example.com", 1)
    assert url_validator._resolve("example.com", 1) == "1.1.1.1"


@pytest.mark.parametrize("exception,expected", [
    (socket.timeout, "connection timed out"),
    (PermissionError, "Outbound HTTPS access denied"),
    (ConnectionRefusedError, "connection refused"),
    (ConnectionResetError, "connection interrupted"),
])
def test_transport_errors_hide_connection_details(monkeypatch, exception, expected):
    monkeypatch.setattr(url_validator, "_resolve", lambda *args: "1.1.1.1")
    monkeypatch.setattr(url_validator.ssl, "create_default_context", MagicMock())
    raw = MagicMock()
    failure = exception("sensitive details")
    if exception is PermissionError:
        failure.winerror = 10013
    raw.__enter__.return_value.connect.side_effect = failure
    monkeypatch.setattr(socket, "socket", lambda *args: raw)
    with pytest.raises(ValueError, match=expected) as error:
        url_validator.fetch("https://example.com/", 4, 1)
    assert "sensitive" not in str(error.value)
    if exception is PermissionError:
        assert "Windows 10013" in str(error.value)


@pytest.mark.parametrize("status,body,error", [(302, b"", "Redirect"), (200, b"12345", "size")])
def test_pinning_and_limits(monkeypatch, status, body, error):
    dns = MagicMock(return_value=[(None, None, None, None, ("1.1.1.1", 443))])
    raw = MagicMock()
    context = MagicMock()
    response = MagicMock()
    response.__enter__.return_value.status = status
    response.__enter__.return_value.headers = Message()
    response.__enter__.return_value.read.return_value = body
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    monkeypatch.setattr(socket, "socket", lambda *a: raw)
    monkeypatch.setattr(url_validator.ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(url_validator.http.client, "HTTPResponse", lambda _: response)
    with pytest.raises(ValueError, match=error):
        url_validator.fetch("https://example.com/", 4, 2)
    dns.assert_called_once()
    raw.__enter__.return_value.connect.assert_called_once_with(("1.1.1.1", 443))
    assert context.wrap_socket.call_args.kwargs["server_hostname"] == "example.com"


def test_repository_filters(monkeypatch):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zip_file:
        link = zipfile.ZipInfo("root/link.py")
        link.external_attr = stat.S_IFLNK << 16
        zip_file.writestr(link, "app.py")
        for name in ("../unsafe.py", "node_modules/x.js", "secrets.json", "large.py", ".env"):
            zip_file.writestr(f"root/{name}", "content" if name != "large.py" else "x" * 50)
        zip_file.writestr("root/binary.py", b"\0")
        zip_file.writestr("root/app.py", "# 日本語")
    monkeypatch.setenv("MAX_FILE_BYTES", "20")
    monkeypatch.setattr(github_scanner, "fetch", lambda *a: (200, Message(), archive.getvalue()))
    files, coverage = github_scanner.collect("owner/project")
    assert files == {"app.py": "# 日本語"}
    assert coverage["skipped"] == 7
    assert coverage["skip_reasons"]["Unsafe archive entry"] == 2
    assert coverage["skip_reasons"]["Excluded file"] == 1
    assert "Restricted archive entry 6" in coverage["sensitive_files"]


@pytest.mark.parametrize("name", ["root/../x", "root//x", "root/\x00x", "root/a\\b", "root/\ta",
                                  "root/" + "x" * 236])
def test_unsafe_original_zip_names(name):
    assert github_scanner._policy(zipfile.ZipInfo(name)) == "unsafe"


def test_page_evidence_and_minimization(monkeypatch):
    headers = Message()
    headers["Content-Type"] = "text/html"
    headers["Set-Cookie"] = "session=private; HttpOnly; Secure; SameSite=Strict"
    headers["Set-Cookie"] = "language=private"
    headers["Strict-Transport-Security"] = "max-age=120"
    body = b'<script src="//www.googletagmanager.com/private"></script><img src="http://example.com">'
    monkeypatch.setattr(website_scanner, "fetch", lambda *a: (200, headers, body))
    result = website_scanner.collect("https://example.com")
    assert result["mixed_content"] == result["third_party_scripts"] == result["tracking_scripts"] == 1
    assert result["cookies_without_secure"] == result["cookies_without_httponly"] == 1
    assert result["cookies_without_samesite"] == 1
    assert result["headers"]["strict-transport-security"] and "private" not in str(result)
