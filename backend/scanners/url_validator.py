"""Target validation (optional allowlists) and one-shot, address-pinned HTTPS transport."""

import http.client
import ipaddress
import os
import re
import socket
import ssl
import threading
import time
from email.message import Message
from urllib.parse import urlsplit

_DNS_SLOTS = threading.BoundedSemaphore(4)


class RedirectBlocked(ValueError):
    def __init__(self, status, location=None, reason=None):
        self.status = status
        self.location = location
        super().__init__(reason or f"Redirect (HTTP {status}) could not be followed safely.")


def _allowed(name: str) -> set[str]:
    return {item.strip().lower() for item in os.getenv(name, "").split(",") if item.strip()}


def open_targets(name: str) -> bool:
    """Any public target is allowed only when the list explicitly contains '*'. A blank or missing
    setting allows nothing. Private, loopback, link-local and metadata addresses stay blocked in _resolve()."""
    return "*" in _allowed(name)


def validate_github(url: str) -> str:
    """Return an owner/repository pair or raise ValueError. Extra paths such as /tree/main are ignored."""
    pattern = r"https?://(?:www\.)?github\.com/([a-z0-9-]{1,39}/[a-z0-9_.-]{1,104})(?:/[^\s?#]*)?/?(?:[?#]\S*)?"
    match = re.fullmatch(pattern, url.strip(), re.I | re.ASCII) if isinstance(url, str) else None
    if not match:
        raise ValueError("Use https://github.com/owner/repository.")
    repo = match[1].lower().removesuffix(".git")
    if repo.split("/")[1] in ("", ".", ".."):
        raise ValueError("Use https://github.com/owner/repository.")
    if not open_targets("ALLOWED_REPOS") and repo not in _allowed("ALLOWED_REPOS"):
        raise ValueError("Repository is not in ALLOWED_REPOS. Set ALLOWED_REPOS=* to allow any public repository.")
    return repo


# Path and query may use ordinary URL characters, but never whitespace, CR/LF or quotes,
# so the request line cannot be split.
_URL = re.compile(r"https://([a-z0-9.-]{1,253})(?::443)?(/[A-Za-z0-9/_.~%!$&'()*+,;=:@-]*)?"
                  r"(\?[A-Za-z0-9/_.~%!$&'()*+,;=:@?-]*)?(?:#.*)?", re.I | re.ASCII)


def validate_website(url: str) -> str:
    """Return a safe HTTPS URL. DNS is checked immediately before every connection."""
    if not isinstance(url, str) or len(url) > 1024:
        raise ValueError("Supply a valid website URL.")
    match = _URL.fullmatch(url.strip())
    if not match:
        raise ValueError("Use an https:// URL on port 443 without a username or password.")
    host = match[1].lower().rstrip(".")
    path = match[2] or "/"
    query = match[3] or ""
    if (not re.fullmatch(r"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}", host)
            or host.endswith((".local", ".localhost", ".internal"))
            or "//" in path or set(path.split("/")) & {".", ".."}):
        raise ValueError("A public hostname and a safe URL path are required.")
    if not open_targets("ALLOWED_HOSTS") and host not in _allowed("ALLOWED_HOSTS"):
        raise ValueError("Website is not in ALLOWED_HOSTS. Set ALLOWED_HOSTS=* to allow any public website.")
    return f"https://{host}{path}{query}"


def _resolve(host: str, timeout: float) -> str:
    """Check every DNS answer and pin one public IPv4 address."""
    addresses = []

    def lookup() -> None:
        try:
            answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            addresses.extend(ipaddress.ip_address(item[4][0]) for item in answers)
        except OSError:
            addresses.clear()
        finally:
            _DNS_SLOTS.release()

    if not _DNS_SLOTS.acquire(blocking=False):
        raise ValueError("DNS capacity reached. Please retry.")
    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive() or not addresses:
        raise ValueError("DNS lookup failed or timed out.")
    if any(not ip.is_global or ip.is_reserved or ip.is_multicast or ip.is_link_local
           or ip.is_loopback or ip.is_unspecified for ip in addresses):
        raise ValueError("Destination resolved to a restricted address.")
    for ip in addresses:
        if ip.version == 4:
            return str(ip)
    raise ValueError("This prototype requires a public IPv4 address.")


def fetch(url: str, limit: int, timeout: int, truncate: bool = False) -> tuple[int, Message, bytes]:
    """Fetch once without redirects, proxies, credentials, retries or decompression.
    With truncate=True a body larger than limit is cut to limit bytes instead of failing
    (used for web pages, never for archives)."""
    target = urlsplit(url)
    host = target.hostname
    deadline = time.monotonic() + timeout
    address = _resolve(host, min(4, timeout))
    stage = "connection"
    try:
        context = ssl.create_default_context()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(max(0.1, deadline - time.monotonic()))
            raw.connect((address, 443))
            stage = "TLS handshake"
            with context.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False) as tls:
                def interrupt() -> None:
                    try:
                        tls.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        return

                timer = threading.Timer(max(0, deadline - time.monotonic()), interrupt)
                timer.daemon = True
                timer.start()
                try:
                    tls.do_handshake()
                    stage = "request"
                    resource = (target.path or "/") + ("?" + target.query if target.query else "")
                    request = (f"GET {resource} HTTP/1.1\r\nHost: {host}\r\n"
                               "User-Agent: CodeShield/1.0\r\nAccept-Encoding: identity\r\n"
                               "Connection: close\r\n\r\n")
                    tls.sendall(request.encode("ascii"))
                    stage = "response headers"
                    with http.client.HTTPResponse(tls) as response:
                        response.begin()
                        if 300 <= response.status < 400:
                            raise RedirectBlocked(response.status, response.headers.get("Location"))
                        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                            raise ValueError("Compressed HTTP responses are unsupported.")
                        length = response.length
                        stage = "download"
                        data = response.read(limit + 1)
                        if len(data) > limit:
                            if not truncate:
                                raise ValueError("Download exceeds the configured size limit.")
                            return response.status, response.headers, data[:limit]
                        if time.monotonic() >= deadline or (length is not None and length != len(data)):
                            raise ValueError("Download timed out or was interrupted.")
                        return response.status, response.headers, data
                finally:
                    timer.cancel()
    except ssl.SSLCertVerificationError:
        raise ValueError("TLS certificate validation failed.") from None
    except PermissionError as exc:
        code = " (Windows 10013)" if getattr(exc, "winerror", None) == 10013 else ""
        raise ValueError(f"Outbound HTTPS access denied{code}. Check the server's network permissions.") from None
    except TimeoutError:
        raise ValueError(f"HTTPS {stage} timed out. Try again later.") from None
    except ConnectionRefusedError:
        raise ValueError("HTTPS connection refused.") from None
    except ssl.SSLError:
        raise ValueError(f"TLS failed during the {stage}.") from None
    except (OSError, http.client.HTTPException):
        if time.monotonic() >= deadline:
            raise ValueError(f"HTTPS {stage} timed out. Try again later.") from None
        raise ValueError(f"HTTPS {stage} interrupted. Check the server's connection.") from None
