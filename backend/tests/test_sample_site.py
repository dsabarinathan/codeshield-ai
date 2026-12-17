"""Real loopback TLS round trip. Test-only routing stays out of the Flask server."""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import os
import json
import socket
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import app
from scanners import url_validator

HOST = "sample.test"


class Page(BaseHTTPRequestHandler):
    hardened = False

    def do_GET(self):
        self.server.calls.append((self.path, self.headers.get("Cookie")))
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Private-Test", "FIXTURE_HEADER_VALUE")
        self.send_header("X-Frame-Options", "FIXTURE_FRAME_VALUE")
        if self.hardened:
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Strict-Transport-Security", "max-age=86400")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Set-Cookie", "sample=discard; Secure; HttpOnly; SameSite=Lax")
        else:
            self.send_header("Set-Cookie", "sample=discard")
        self.end_headers()
        self.wfile.write(b"<!doctype html><title>Sample</title><h1>CodeShield test page</h1><!-- FIXTURE_BODY_VALUE -->")


def setup_tls(folder):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .sign(key, hashes.SHA256()))
    pem, secret = folder / "sample.pem", folder / "key.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    secret.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                       serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(pem, secret)
    secret.unlink()
    client = ssl.create_default_context(cafile=str(pem))
    return server, client


def test_real_https(tmp_path, monkeypatch):
    server_tls, client_tls = setup_tls(tmp_path)
    with HTTPServer(("127.0.0.1", 0), Page) as server:
        server.socket = server_tls.wrap_socket(server.socket, server_side=True)
        server.calls = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Route only this test domain to the ephemeral listener. Keep TLS verification on.
            def resolve(host, timeout):
                assert host == HOST
                return "127.0.0.1"
            connect = socket.socket.connect
            def local_only(sock, addr):
                assert addr == ("127.0.0.1", 443)
                return connect(sock, server.server_address)
            monkeypatch.setattr(url_validator, "_resolve", resolve)
            monkeypatch.setattr(socket.socket, "connect", local_only)
            monkeypatch.setattr(ssl, "create_default_context", lambda: client_tls)
            monkeypatch.setenv("ALLOWED_HOSTS", HOST)
            client = app.app.test_client()
            for hardened in (False, True):
                monkeypatch.setattr(Page, "hardened", hardened)
                job = client.post("/api/scan", json=dict(mode="website",
                    website_url="https://" + HOST, authorized=True)).json
                key = job["scan_id"]
                for _ in range(200):
                    result = client.get("/api/scan/" + key).json
                    if result["status"] in ("completed", "failed"):
                        break
                    time.sleep(.03)
                assert result["status"] == "completed", result["errors"]
                evidence = result["coverage"]["website"]
                assert evidence["status"] == 200 and evidence["tls_valid"] and evidence["html"]
                assert len(result["findings"]) == (0 if hardened else 7)
                report = client.get("/api/report/" + key).data
                for marker in ("discard", "FIXTURE_HEADER_VALUE", "FIXTURE_FRAME_VALUE", "FIXTURE_BODY_VALUE"):
                    assert marker not in json.dumps(result) and marker.encode() not in report
                assert evidence["headers"]["x-frame-options"] is True
                label = "after" if hardened else "before"
                print(label, evidence, len(result["findings"]))
                if os.getenv("SAVE_SAMPLE_REPORTS") == "1":
                    dest = Path(__file__).resolve().parents[2] / "evidence"
                    dest.mkdir(exist_ok=True)
                    public = dest.parent / "frontend" / "public"
                    public.mkdir(parents=True, exist_ok=True)
                    (public / f"website-{label}.json").write_text(
                        json.dumps(result, indent=2), encoding="utf8")
                    (dest / f"website-{label}.md").write_bytes(
                        b"> Controlled HTTPS test on loopback using a temporary test certificate. "
                        b"Test routing replaces public DNS. No external site was contacted.\n\n" + report)
                    (public / f"website-{label}.md").write_bytes(
                        (dest / f"website-{label}.md").read_bytes())
            assert server.calls == [("/", None), ("/", None)]
        finally:
            server.shutdown()
            thread.join()
