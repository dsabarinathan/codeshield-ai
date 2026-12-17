"""Public page check: authorization is required and AI advice works with the Claude backend."""
from email.message import Message

import app as app_module
import public_review
from scanners import url_validator
from test_agent_replay import _message, _offline_anthropic
from test_workflow import client  # noqa: F401  (fixture)

PAGE = b"<html><head><title>T</title></head><body><img src='a.png'><input id='q'></body></html>"


def _html_headers():
    headers = Message()
    headers["Content-Type"] = "text/html; charset=utf-8"
    return headers


def test_page_check_requires_authorization(client, monkeypatch):
    monkeypatch.setattr(app_module, "PUBLIC_DEMO", ("https://audit.example/",))
    calls = []
    monkeypatch.setattr(url_validator, "fetch", lambda url, *a: calls.append(url) or (200, _html_headers(), PAGE))
    assert client.post("/api/page-check", json={"url": "https://audit.example/"}).status_code == 403
    assert client.post("/api/page-check", json={"url": "https://other.example/", "authorized": True}).status_code == 403
    assert not calls  # nothing is fetched before authorization
    response = client.post("/api/page-check", json={"url": "https://audit.example/", "authorized": True})
    assert response.status_code == 200 and calls == ["https://audit.example/"]
    names = [g["name"] for g in response.json["groups"]]
    assert names == ["Accessibility", "Page quality"] and all(g["issues"] for g in response.json["groups"])


def test_page_advice_works_through_anthropic_sdk(monkeypatch):
    seen = []

    def reply(request):
        import json
        body = json.loads(request.content)
        seen.append(body)
        return _message(body, {"guidance": "Check the rendered page with a screen reader."})
    _offline_anthropic(monkeypatch, reply)
    result = public_review.analyze(PAGE, "utf-8", True)
    assert "note" not in result, result.get("note")
    assert [g["advice"] for g in result["groups"]] == ["Check the rendered page with a screen reader."] * 2
    assert {b["tool_choice"]["name"] for b in seen} == {"submit_advice"}
    assert all("a.png" not in str(b["messages"]) for b in seen)  # only rule titles are sent
