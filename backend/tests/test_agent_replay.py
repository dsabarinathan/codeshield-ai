"""Replay real model answers through the real Anthropic SDK code path.

Each fixtures/agent_review_<target>.json holds a real live audit (labels only) of one of the test targets
(two GitHub repositories, two websites) and the answers that separate Claude Sonnet agents, each loaded
with its role's skill, gave to the exact requests the app sends. Recorded with tests/agent_harness.py.
"""
import asyncio
import copy
import json
from pathlib import Path

import anthropic
import httpx
import pytest

import orchestrator

FIXTURES = sorted((Path(__file__).parent / "fixtures").glob("agent_review_*.json"))
LABEL_KEYS = {"id", "rule", "category", "severity", "confidence"}


@pytest.fixture(params=FIXTURES, ids=lambda p: p.stem.removeprefix("agent_review_"))
def data(request):
    return json.loads(request.param.read_text(encoding="utf-8"))


def test_fixtures_cover_repositories_and_websites():
    sources = {f["source"] for p in FIXTURES for f in json.loads(p.read_text(encoding="utf-8"))["findings"]}
    assert len(FIXTURES) >= 4 and {"github", "website"} <= sources


def test_every_agent_has_a_skill():
    for name in [orchestrator.PLANNER, *orchestrator.ROLES]:
        text = orchestrator.skill(name)
        assert text.startswith("# Skill:") and text in orchestrator.instructions(name, "task")


def _offline_anthropic(monkeypatch, reply):
    sdk = anthropic.AsyncAnthropic

    def offline(**kwargs):
        return sdk(api_key="offline", base_url="https://offline.invalid",
                   http_client=httpx.AsyncClient(transport=httpx.MockTransport(reply)), **kwargs)
    monkeypatch.setattr(anthropic, "AsyncAnthropic", offline)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "offline")


def _message(body, tool_input):
    return httpx.Response(200, json={
        "id": "msg_local", "type": "message", "role": "assistant", "model": body["model"],
        "content": [{"type": "tool_use", "id": "toolu_local", "name": body["tool_choice"]["name"],
                     "input": tool_input}],
        "stop_reason": "tool_use", "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}})


def _scan(data):
    findings = [dict(f, ai_review=None, ai_test_case=None, ai_expected_result=None) for f in data["findings"]]
    threats = copy.deepcopy(data["threats"])
    jobs = list(orchestrator.select(findings, data["categories"], threats, multi_agent=True))
    return findings, threats, jobs


def test_real_agent_answers_through_anthropic_sdk(monkeypatch, data):
    answers = {(a["agent"], tuple(a["ids"])): a["answer"] for a in data["answers"]}
    sent = []

    async def reply(request):
        body = json.loads(request.content)
        sent.append(body)
        agent = body["system"].split("You are the ", 1)[1].split(" agent of", 1)[0]
        ids = tuple(r["id"] for r in json.loads(body["messages"][0]["content"]))
        return _message(body, answers[(agent, ids)])

    _offline_anthropic(monkeypatch, reply)
    findings, threats, jobs = _scan(data)
    completed, warnings = [], []
    asyncio.run(orchestrator.run(findings, data["categories"], threats, completed, warnings, lambda: None, 30,
                                 jobs=jobs))
    assert not warnings, warnings
    assert sorted(completed) == sorted(name for name, _, _ in jobs)
    assert len(sent) == len(data["answers"])
    for body in sent:  # low-cost model, bounded output, labels only, skill loaded
        assert body["model"] == "claude-sonnet-5-5" and body["max_tokens"] <= 1500
        assert all(set(r) == LABEL_KEYS for r in json.loads(body["messages"][0]["content"]))
        assert "# Skill:" in body["system"]
        text = json.dumps(body)
        assert not any(f["file"] and f["file"] in text for f in findings)
        assert not any(f["url"] and f["url"] in text for f in findings)
    reviewed = findings[:orchestrator.REVIEW_LIMIT]
    assert all(f["ai_test_case"] and f["ai_expected_result"] for f in reviewed)
    specialist_ids = {i for name, _, rows in jobs if name not in (orchestrator.PLANNER, "Threat assessment")
                      for i in rows}
    assert all(f["ai_review"] for f in findings if f["id"] in specialist_ids)
    assert any(t.get("origin") == "AI review" for t in threats)


def test_invalid_model_answer_is_rejected(monkeypatch, data):
    async def reply(request):
        body = json.loads(request.content)
        return _message(body, {"items": [{"finding_id": "CS-999", "assessment": "a", "preventive_control": "b",
                                          "likelihood": "low", "scenario": "a", "expected_result": "b"}]})
    _offline_anthropic(monkeypatch, reply)
    findings, threats, jobs = _scan(data)
    warnings = []
    asyncio.run(orchestrator.run(findings, data["categories"], threats, [], warnings, lambda: None, 30, jobs=jobs))
    assert len(warnings) == len(jobs) and all("validation" in w for w in warnings)
    assert not any(f["ai_review"] for f in findings)


def test_api_errors_name_the_setting_without_details(monkeypatch, data):
    async def reply(request):
        return httpx.Response(404, json={"type": "error", "error": {"type": "not_found_error",
                                                                    "message": "PRIVATE_MARKER"}})
    _offline_anthropic(monkeypatch, reply)
    findings, threats, jobs = _scan(data)
    warnings = []
    asyncio.run(orchestrator.run(findings, data["categories"], threats, [], warnings, lambda: None, 30, jobs=jobs))
    assert warnings and all("ANTHROPIC_MODEL" in w for w in warnings) and "PRIVATE_MARKER" not in str(warnings)


@pytest.mark.parametrize("env,provider,model,missing", [
    ({}, None, None, ["ANTHROPIC_API_KEY or OPENAI_API_KEY"]),
    ({"ANTHROPIC_API_KEY": "k"}, "anthropic", "claude-sonnet-5-5", []),
    ({"ANTHROPIC_API_KEY": "k", "ANTHROPIC_MODEL": "claude-haiku-5-5"}, "anthropic", "claude-haiku-5-5", []),
    ({"OPENAI_API_KEY": "k", "OPENAI_MODEL": "gpt-6-mini"}, "openai", "gpt-6-mini", []),
    ({"OPENAI_API_KEY": "k"}, "openai", None, ["OPENAI_MODEL"]),
    ({"ANTHROPIC_API_KEY": "k", "OPENAI_API_KEY": "k", "OPENAI_MODEL": "m", "AI_PROVIDER": "openai"},
     "openai", "m", []),
])
def test_provider_selection(monkeypatch, env, provider, model, missing):
    for key in ("OPENAI_API_KEY", "OPENAI_MODEL"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert (orchestrator.provider(), orchestrator.model_name(), orchestrator.missing_settings()) == \
        (provider, model, missing)
