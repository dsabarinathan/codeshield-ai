"""Exercise the real audit pipeline with local fixtures and a simulated SDK."""
import asyncio
from collections import Counter
import json
from types import SimpleNamespace

import pytest
import orchestrator
import review
from test_workflow import client, submit


@pytest.fixture
def calls(monkeypatch):
    from agents import Runner, AgentOutputSchema
    assert AgentOutputSchema(orchestrator.TestPlan).json_schema()
    state = SimpleNamespace(log=[], running=0, peak=0, reject=None)

    async def fake(agent, payload, **kwargs):
        rows = json.loads(payload)
        ids = [r["id"] for r in rows]
        assert 1 <= len(ids) <= 8
        assert all(set(r) == {"id", "rule", "category", "severity", "confidence"} for r in rows)
        assert kwargs["max_turns"] == 1 and kwargs["run_config"].tracing_disabled
        state.log.append((agent.name, ids.copy()))
        state.running += 1
        state.peak = max(state.peak, state.running)
        await asyncio.sleep(.01)
        state.running -= 1
        if agent.name == orchestrator.PLANNER:
            if state.reject in ids:
                ids[-1] = "unrecognized"
            items = [dict(finding_id=i, scenario="Use a fixture.", expected_result="Expected outcome.") for i in ids]
        else:
            items = [dict(finding_id=i, assessment="Advice.", preventive_control="Check.", likelihood="low") for i in ids]
        return SimpleNamespace(final_output=agent.output_type(items=items))

    monkeypatch.setenv("OPENAI_API_KEY", "offline")
    monkeypatch.setattr(Runner, "run", fake)
    return state


@pytest.mark.parametrize("mode", ["github", "website", "combined"])
def test_concurrent_planner_and_specialists(client, calls, mode):
    scan = submit(client, mode=mode, ai_consent=True, multi_agent=True)
    assert scan["ai_status"] == "reviewed" and not scan["incomplete"], scan["warnings"]
    assert 2 <= calls.peak <= 4
    rows = scan["findings"]
    assert rows and all(r["ai_review"] and r["ai_test_case"] and r["ai_expected_result"] for r in rows)
    assert scan["ai_coverage"] == dict(total=len(rows), paired=len(rows), selected=len(rows))
    assert set(scan["completed_agents"]) == set(scan["expected_agents"])
    key = scan["scan_id"]
    summary = client.get(f"/api/scan/{key}/summary").json
    assert summary["ai_coverage"] == scan["ai_coverage"]
    md = client.get(f"/api/report/{key}").text
    assert "No tests were executed" in md and "Test planning" in md
    assert md.count("**Proposed test**") == md.count("**Expected result**") == len(rows)


def test_consent_and_no_evidence(client, calls):
    for flags in ({"multi_agent": True}, {"ai_consent": True, "multi_agent": "yes"}):
        resp = client.post("/api/scan", json=dict(mode="website", authorized=True,
                           website_url="https://audit.example", **flags))
        assert resp.status_code == 400
    assert submit(client, mode="github", categories=["privacy"], ai_consent=True,
                  multi_agent=True)["ai_status"] == "no evidence"
    assert not calls.log


def test_real_agent_runner_with_offline_model_transport(client, monkeypatch):
    """Run the installed SDK including serialization and structured output parsing."""
    # Load the SDK before the test client's short polling deadline starts.
    from agents import AgentOutputSchema
    assert AgentOutputSchema(orchestrator.TestPlan).json_schema()
    try:
        import httpx2 as httpx
    except ImportError:
        import httpx
    import openai

    sent = []
    async def reply(request):
        body = json.loads(request.content)
        sent.append(body)
        rows = json.loads(body["input"][0]["content"])
        planning = "expected_result" in json.dumps(body["text"]["format"]["schema"])
        fields = (dict(scenario="Proposed check.", expected_result="Expected outcome.") if planning else
                  dict(assessment="Advice.", preventive_control="Check.", likelihood="low"))
        text = json.dumps({"items": [dict(finding_id=r["id"], **fields) for r in rows]})
        return httpx.Response(200, json={
            "id": "resp_local", "object": "response", "created_at": 1, "status": "completed",
            "model": "test-model", "output": [{"type": "message", "id": "msg_local",
            "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}]}],
        })

    sdk = openai.AsyncOpenAI
    def offline(**kwargs):
        return sdk(api_key="offline", base_url="https://offline.invalid/v1",
                   http_client=httpx.AsyncClient(transport=httpx.MockTransport(reply)), **kwargs)
    monkeypatch.setattr(openai, "AsyncOpenAI", offline)
    monkeypatch.setenv("OPENAI_API_KEY", "offline")
    scan = submit(client, mode="github", categories=["bugs"], ai_consent=True, multi_agent=True)
    assert len(sent) == 2 and all(x["store"] is False for x in sent)
    assert "service.py" not in json.dumps(sent)
    assert scan["ai_status"] == "reviewed", scan["warnings"]
    assert scan["findings"][0]["ai_test_case"] == "Proposed check."
    assert scan["findings"][0]["ai_review"] == "Advice. Check."


@pytest.mark.parametrize("count,reject,paired", [(20, None, 20), (10, "CS-009", 8), (33, None, 32)])
def test_repeated_rule_batches_and_limits(client, calls, monkeypatch, count, reject, paired):
    original = review.analyze
    def repeated(files):
        rows, notes = original(files)
        return [dict(rows[0], line=i + 1) for i in range(count)], notes
    monkeypatch.setattr(review, "analyze", repeated)
    calls.reject = reject
    scan = submit(client, mode="github", categories=["bugs"], ai_consent=True, multi_agent=True)
    limit = min(count, 32)
    assert scan["ai_coverage"] == dict(total=count, selected=limit, paired=paired)
    assert scan["ai_status"] == ("reviewed" if paired == count else "partial")
    assert scan["incomplete"] == (paired != count)
    assert scan["agent_progress"][orchestrator.PLANNER] == dict(assigned=limit, reviewed=paired)
    assert Counter(i for _, ids in calls.log for i in ids) == Counter({r["id"]: 2 for r in scan["findings"][:limit]})
    assert sum(bool(r["ai_review"]) for r in scan["findings"]) == limit
    assert sum(bool(r["ai_test_case"]) for r in scan["findings"]) == paired
