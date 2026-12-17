"""Offline checks for the boundary between local review and exported evidence."""
import json
from pathlib import Path

import pytest

import orchestrator
import review
from scanners import secrets


@pytest.mark.parametrize("path", ["demo.py", "demo.js", "demo.html", "demo.yml", "Dockerfile"])
def test_export_excludes_arbitrary_input_and_ai_payload_is_minimal(path):
    marker = "PRIVATE_FIXTURE_VALUE"
    sample = (Path(__file__).resolve().parents[2] / "demo_project/app.py").read_text(encoding="utf8")
    rows, _ = review.analyze({"app.py": sample, path: "# " + marker})
    assert rows and marker not in json.dumps(rows)
    assert all(marker not in (row["snippet"] or "") for row in rows)
    selected = {}
    for i, row in enumerate(rows):
        key = f"sample-{i}"
        selected[key] = dict(row, id=key, evidence=marker, snippet=marker, file=marker)
    payload = orchestrator.payload(selected)
    assert marker not in payload
    assert all(set(item) == {"id", "rule", "category", "severity", "confidence"}
               for item in json.loads(payload))


@pytest.mark.parametrize("label", ["password", "api_key", "token", "client_secret"])
def test_demo_excerpts_omit_sensitive_assignments_and_keep_ordinary_text(label):
    marker = "PRIVATE_FIXTURE_VALUE"
    line = f"{label} = '{marker}'"
    assert marker not in secrets.redact(line)
    assert review.sample_snippet(line, "mutable_default") is None
    assert review.sample_snippet("count = 42", "mutable_default") == "count = 42"


@pytest.mark.parametrize("line", [
    "widget @ https://private.invalid/lib",
    "git+ssh://private.invalid/lib",
    "widget==2.0 # private.invalid",
    "widget==2.0 ; private.invalid",
    "widget==2.0\nprivate.invalid",
])
def test_manifest_evidence_does_not_echo_urls_or_trailing_text(line):
    assert "private.invalid" not in review.declaration_evidence(line, "Dependency")
    assert "widget==2.0" in review.declaration_evidence("widget==2.0", "Dependency")
