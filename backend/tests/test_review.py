from pathlib import Path

from review import MAX_FINDINGS, analyze, supported


def test_bundled_sample():
    sample = Path(__file__).resolve().parents[2] / "demo_project" / "app.py"
    findings, warnings = analyze({"app.py": sample.read_text(encoding="utf-8")})
    assert not warnings
    assert {f["rule"] for f in findings} == {
        "mutable_default", "personal_log", "debug_mode", "ignored_exception"
    }
    assert all(f["line"] and f["recommendation"] and f["evidence"] for f in findings)


def test_cleaned_up():
    source = """
DEBUG = False
def record_signup(history=None):
    history = [] if history is None else history
    logging.info("Completed signup")
    return history
"""
    assert analyze({"app.py": source}) == ([], [])
    assert analyze({}) == ([], [])


def test_no_execution_or_sensitive_content():
    source = """raise RuntimeError("never run")
logger.info(f"PRIVATE_MARKER {customer.email}")
print(mask(email))
"""
    findings, warnings = analyze({"signup.py": source})
    assert not warnings and len(findings) == 1
    assert findings[0]["line"] == 2
    assert "PRIVATE_MARKER" not in str(findings)
    assert "customer.email" not in str(findings)


def test_invalid_file_recovery_and_manifest():
    findings, warnings = analyze({
        "broken.py": "def PRIVATE_MARKER(",
        "package.json": '{"dependencies":{"widget":"*"}}',
        "requirements.txt": "# note\nwidget==1.0\nother\n",
        "計算.py": "x = 1 / 0",
    })
    assert len(warnings) == 1 and "PRIVATE_MARKER" not in str(warnings)
    assert [(f["rule"], f["line"]) for f in findings] == [
        ("floating_dependency", 1), ("floating_dependency", 3), ("zero_divisor", 1)
    ]
    assert supported("web/package.json") and not supported("web/package-lock.json")


def test_bounded_results():
    findings, warnings = analyze({"file.py": "DEBUG = True\n" * (MAX_FINDINGS + 1)})
    assert len(findings) == MAX_FINDINGS and warnings
