"""Exercise reporting with an in-memory archive. No external project code is run."""
from email.message import Message
import io
import zipfile

from scanners import github_scanner
from test_workflow import client, submit


def put_archive(monkeypatch, items):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for path, content in items:
            z.writestr("example-main/" + path, content)
    monkeypatch.setattr(github_scanner, "fetch",
                        lambda *args: (200, Message(), buffer.getvalue()))


def test_sample_cutoff(client, monkeypatch):
    items = [(f"module{i}.py", "total = 1") for i in range(20)]
    items.append(("last.py", "def total(values=[]): return len(values)"))
    put_archive(monkeypatch, items)
    monkeypatch.setenv("MAX_FILES", "20")
    limited = submit(client, mode="github")
    assert limited["files_discovered"] == 21
    assert limited["files_analyzed"] == 20
    assert not limited["findings"]
    assert limited["incomplete"]
    assert limited["coverage"]["github"]["skip_reasons"] == {"Scan budget": 1}
    monkeypatch.delenv("MAX_FILES")
    larger = submit(client, mode="github")
    assert larger["files_analyzed"] == 21
    assert not larger["incomplete"]
    assert [row["rule"] for row in larger["findings"]] == ["mutable_default"]


def test_documentation_does_not_generate_findings(client, monkeypatch):
    items = [("main.py", "total = 1")]
    items.extend((f"writeups/A{i:02}.md", "Documented issue") for i in (1,2,3,4,5,7,8,10))
    put_archive(monkeypatch, items)
    scan = submit(client, mode="github")
    assert scan["files_discovered"] == 9
    assert scan["files_analyzed"] == 1
    assert scan["coverage"]["github"]["skipped"] == 8
    assert scan["coverage"]["github"]["archive_entries_checked"] == 9
    assert scan["coverage"]["github"]["skip_reasons"] == {"Documentation only": 8}
    assert not scan["findings"] and not scan["threats"]


def test_account_for_every_entry(client, monkeypatch):
    items = [(f"code{i}.py", "total = 1") for i in range(52)]
    items += [("template.html", "ok"), ("notes.md", "ok"), ("secrets.py", "private"),
              ("invalid.py", "def :"), ("odd.py", b"\0"), ("big.py", "a"*100001)]
    put_archive(monkeypatch, items)
    scan = submit(client, mode="github")
    cov = scan["coverage"]["github"]
    assert scan["incomplete"]
    assert len(cov["scanned"]) == 53 and "template.html" in cov["scanned"]
    assert len(cov["skipped_files"]) == sum(cov["skip_reasons"].values()) == 5
    assert cov["metadata_checked"] == len(items) == cov["files_discovered"]
    assert cov["archive_integrity_passed"] == cov["archive_entries_checked"] == len(items)
    assert "secrets.py" not in str(cov)
    md = client.get("/api/report/" + scan["scan_id"]).text
    table = md.split("## File inventory")[1].split("## Scan errors")[0]
    assert table.count("| `") == len(items)
    assert "secrets.py" not in md


def test_all_existing_rules_to_report(client, monkeypatch):
    put_archive(monkeypatch, [
        ("sample.py", "DEBUG = True\nprint(email)\ndef f(x=[]): return 1/0\ntry: pass\nexcept Exception: pass"),
        ("requirements.txt", "samplelibrary"),
    ])
    scan = submit(client, mode="github")
    assert {row["rule"] for row in scan["findings"]} == {
        "debug_mode", "personal_log", "mutable_default", "zero_divisor",
        "ignored_exception", "floating_dependency"}
    assert len(scan["findings"]) == len(scan["threats"]) == 6
    key = scan["scan_id"]
    assert client.get("/api/scan/" + key + "/findings").json == scan["findings"]
    assert client.get("/api/scan/" + key + "/summary").json["total"] == 6
    report = client.get("/api/report/" + key).text
    top = report.split("## Project details")[0]
    assert "`sample.py:2`" in top and "`requirements.txt:1`" in top
    assert top.count("| CS-") == 6
    for row in scan["findings"]:
        assert f"### {row['id']} " in report
    filtered = submit(client, mode="github", categories=["privacy", "threats"])
    assert [row["rule"] for row in filtered["findings"]] == ["personal_log"]
    assert len(filtered["threats"]) == 1
