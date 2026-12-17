from scanners.format_checks import inspect_format
from test_github_coverage import put_archive
from test_workflow import client, submit


def test_markup_checks_do_not_render_or_return_content():
    result = inspect_format("page.html", b'<img id="a"><div id="a">PRIVATE</div>')
    assert "1 repeated static IDs" in result and "1 images without alt" in result
    assert "PRIVATE" not in result
    result = inspect_format("notes.md", b'# Title\n~~~\n# Ignore\n')
    assert "1 headings" in result and "possible unclosed" in result
    assert "could not" in inspect_format("broken.json", b'{')
    assert "PRIVATE" not in inspect_format("data.json", b'{"key":"PRIVATE"}')


def test_full_inventory_and_large_lock(client, monkeypatch):
    items = [(f"code{i}.py", "total = 1") for i in range(19)]
    items += [("requirements.txt", "widget==2"), ("pyproject.toml", "[project]"),
              ("lockfile.lock", "[[package]]\nname='widget'\n" + "# text\n"*32000),
              (".gitignore", "*.log"), ("package.json", "{}")]
    items += [(f"docs/{i}.md", "# Title") for i in range(8)]
    items += [(f"templates/{i}.html", "<h1>Page</h1>") for i in range(7)]
    items += [(f"__pycache__/mod{i}.pyc", b"\x00\x01") for i in range(11)]
    items += [("secret.py", "PRIVATE"), ("private.md", "# PRIVATE")]
    put_archive(monkeypatch, items)
    scan = submit(client, mode="github")
    cov = scan["coverage"]["github"]
    assert cov["files_discovered"] == cov["archive_integrity_passed"] == 52
    assert cov["files_analyzed"] == 29 and cov["format_checked"] == 10
    assert "pyproject.toml" in cov["scanned"]
    assert all(f"templates/{i}.html" in cov["scanned"] for i in range(7))
    assert cov["skip_reasons"]["Compiled Python cache"] == 11
    assert cov["skip_reasons"]["File policy"] == 2
    assert scan["findings"] == [] and scan["threats"] == []
    report = client.get("/api/report/"+scan["scan_id"]).text
    assert "1 package record" in report and "PRIVATE" not in report
    assert "secret.py" not in report and "private.md" not in report
    assert report.split("## File inventory")[1].count("| `") == 52
