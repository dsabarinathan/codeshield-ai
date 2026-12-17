"""Read-only file format checks. Never interpret embedded code or follow links."""
from html.parser import HTMLParser
import json
from pathlib import PurePosixPath
import re
import tomllib


class Markup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.duplicates = 0
        self.elements = 0
        self.missing_alt = 0

    def handle_starttag(self, tag, attrs):
        self.elements += 1
        fields = dict(attrs)
        self.missing_alt += int(tag == "img" and "alt" not in fields)
        value = fields.get("id")
        if value and "{{" not in value:
            self.duplicates += int(value in self.ids)
            self.ids.add(value)


def markdown(text):
    headings = 0
    fence = None
    for line in text.splitlines():
        stripped = line.lstrip(" ")
        if len(line) - len(stripped) > 3:
            continue
        if fence:
            if stripped.startswith(fence) and not stripped.rstrip().strip(fence[0]):
                fence = None
            continue
        match = re.match(r"^`{3,}|^~{3,}", stripped)
        if match:
            fence = match.group()
        elif re.match(r"^#{1,6}\s+", stripped):
            headings += 1
    status = "possible unclosed code fence" if fence else "no open code fence"
    return f"Markdown · {headings} headings · {status}"


def inspect_format(path, data):
    """Return only aggregate details. Input content and parser errors stay local."""
    name = PurePosixPath(path).name.lower()
    if b"\0" in data:
        return None
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    try:
        if name.endswith((".md", ".markdown")):
            return markdown(text)
        if name.endswith((".html", ".htm")):
            page = Markup()
            page.feed(text)
            page.close()
            return (f"HTML · {page.elements} elements · {page.duplicates} repeated static IDs"
                    f" · {page.missing_alt} images without alt attributes")
        if name.endswith(".json"):
            json.loads(text)
            return "JSON · parsed"
        if name.endswith(".lock") and text.lstrip().startswith(("{", "[")):
            try:
                json.loads(text)
                return "JSON · parsed"
            except json.JSONDecodeError:
                # TOML headers and arrays of tables also begin with an opening bracket.
                pass
        if name.endswith((".toml", ".lock")):
            document = tomllib.loads(text)
            packages = document.get("package")
            if isinstance(packages, list):
                unit = "record" if len(packages) == 1 else "records"
                return f"TOML · parsed · {len(packages)} package {unit}"
            return "TOML · parsed"
        if name == ".gitignore":
            rules = sum(1 for line in text.splitlines() if line.strip() and not line.startswith("#"))
            return f"Git ignore file · {rules} non-comment lines"
        return f"UTF-8 text · {len(text.splitlines())} lines"
    except (ValueError, RecursionError, OverflowError, AssertionError):
        return "Format could not be parsed with the selected parser"
