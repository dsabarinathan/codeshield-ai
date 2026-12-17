"""Inspect static markup only. No script execution or external resource requests."""
from html.parser import HTMLParser


class _Accessibility(HTMLParser):
    def __init__(self):
        super().__init__()
        self.language = False
        self.images = []
        self.frames = []
        self.controls = []
        self.label_ids = set()
        self.label_depth = 0
        self.template_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag == "template":
            self.template_depth += 1
        if self.template_depth:
            return
        a = {key: (value or "").strip() for key, value in attrs}
        if tag == "html":
            self.language |= bool(a.get("lang") or a.get("xml:lang"))
        if tag == "label":
            self.label_depth += 1
            if a.get("for"):
                self.label_ids.add(a["for"])
        if "hidden" in a or a.get("aria-hidden", "").lower() == "true":
            return
        if a.get("aria-label") or a.get("aria-labelledby") or a.get("title"):
            return
        line = self.getpos()[0]
        if tag == "img" and "alt" not in a and a.get("role", "").lower() not in {"none", "presentation"}:
            self.images.append(line)
        if tag == "iframe" and a.get("role", "").lower() not in {"none", "presentation"}:
            self.frames.append(line)
        if tag == "input" and a.get("type", "").lower() in {"hidden", "button", "submit", "reset", "image"}:
            return
        if tag in {"input", "select", "textarea"} and not self.label_depth:
            self.controls.append((line, a.get("id")))

    def handle_endtag(self, tag):
        if tag == "template":
            self.template_depth = max(0, self.template_depth - 1)
        elif not self.template_depth and tag == "label":
            self.label_depth = max(0, self.label_depth - 1)


def review(html: str) -> list[dict[str, str]]:
    """Return grouped review prompts with one-based source lines, without page content."""
    page = _Accessibility()
    page.feed(html)
    page.close()
    findings = []
    if not page.language:
        findings.append({
            "title": "Document language missing",
            "evidence": "No nonempty lang or xml:lang attribute on the HTML root.",
            "fix": "Set lang on the html element to the main language of the page.",
        })

    def add(lines, title, fix):
        if lines:
            examples = ", ".join(map(str, sorted(set(lines))[:5]))
            findings.append({"title": title, "evidence": f"{len(lines)} element(s) in HTML. Source line(s) include {examples}.", "fix": fix})

    add(page.images, "Images without alt text or another explicit name",
        'Add meaningful alt text for informative images and alt="" for decorative images.')
    add(page.frames, "Frames without a title or ARIA name",
        "Give each meaningful iframe a short title describing its content.")
    add([line for line, key in page.controls if key not in page.label_ids],
        "Form controls without an apparent label in the HTML",
        "Verify the rendered accessible name and associate a visible label using for and a unique control id.")
    return findings
