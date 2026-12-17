"""Page quality observations from the supplied static HTML only."""
from html.parser import HTMLParser


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inert = []
        self.ids = {}
        self.duplicates = []
        self.meta = set()
        self.titles = 0
        self.in_title = self.has_title = self.has_h1 = False
        self.previous = 0
        self.skips = []

    def handle_starttag(self, tag, attrs):
        if tag in ("template", "noscript", "svg", "math", "textarea", "iframe"):
            self.inert.append(tag)
        if self.inert:
            return
        line = self.getpos()[0]
        fields = dict(attrs)
        identifier = fields.get("id")
        if identifier:
            if identifier in self.ids:
                self.duplicates.append((self.ids[identifier], line))
            else:
                self.ids[identifier] = line
        if tag == "title":
            self.titles += 1
            self.in_title = True
        elif tag == "meta" and (fields.get("content") or "").strip():
            self.meta.add((fields.get("name") or "").strip().lower())
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            level = int(tag[1])
            self.has_h1 |= level == 1
            if self.previous and level > self.previous + 1:
                self.skips.append(f"h{self.previous} to {tag} at line {line}")
            self.previous = level

    def handle_endtag(self, tag):
        if self.inert:
            if tag == self.inert[-1]:
                self.inert.pop()
        elif tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and data.strip():
            self.has_title = True


def review(html: str) -> list[dict[str, str]]:
    page = _Page()
    page.feed(html)
    page.close()
    issues = []

    def add(title, evidence, fix):
        issues.append(dict(title=title, evidence=evidence, fix=fix))

    if page.titles != 1 or not page.has_title:
        add("Review page title", f"Found {page.titles} title elements in the HTML."
            + ("" if page.has_title else " No title text found."),
            "Include one descriptive title in the document head.")
    if "description" not in page.meta:
        add("Missing page description", "No nonempty meta description found in the HTML.",
            "Summarize the page in a meta description for search previews.")
    if "viewport" not in page.meta:
        add("Missing viewport setting", "No nonempty viewport meta tag found in the HTML.",
            "Set the viewport to width=device-width, initial-scale=1 and test on mobile.")
    if page.duplicates:
        first, repeat = page.duplicates[0]
        add("Duplicate element IDs", f"{len(page.duplicates)} repeated ID occurrences. "
            f"First pair on lines {first} and {repeat}.",
            "Give elements distinct IDs and update references to them.")
    if not page.has_h1:
        add("Missing main heading", "No h1 element found in the HTML.",
            "Use an h1 for the main page heading.")
    if page.skips:
        add("Skipped heading levels", f"{len(page.skips)} jumps. First jump from {page.skips[0]}.",
            "Check the section hierarchy and use consecutive heading levels for nested sections.")
    return issues
