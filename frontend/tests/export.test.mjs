import test from "node:test";
import assert from "node:assert/strict";
import { parse, pdfBytes, plainText } from "../src/reportExport.mjs";

const md = `# CodeShield AI report

## Findings

| Severity | Finding |
|---|---|
| high | **SQL injection** in \`app.py\` |

- Fix with [parameterized queries](https://owasp.org/x) → safer
1. Rotate the key

\`\`\`
cursor.execute(f"SELECT {x}")
\`\`\`
`;

const latin1 = (bytes) => Array.from(bytes, (b) => String.fromCharCode(b)).join("");

test("plain text strips markdown syntax", () => {
  const txt = plainText(md);
  assert.match(txt, /CODESHIELD AI REPORT\n=+/);
  assert.match(txt, /high  ·  SQL injection in app\.py/);
  assert.match(txt, /- Fix with parameterized queries \(https:\/\/owasp\.org\/x\) → safer/);
  assert.match(txt, / {4}cursor\.execute/);
  assert.doesNotMatch(txt, /\*\*|`|\|---/);
});

test("parse classifies headings, rows, list items and code", () => {
  const kinds = parse(md).map((l) => l.kind).filter((k) => k !== "blank");
  assert.deepEqual(kinds, ["h1", "h2", "row", "row", "li", "li", "code"]);
});

test("pdf is structurally valid with correct xref offsets", () => {
  const text = latin1(pdfBytes(md, { title: "Test", date: new Date("2026-12-17") }));
  assert.ok(text.startsWith("%PDF-1.4") && text.trimEnd().endsWith("%%EOF"));
  const start = Number(text.match(/startxref\n(\d+)/)[1]);
  assert.equal(text.slice(start, start + 4), "xref");
  const offsets = [...text.slice(start).matchAll(/^(\d{10}) 00000 n $/gm)].map((m) => Number(m[1]));
  offsets.forEach((o, i) => assert.ok(text.startsWith(`${i + 1} 0 obj`, o), `object ${i + 1}`));
  for (const m of text.matchAll(/<< \/Length (\d+) >>\nstream\n/g)) {
    const begin = m.index + m[0].length;
    assert.equal(text.slice(begin + Number(m[1]), begin + Number(m[1]) + 10), "\nendstream");
  }
  assert.match(text, /\(SQL injection in app.py\)|SQL injection/);
  assert.match(text, /->/); // arrow mapped to ASCII
});

test("long reports paginate and non-Latin characters are replaced", () => {
  const long = "# R\n" + Array.from({ length: 400 }, (_, i) => `- item ${i} 日本 ` + "word ".repeat(30)).join("\n");
  const text = latin1(pdfBytes(long));
  const count = Number(text.match(/\/Count (\d+)/)[1]);
  assert.ok(count > 5);
  assert.match(text, new RegExp(`Page ${count} of ${count}`));
  assert.doesNotMatch(text, /日本/);
});
