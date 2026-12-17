// Convert the Markdown audit report to plain text or a PDF file, in the browser, with no dependencies.
// The PDF uses the standard Helvetica/Courier fonts (WinAnsi), so characters outside that set are
// replaced with close ASCII equivalents or "?".

const inline = (s) => s
  .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
  .replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, t, u) => (t === u ? t : `${t} (${u})`))
  .replace(/\*\*([^*]+)\*\*/g, "$1")
  .replace(/__([^_]+)__/g, "$1")
  .replace(/`([^`]+)`/g, "$1")
  .replace(/(^|\s)\*([^*\s][^*]*)\*(?=\s|$)/g, "$1$2");

// Parse Markdown into typed lines shared by both exporters.
export function parse(md) {
  const out = [];
  let code = false;
  for (const raw of String(md).replace(/\r\n?/g, "\n").split("\n")) {
    if (/^\s*```/.test(raw)) { code = !code; continue; }
    if (code) { out.push({ kind: "code", text: raw }); continue; }
    const h = raw.match(/^(#{1,6})\s+(.*)$/);
    if (h) { out.push({ kind: "h" + Math.min(h[1].length, 3), text: inline(h[2]).trim() }); continue; }
    if (/^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$/.test(raw)) continue; // table separator
    if (/^\s*\|.*\|\s*$/.test(raw)) {
      const cells = raw.trim().replace(/^\||\|$/g, "").split("|").map((c) => inline(c.trim()));
      out.push({ kind: "row", text: cells.join("  ·  ") });
      continue;
    }
    if (/^\s*([-*_]\s*){3,}$/.test(raw)) { out.push({ kind: "rule", text: "" }); continue; }
    const li = raw.match(/^(\s*)([-*+]|\d+\.)\s+(.*)$/);
    if (li) {
      const bullet = /\d/.test(li[2]) ? li[2] : "•";
      out.push({ kind: "li", indent: Math.min(3, Math.floor(li[1].length / 2)), bullet, text: inline(li[3]) });
      continue;
    }
    if (/^\s*>\s?/.test(raw)) { out.push({ kind: "p", text: inline(raw.replace(/^\s*>\s?/, "")) }); continue; }
    out.push({ kind: raw.trim() ? "p" : "blank", text: inline(raw.trim()) });
  }
  return out;
}

export function plainText(md) {
  const lines = [];
  for (const l of parse(md)) {
    if (l.kind === "h1") lines.push("", l.text.toUpperCase(), "=".repeat(Math.min(78, l.text.length)));
    else if (l.kind === "h2") lines.push("", l.text, "-".repeat(Math.min(78, l.text.length)));
    else if (l.kind === "h3") lines.push("", l.text);
    else if (l.kind === "li") lines.push("  ".repeat(l.indent) + (l.bullet === "•" ? "- " : l.bullet + " ") + l.text);
    else if (l.kind === "code") lines.push("    " + l.text);
    else if (l.kind === "rule") lines.push("-".repeat(40));
    else lines.push(l.text);
  }
  return lines.join("\n").replace(/\n{3,}/g, "\n\n").trim() + "\n";
}

// ---------- PDF ----------

// Helvetica advance widths (1/1000 em) for ASCII 32..126.
const HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556,
  556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
  500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
  333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556,
  500, 722, 500, 500, 500, 334, 260, 334, 584];

// Unicode → WinAnsi byte (only the characters that differ from Latin-1), plus ASCII fallbacks.
const WIN = { "€": 128, "‚": 130, "„": 132, "…": 133, "‘": 145, "’": 146, "“": 147, "”": 148, "•": 149, "–": 150,
  "—": 151, "™": 153 };
const FALLBACK = { "→": "->", "←": "<-", "↓": "v", "↑": "^", "≥": ">=", "≤": "<=", "≠": "!=", "✓": "v", "✔": "v",
  "✗": "x", "×": "x", "−": "-", " ": " ", "\t": "    " };

function winAnsi(text) {
  let out = "";
  for (const ch of String(text)) {
    if (FALLBACK[ch]) { out += FALLBACK[ch]; continue; }
    const code = ch.codePointAt(0);
    if (WIN[ch]) out += String.fromCharCode(WIN[ch]);
    else if (code >= 32 && code < 127) out += ch;
    else if (code >= 160 && code < 256) out += ch;
    else out += "?";
  }
  return out;
}

const charWidth = (c, font) => {
  if (font === "F3") return 600;
  const code = c.charCodeAt(0);
  const w = code >= 32 && code < 127 ? HELV[code - 32] : 556;
  return font === "F2" ? w * 1.06 : w;
};
const textWidth = (s, font, size) => [...s].reduce((sum, c) => sum + charWidth(c, font), 0) * size / 1000;

function wrap(text, font, size, max) {
  const words = text.split(/(\s+)/);
  const lines = [];
  let line = "";
  for (const word of words) {
    const next = line + word;
    if (textWidth(next, font, size) <= max || !line.trim()) {
      // A single word longer than the line: hard-break it.
      if (textWidth(next, font, size) > max && !line.trim()) {
        let piece = "";
        for (const c of next) {
          if (textWidth(piece + c, font, size) > max) { lines.push(piece); piece = ""; }
          piece += c;
        }
        line = piece;
      } else line = next;
    } else {
      lines.push(line.trimEnd());
      line = word.trimStart();
    }
  }
  if (line.trim() || !lines.length) lines.push(line.trimEnd());
  return lines;
}

const esc = (s) => s.replace(/[\\()]/g, (c) => "\\" + c)
  .replace(/[\x80-\xff]/g, (c) => "\\" + c.charCodeAt(0).toString(8).padStart(3, "0"));

const STYLE = {
  h1: { font: "F2", size: 18, before: 6, after: 8, color: "0.106 0.227 0.42" },
  h2: { font: "F2", size: 13.5, before: 12, after: 4, color: "0.106 0.227 0.42" },
  h3: { font: "F2", size: 11, before: 8, after: 2, color: "0.059 0.373 0.361" },
  p: { font: "F1", size: 9.5, before: 0, after: 2.5 },
  li: { font: "F1", size: 9.5, before: 0, after: 1.5 },
  row: { font: "F1", size: 9, before: 0, after: 1.5 },
  code: { font: "F3", size: 8.5, before: 0, after: 0.5 },
};

export function pdfBytes(md, { title = "CodeShield AI audit report", date = new Date() } = {}) {
  const W = 595.28, H = 841.89, M = 50, BOTTOM = 56;
  const pages = [];
  let ops = [], y = H - M;
  const newPage = () => { if (ops.length) pages.push(ops); ops = []; y = H - M; };
  const ensure = (h) => { if (y - h < BOTTOM) newPage(); };
  const put = (text, font, size, x, color) => {
    ops.push(`BT ${color || "0.118 0.169 0.165"} rg /${font} ${size} Tf ${x.toFixed(2)} ${y.toFixed(2)} Td (${esc(text)}) Tj ET`);
  };

  for (const l of parse(md)) {
    if (l.kind === "blank") { y -= 5; continue; }
    if (l.kind === "rule") {
      ensure(10); y -= 4;
      ops.push(`0.85 0.82 0.75 RG 0.6 w ${M} ${y.toFixed(2)} m ${(W - M).toFixed(2)} ${y.toFixed(2)} l S`);
      y -= 6; continue;
    }
    const s = STYLE[l.kind] || STYLE.p;
    const lead = s.size * 1.32;
    const indent = l.kind === "li" ? 12 + l.indent * 12 : l.kind === "code" ? 8 : 0;
    const text = winAnsi(l.text);
    const lines = l.kind === "code" ? wrap(text, s.font, s.size, W - 2 * M - indent)
      : wrap(text, s.font, s.size, W - 2 * M - indent);
    y -= s.before;
    ensure(lead * Math.min(lines.length, 2) + (l.kind.startsWith("h") ? lead : 0)); // keep headings with text
    lines.forEach((line, i) => {
      ensure(lead);
      y -= lead * (i === 0 ? 0.8 : 1);
      if (l.kind === "li" && i === 0) put(winAnsi(l.bullet), "F1", s.size, M + indent - 10);
      if (l.kind === "code") ops.push(`0.957 0.937 0.902 rg ${M} ${(y - 2.5).toFixed(2)} ${(W - 2 * M).toFixed(2)} ${lead.toFixed(2)} re f`);
      put(line, s.font, s.size, M + indent, s.color);
    });
    y -= lead * 0.2 + s.after;
    if (l.kind === "h1") { ops.push(`0.106 0.227 0.42 RG 1.2 w ${M} ${(y + 2).toFixed(2)} m ${(W - M).toFixed(2)} ${(y + 2).toFixed(2)} l S`); y -= 4; }
  }
  newPage();

  // Footer on every page.
  const stamp = winAnsi(`${title} · ${date.toISOString().slice(0, 10)}`);
  pages.forEach((p, i) => {
    p.push(`BT 0.42 0.47 0.46 rg /F1 8 Tf ${M} 30 Td (${esc(stamp)}) Tj ET`);
    const label = `Page ${i + 1} of ${pages.length}`;
    p.push(`BT 0.42 0.47 0.46 rg /F1 8 Tf ${(W - M - textWidth(label, "F1", 8)).toFixed(2)} 30 Td (${label}) Tj ET`);
  });

  // Assemble objects: 1 catalog, 2 pages, 3-5 fonts, 6 info, then page + content pairs.
  const objects = [];
  const kids = pages.map((_, i) => `${7 + i * 2} 0 R`).join(" ");
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${kids}] /Count ${pages.length} >>`;
  objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
  objects[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>";
  objects[5] = "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>";
  objects[6] = `<< /Title (${esc(winAnsi(title))}) /Producer (CodeShield AI) >>`;
  pages.forEach((p, i) => {
    const stream = p.join("\n");
    objects[7 + i * 2] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W} ${H}] ` +
      `/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${8 + i * 2} 0 R >>`;
    objects[8 + i * 2] = `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  });

  let body = "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n";
  const offsets = [];
  for (let n = 1; n < objects.length; n++) {
    offsets[n] = body.length;
    body += `${n} 0 obj\n${objects[n]}\nendobj\n`;
  }
  const xref = body.length;
  body += `xref\n0 ${objects.length}\n0000000000 65535 f \n` +
    offsets.slice(1).map((o) => String(o).padStart(10, "0") + " 00000 n \n").join("") +
    `trailer\n<< /Size ${objects.length} /Root 1 0 R /Info 6 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  const bytes = new Uint8Array(body.length);
  for (let i = 0; i < body.length; i++) bytes[i] = body.charCodeAt(i) & 0xff;
  return bytes;
}
