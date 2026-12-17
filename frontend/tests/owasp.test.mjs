import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {coverage, appendix} from "../src/owasp.mjs";
import {plainText, pdfBytes} from "../src/reportExport.mjs";

test("private reference details cannot be restored by any dashboard export", () => {
  for (const reference of [
    "https://example.invalid/ticket?token=PRIVATE_MARKER",
    "see https://example.invalid/ticket#PRIVATE_MARKER",
    "https://user:PRIVATE_MARKER@example.invalid/",
    "Authorization: Bearer PRIVATE_MARKER",
    "api_key=PRIVATE_MARKER",
  ]) {
    const md = appendix(coverage([]), {
      A01: {status:"Reviewed", reference},
      A02: {status:"Reviewed", reference:"Ticket #123"},
    });
    for (const text of [md, plainText(md), Buffer.from(pdfBytes(md)).toString("latin1")]) {
      assert.ok(!text.includes("PRIVATE_MARKER"));
      assert.match(text, /Ticket #123/);
    }
    assert.equal(md.match(/Not assessed/g).length, 9);
  }
});

const saved = label => JSON.parse(readFileSync(new URL("../public/website-"+label+".json",import.meta.url)));
test("explicit category takes precedence and legacy records retain fallback", () => {
  const rows = coverage([{rule:"personal_log",owasp:"A06"}, {rule:"debug_mode"}, {rule:"unknown",owasp:"A10"}]);
  assert.deepEqual(rows.filter(row => row.related.length).map(row => row.id), ["A02","A06","A10"]);
});
test("ten unique categories, no automatic passes", () => {
  const rows = coverage(saved("after").findings);
  assert.equal(new Set(rows.map(r => r.id)).size,10);
  assert.equal(rows.flatMap(r => r.related).length,0);
  assert.equal(appendix(rows,{}).match(/Not assessed/g).length,10);
});
test("seven response observations follow the catalog without duplication", () => {
  const rows=coverage(saved("before").findings);
  assert.deepEqual(rows.filter(r=>r.related.length).map(r=>r.id),["A01","A02"]);
  assert.deepEqual(rows[0].related.map(f=>f.rule), ["cookies_without_samesite"]);
  assert.equal(rows[1].related.length,6);
  assert.equal(new Set(rows.flatMap(r=>r.related.map(f=>f.id))).size,7);
});
test("manual review requires a reference and preserves source findings",()=>{
  const findings=[{id:"CS-001",rule:"personal_log"}];
  const rows=coverage(findings);
  assert.equal(rows[8].related[0].id,"CS-001");
  assert.equal(appendix(rows,{A01:{status:"Reviewed",reference:" "}}).match(/Not assessed/g).length,10);
  const report=appendix(rows,{A01:{status:"Follow-up needed",reference:"Ticket 14"}});
  assert.match(report,/Follow-up needed/);
  assert.match(report,/Ticket 14/);
  assert.equal(report.match(/Not assessed/g).length,9);
  assert.deepEqual(findings,[{id:"CS-001",rule:"personal_log"}]);
});
