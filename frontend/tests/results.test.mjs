import {after, test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createElement} from "react";
import {renderToStaticMarkup} from "react-dom/server";
import {createServer} from "vite";

const vite = await createServer({
  server: {middlewareMode: true, hmr: false, watch: null},
  optimizeDeps: {noDiscovery: true},
});
after(() => vite.close());
const {default: Results} = await vite.ssrLoadModule("/src/Results.jsx");
const {default: ScanForm, approvalForAudit} = await vite.ssrLoadModule("/src/ScanForm.jsx");

test("AI consent is single-use and bound to scope and model", () => {
  const initial = {authorized:false, ai:false};
  const approved = approvalForAudit(approvalForAudit(initial, "authorize"), "toggleAdvice");
  assert.deepEqual(approved, {authorized:true, ai:true});
  for (const event of ["targetChanged", "submitted"]) {
    assert.deepEqual(approvalForAudit(approved, event), initial);
  }
  for (const event of ["categoriesChanged", "settingsChanged"]) {
    assert.deepEqual(approvalForAudit(approved, event), {authorized:true, ai:false});
  }
});
const sample = label => JSON.parse(readFileSync(new URL("../public/website-"+label+".json",import.meta.url)));
const render = (scan, page="Overview") => renderToStaticMarkup(createElement(Results, {scan, page, notes:{}}));

test("AI sample is separate and requires both settings", () => {
  const form = health => renderToStaticMarkup(createElement(ScanForm, {health}));
  const offline = form({ai_configured:false, ai_missing:["OPENAI_MODEL"]});
  assert.match(offline, /Python before fixes/);
  assert.match(offline, /OPENAI_MODEL/);
  assert.doesNotMatch(offline, /Send sample labels/);
  const configured = form({ai_configured:true, ai_model:"test-model"});
  assert.match(configured, /Send sample labels/);
  assert.match(configured, /Multi-agent review for this audit/);
  assert.match(configured, /Each batch of up to 8 findings is one model call/);
  assert.match(configured, /may incur charges/);
  assert.match(configured, /Python after fixes/);
});

test("a listed public page keeps the full security audit form", () => {
  const saved = globalThis.location;
  globalThis.location = {search: "?website=https://1103-jp.com/"};
  try {
    const html = renderToStaticMarkup(createElement(ScanForm, {health: {
      public_pages: ["https://1103-jp.com/"], open_hosts: true, ai_configured: false}}));
    assert.match(html, /Run page quality review/);
    assert.match(html, /Analysis categories/);
    assert.match(html, /authorized to audit/);
    assert.match(html, /Start Security Audit/);
    assert.match(html, /<button class="link" type="button" disabled="">Run page quality review/);
  } finally {
    globalThis.location = saved;
  }
});

test("partial multi-agent coverage and proposed checks remain distinct from execution", () => {
  const scan = sample("before");
  scan.ai_coverage = {total:7, selected:7, paired:1};
  scan.agent_progress = {"Test planning":{reviewed:1, assigned:7}};
  Object.assign(scan.findings[0], {ai_test_case:"Try a fixture.", ai_expected_result:"Expected outcome."});
  for (const page of ["Overview", "Audit Report"]) {
    const html = render(scan, page);
    assert.match(html, /1 of 7 findings have both/);
    assert.match(html, /Test planning<\/b> · 1 of 7/);
    assert.match(html, /No tests were executed/);
  }
  const findings = render(scan, "Findings");
  assert.match(findings, /Try a fixture/);
  assert.match(findings, /Expected outcome/);
});

test("empty privacy tab distinguishes disabled checks from completed ones", () => {
  const scan = {...sample("after"), category_coverage:{privacy:"Off", compliance:"No applicable input"}};
  const html = render(scan, "Privacy");
  assert.match(html, /Data privacy · Off/);
  assert.match(html, /Compliance risks · No applicable input/);
  assert.doesNotMatch(html, /No matching findings/);
});

test("saved HTTPS reports render and surface classification metadata", () => {
  const before = sample("before");
  const html = render(before);
  assert.match(html, /Download report/); assert.match(html, />Markdown<.*>PDF<.*>Text</s);
  assert.match(html, /CWE-614/);
  assert.match(html, /A02/);
  assert.match(render(before,"OWASP Review"), /A01/);
  assert.match(render(sample("after")), /No selected rule matched/);
});

test("an incomplete redirect cannot look like a checked page", () => {
  const html = render({...sample("after"), coverage:{website:{status:302, response_reviewed:false}},
    category_coverage:{web:"Incomplete"},
    incomplete:true, warnings:["Redirect blocked (HTTP 302)."]});
  assert.match(html, /HTTP 302/);
  assert.match(html, /Coverage is incomplete/);
  assert.match(html, /Web security · <b>Incomplete/);
  assert.doesNotMatch(html, /No selected rule matched|Website checks cover/);
});

test("overview and report use the same input coverage and AI role counts", () => {
  const scan = {...sample("after"), category_coverage:{dependencies:"No applicable input",web:"Off"},
    expected_agents:["Functional review","Privacy review"], completed_agents:["Privacy review"], ai_status:"partial"};
  for (const page of ["Overview", "Audit Report"]) {
    const html = render(scan, page);
    assert.match(html, /Dependencies · <b>No applicable input/);
    assert.match(html, /Web security · <b>Off/);
    assert.match(html, /AI roles completed · 1 of 2/);
    assert.doesNotMatch(html, /No selected rule matched/);
  }
});

test("queued and expired scans render without complete findings", () => {
  assert.match(renderToStaticMarkup(createElement(Results, {scan:{status:"queued"}, page:"Overview", active:true})), /Review in progress/);
  assert.match(render(null), /Start an audit/);
});

test("blocked GitHub downloads explain why no review ran and offer recovery", () => {
  const html = render({mode:"github", status:"failed", coverage:{}, errors:["GitHub: Outbound HTTPS access denied (Windows 10013)."]});
  assert.match(html, /GitHub download failed/);
  assert.match(html, /10013/);
  assert.match(html, /No input was available/);
  assert.match(html, /Return to New Audit/);
  assert.doesNotMatch(html, /No AI review completed|No matches|Findings by category/);
});

test("combined download failure labels remaining website results", () => {
  const html = render({...sample("before"), mode:"combined", incomplete:true, errors:["GitHub: connection refused"]});
  assert.match(html, /only the website response/);
  assert.match(html, /Download report/); assert.match(html, />Markdown<.*>PDF<.*>Text</s);
  assert.doesNotMatch(html, /No AI review completed/);
});
