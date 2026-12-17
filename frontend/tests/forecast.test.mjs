import test from "node:test";
import assert from "node:assert/strict";
import { ATTACKS, forecast, preventionPlan, riskIndex } from "../src/forecast.mjs";

const f = (id, rule, severity = "high", extra = {}) =>
  ({ id, rule, severity, confidence: "high", title: rule, source: "github", file: "app.py", line: 1, ...extra });

test("no findings means no prediction", () => {
  assert.deepEqual(forecast([]), []);
  assert.deepEqual(preventionPlan([]), []);
  assert.deepEqual(riskIndex([]), { value: 0, grade: "Low" });
});

test("injection predicts a database breach and boosters raise likelihood", () => {
  const alone = forecast([f("F1", "sql_injection")]).find((p) => p.id === "db_breach");
  const linked = forecast([f("F1", "sql_injection"), f("F2", "weak_hash", "medium")]).find((p) => p.id === "db_breach");
  assert.ok(alone && linked);
  assert.ok(linked.likelihood > alone.likelihood);
  assert.deepEqual(linked.boostRules, ["weak_hash"]);
});

test("critical code execution is predicted first and soonest", () => {
  const out = forecast([f("F1", "command_injection", "critical"), f("F2", "missing_sri", "low")]);
  assert.equal(out[0].id, "rce");
  assert.equal(out[0].window, "now");
  assert.ok(out.every((p) => p.likelihood >= 5 && p.likelihood <= 95));
});

test("live website evidence increases likelihood", () => {
  const code = forecast([f("F1", "clickjacking", "medium")])[0];
  const live = forecast([f("F1", "clickjacking", "medium", { source: "website" })])[0];
  assert.ok(live.likelihood > code.likelihood && live.observed);
});

test("website-only header and cookie findings still produce a forecast", () => {
  const out = forecast([f("C1", "cookies_without_httponly", "medium", { source: "website" }),
    f("C2", "absent_content-security-policy", "low", { source: "website" })]);
  assert.deepEqual(out.map((p) => p.id).sort(), ["client_injection", "web_session"]);
});

test("prevention plan ranks the fix that removes the most risk", () => {
  const plan = preventionPlan([f("F1", "ssrf", "critical"), f("F2", "hardcoded_secret", "high"), f("F3", "regex_dos", "low")]);
  assert.equal(plan[0].rule, "ssrf");
  assert.ok(plan[0].reduction > plan.at(-1).reduction);
});

test("every attack references only known rule shapes", () => {
  for (const a of ATTACKS) {
    assert.ok(a.primary.length && a.prevent.length && a.technique && a.path.includes("→"), a.id);
    for (const r of [...a.primary, ...a.boost]) assert.match(r, /^[a-z_-]+$/);
  }
});
