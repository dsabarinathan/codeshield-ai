import { useState } from "react";
import { BarChart, Bar, Cell, XAxis, Tooltip, ResponsiveContainer } from "recharts";
import { ScanLine, ChevronDown } from "lucide-react";
import Owasp, { ReportDownload } from "./Owasp.jsx";
import FileInventory from "./FileInventory";
import { categories } from "./ScanForm";
import Insights from "./Insights.jsx";
import Forecast, { ForecastSummary } from "./Forecast.jsx";
const levels = ["critical", "high", "medium", "low", "informational"];
const pretty = (s) => String(s ?? "").replaceAll("_", " ");
const locationOf = (f) =>
  (f.file || f.url || f.source) + (f.line ? ":" + f.line : "");
function Chart({ title, rows, field }) {
  const counts = {};
  rows.forEach((f) => (counts[f[field]] = (counts[f[field]] || 0) + 1));
  const data = Object.entries(counts).map(([name, total]) => ({
    name,
    total,
    // SVG fill attributes cannot read CSS variables, so resolve to colors here.
    fill: { critical: "#C62F30", high: "#C25A1C", medium: "#D49A1A", low: "#2F6FC0", informational: "#6F7A76" }[name] || "#0F5F5C",
  }));
  return (
    <section className="panel">
      <h2>{title}</h2>
      {data.length ? (
        <ResponsiveContainer width="100%" height={145}>
          <BarChart data={data}>
            <XAxis dataKey="name" tick={{ fontSize: 11, fill: "var(--sub)" }} />
            <Tooltip
              cursor={{ fill: "var(--hover)" }}
              contentStyle={{ background: "var(--raised)", border: "1px solid var(--line)", borderRadius: 8 }}
              itemStyle={{ color: "#1E2B2A" }}
            />
            <Bar dataKey="total" radius={[4, 4, 0, 0]} maxBarSize={50} isAnimationActive={false}>
              {data.map((d) => <Cell key={d.name} fill={d.fill} />)}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      ) : (
        <p>No data</p>
      )}
    </section>
  );
}
function Fields({ items }) {
  return (
    <dl>
      {Object.entries(items)
        .filter(([, v]) => v)
        .map(([k, v]) => (
          <div key={k}>
            <dt>{pretty(k)}</dt>
            <dd>{v}</dd>
          </div>
        ))}
    </dl>
  );
}
function FindingList({ page, findings, scope, active }) {
  const [filters, set] = useState({});
  const subset = findings.filter((f) =>
    page === "Privacy"
      ? ["privacy", "compliance"].includes(f.category)
      : page === "Cybersecurity"
        ? ["security", "web", "dependencies"].includes(f.category)
        : true,
  );
  const rows = subset.filter((f) =>
    Object.entries(filters).every(([k, v]) => !v || f[k] === v),
  );
  const relevant = page === "Privacy" ? ["privacy", "compliance"]
    : page === "Cybersecurity" ? ["security", "web", "dependencies"] : Object.keys(scope);
  return (
    <section className="panel">
      <div className="flex flex-wrap items-center gap-3 mb-5">
        <h2 className="mr-auto">
          {page === "Overview" ? "Findings" : page} ({rows.length})
        </h2>
        {["severity", "category", "source"].map((key) => (
          <select
            aria-label={key}
            key={key}
            value={filters[key] || ""}
            onChange={(e) => set({ ...filters, [key]: e.target.value })}
          >
            <option value="">Any {key}</option>
            {Array.from(new Set(subset.map((f) => f[key]))).map((v) => (
              <option key={v} value={v}>
                {categories[v] || v}
              </option>
            ))}
          </select>
        ))}
      </div>
      {!rows.length && (active ? <p>Review in progress</p> : subset.length
        ? <p>No findings match these filters.</p>
        : <p>{relevant.map(key => categories[key] + " · " + (scope[key] ?? "Unavailable")).join(" / ") || "Coverage unavailable."}</p>)}
      {rows.length > 0 && (
        <div className="tableRow labels">
          {[
            "Severity",
            "Finding",
            "Category",
            "Source",
            "Location",
            "Confidence",
            "Status",
          ].map((t) => (
            <span key={t}>{t}</span>
          ))}
        </div>
      )}
      {rows.map((f) => (
        <details
          key={f.id}
          className="finding"
          open={page === "Recommended Fixes" || undefined}
        >
          <summary className="tableRow">
            <strong className={f.severity}>{f.severity}</strong>
            <b>{f.title}</b>
            <span>{categories[f.category]}</span>
            <span>{f.source}</span>
            <span>{locationOf(f)}</span>
            <span>{f.confidence}</span>
            <span>{pretty(f.status)}</span>
            <ChevronDown size={16} />
          </summary>
          <Fields
            items={{
              Recommendation: f.recommendation,
              ID: f.id,
              Rule: f.rule,
              Origin: f.origin,
              CWE: f.cwe,
              OWASP: f.owasp,
              Evidence: f.evidence,
              Source_line: f.snippet && <pre>{f.snippet}</pre>,
              Description: f.description,
              Business_impact: f.business_impact,
              Future_risk: f.future_risk,
              AI_review: f.ai_review,
              Proposed_test: f.ai_test_case,
              Expected_result: f.ai_expected_result,
              Suggested_fix: f.suggested_fix && <pre>{f.suggested_fix}</pre>,
            }}
          />
        </details>
      ))}
    </section>
  );
}
export default function Results({ page, scan, navigate, active, notes, setNotes }) {
  if (!scan)
    return (
      <section className="panel">
        <h1>{page}</h1>
        <p>Start an audit to see results here.</p>
        <button className="primary" onClick={() => navigate("New Audit")}>
          <ScanLine size={18} />
          New Audit
        </button>
      </section>
    );
  const {
    findings = [],
    threats = [],
    warnings = [],
    errors = [],
    completed_agents = [],
    coverage = {},
  } = scan;
  const overview = page === "Overview",
    report = page === "Audit Report",
    future = page === "Future Threats";
  const repo = coverage.github;
  const websiteReviewed = !!coverage.website?.headers;
  const scope = scan.category_coverage || {};
  const scopeStates = Object.values(scope);
  const emptyMessage = scan.incomplete || scopeStates.includes("Incomplete")
    ? "Coverage is incomplete. Review the warnings above."
    : !scopeStates.includes("No matches")
      ? "No applicable inputs were reviewed for the selected categories."
      : "No selected rule matched. This does not establish that the application is secure.";
  const sourceChecks = Object.values((repo || coverage.demo)?.checks_by_file || {});
  if (scan.status === "failed" && !Object.keys(coverage).length) {
    return (
      <section className="panel">
        <h1>{scan.mode === "github" ? "GitHub download failed" : "Audit could not start"}</h1>
        {errors.map((message, i) => <div key={i} role="alert" className="warning">{message}</div>)}
        <p>No input was available for local checks or AI review.</p>
        <button className="primary mt-3" onClick={() => navigate("New Audit")}>
          Return to New Audit
        </button>
      </section>
    );
  }
  const showPrivacy = scan.categories?.includes("privacy") ||
    (scan.categories?.length === 1 && scan.categories[0] === "threats");
  const totals = {
    Findings: findings.length,
    ...Object.fromEntries(
      levels.map((level) => [
        level,
        findings.filter((f) => f.severity === level).length,
      ]),
    ),
    Privacy: findings.filter((f) => ["privacy","compliance"].includes(f.category)).length,
    Bugs: findings.filter((f) => f.category === "bugs").length,
    Threats: threats.length,
    ...(repo ? {
      "Archive files": repo.files_discovered,
      "Integrity passed": repo.archive_integrity_passed ?? "Unknown",
      "Source reviewed": repo.files_analyzed,
    } : { Files: scan.files_analyzed || 0 }),
  };
  return (
    <div className="results">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1>{page}</h1>
        {!active && scan.status === "completed" && (
          <ReportDownload scan={scan} notes={notes} />
        )}
      </div>
      {scan.example && (
        <section className="panel my-4">
          <h2>Saved HTTPS test · {scan.example === "before" ? "Before fixes" : "After fixes"}</h2>
          <p>Controlled local page · sample.test · HTTP {coverage.website.status} · TLS certificate validated with test trust</p>
          <p>{scan.example === "before"
            ? "The response omitted four security headers and three cookie attributes."
            : "The response included all four checked headers and the Secure, HttpOnly and SameSite cookie attributes. Other issues may still exist."}</p>
          <div className="flex flex-wrap gap-5 mt-3">
            <a href={scan.example === "before" ? "/?demo=after" : "/?demo=before"}>
              {scan.example === "before" ? "See after fixes →" : "← See before fixes"}
            </a>
            <button className="link" onClick={() => navigate("New Audit")}>All demos</button>
          </div>
        </section>
      )}
      <p className="capitalize">
        {scan.mode} audit {scan.sample && "· " + scan.sample + " fixes"} · {scan.status}{" "}
        {scan.incomplete ? " · Incomplete" : ""} ·{" "}
        {Math.floor(scan.elapsed_seconds || 0)}s
      </p>
      {active && (
        <section className="panel" aria-live="polite">
          <h2 className="capitalize">
            {pretty(scan.stage || scan.status)} · {scan.progress || 0}%
          </h2>
          <progress value={scan.progress || 0} max="100" />
          <p>
            {scan.files_discovered || 0} files discovered · {scan.files_analyzed || 0}{" "}
            analyzed · {totals.Findings} findings
          </p>
        </section>
      )}
      {!active && scan.analysis_engine && <p className="engine">Analysis · {scan.analysis_engine}</p>}
      {!active && scan.ai_status && <p>AI advice · {scan.ai_status}</p>}
      {scan.expected_agents?.length > 0 && (
        <p>AI roles completed · {completed_agents.length} of {scan.expected_agents.length}
          {completed_agents.length > 0 && " · " + completed_agents.join(", ")}
          {scan.ai_model && " · " + scan.ai_model}</p>
      )}
      {scan.ai_coverage && (active || overview || report) && (
        <section className="panel" aria-label="Multi-agent review">
          <h2>Multi-agent review</h2>
          <p>{scan.ai_coverage.paired} of {scan.ai_coverage.total} findings have both a specialist review
            and a test plan · {scan.ai_coverage.selected} selected</p>
          <div className="flex flex-wrap gap-5 my-3">
            {Object.entries(scan.agent_progress).map(([name, role]) => (
              <span key={name}><b>{name}</b> · {role.reviewed} of {role.assigned}</span>
            ))}
          </div>
          <p>Agents review finding labels only. Expand a finding to see its proposed test and expected result.
            No tests were executed.</p>
        </section>
      )}
      {[...errors, ...warnings].map((msg, i) => (
        <div key={i} className="warning">
          {msg}
        </div>
      ))}
      {!active && (scan.mode === "github" || scan.mode === "combined") &&
        (overview || page === "Privacy" || future) && (
        <section className="panel">
          <h2>GitHub review scope</h2>
          {repo ? <p>{repo.repository} · {repo.files_analyzed} of {repo.files_discovered} files received source review · {repo.skipped} outside full source review
            {repo.python_files_reviewed != null && " · " + repo.python_files_reviewed + " Python files reviewed"}</p>
            : <p>Repository unavailable. {websiteReviewed
              ? "These results cover only the website response."
              : "No repository files were reviewed."}</p>}
          {repo?.metadata_checked != null && <>
            <p>ZIP integrity checked for {repo.archive_entries_checked} files. Format and archive checks do not establish application security.</p>
            <FileInventory source={repo} findings={findings}/>
          </>}
          {repo && <p>{!showPrivacy ? "Data privacy was not selected." :
            "Privacy review covers selected logging patterns where supported. Storage, consent and runtime data flows require separate review."}</p>}
          {completed_agents.length > 0 && <p>AI reviews interpret existing rule matches only.</p>}
        </section>
      )}
      {(overview || report) && (
        <>
          {coverage.demo && !active && <section className="panel"><FileInventory source={coverage.demo} findings={findings}/></section>}
          {repo && report && !active && <section className="panel"><FileInventory source={repo} findings={findings}/></section>}
          <div className="stats">
            {Object.entries(totals).map(([title, n]) => (
              <div className="panel" key={title}>
                {title}
                <b className={title}>{n}</b>
              </div>
            ))}
          </div>
          {overview && !active && findings.length > 0 && (
            <>
              <Insights findings={findings} />
              <ForecastSummary findings={findings} navigate={navigate} />
            </>
          )}
          <section className="panel">
            <h2>Review coverage</h2>
            <p>{active ? "Review in progress" : scan.status === "failed" ? "Scan failed" : "Findings by category"}</p>
            <div className="flex flex-wrap gap-4 my-3">
              {Object.entries(categories).filter(([k]) => k !== "threats").map(([key,label]) => (
                <span key={key}>{label} · <b>{active ? "Pending" : scope[key] ?? "Unavailable"}</b></span>
              ))}
            </div>
            {findings.length > 0 && <p>{findings.length === 1 ? "Only match" : "Highest priority match"} · {findings[0].title} ({categories[findings[0].category]}) · {locationOf(findings[0])}</p>}
            {!active && scan.status === "completed" && <p>Future scenarios · {scan.categories?.includes("threats") ? threats.length : "Off"} · Similar findings from the same source share one scenario.</p>}
            {sourceChecks.length > 0 && <p>Completed file checks · {[...new Set(sourceChecks)].join(" · ")}</p>}
            {websiteReviewed && coverage.website.redirects > 0 && <p>Website · followed {coverage.website.redirects} redirect(s) from {coverage.website.requested_url} to {coverage.website.url}</p>}
            {websiteReviewed && <p>Website checks cover TLS, response header presence, cookie attributes and public resource references where available.</p>}
            <p className="medium">Automated checks cover selected observations only. Authentication, authorization, dependency CVEs and runtime exploitability require separate assessment.</p>
            {scan.status === "completed" && <button className="link mt-3" onClick={() => navigate("OWASP Review")}>Review all 10 OWASP categories →</button>}
            {!findings.length && scan.status === "completed" && <p>{emptyMessage}</p>}
          </section>
          {overview && threats.length > 0 && (
            <section className="panel">
              <h2>What could happen next?</h2>
              <p>Potential scenario · {threats[0].name}</p>
              <p>{threats[0].impact}</p>
              <button className="link mt-3" onClick={() => navigate("Future Threats")}>
                Review all {threats.length} scenarios and safeguards →
              </button>
            </section>
          )}
          <details className="panel" open={report || undefined}>
            <summary>
              Scan coverage <ChevronDown size={16} />
            </summary>
            <pre>{JSON.stringify(coverage, null, 2)}</pre>
          </details>
          {overview && (
            <div className="charts">
              <Chart
                title="Severity distribution"
                rows={findings}
                field="severity"
              />
              <Chart title="By category" rows={findings} field="category" />
              <Chart title="By source" rows={findings} field="source" />
              <Chart title="Threat severity" rows={threats} field="severity" />
            </div>
          )}
        </>
      )}
      {page === "OWASP Review" ? (
        scan.status === "completed" ? <Owasp {...{findings, notes, setNotes, navigate}} /> : <p>A completed audit is required for review.</p>
      ) : future ? (
        <>
          {!active && <Forecast findings={findings} />}
          <h2 className="mt-4">Scenarios from the audit engine</h2>
          <p>
            These are possibilities, not confirmed attacks. Rule-based likelihood is a rough
            estimate based on finding severity. Each scenario needs human review.
          </p>
          {!threats.length && !active && <p>{scan.status === "failed" ? "The audit failed before a scenario could be generated." :
            !scan.categories?.includes("threats") ? "Future threats was not selected for this audit." :
            "No eligible findings in the selected scope support a scenario. This does not rule out other risks."}</p>}
          {threats.map((t, i) => (
            <section className="panel" key={i}>
              <h2>
                <span className={t.severity}>{t.severity}</span>
                {t.name}
              </h2>
              <Fields
                items={{
                  What_could_happen: t.impact,
                  Supporting_evidence: findings.filter(f => t.finding_ids.includes(f.id)).map(f => f.id + " · " + f.evidence).join(" / "),
                  What_to_confirm: t.review,
                  Prevention: t.controls,
                  What_to_monitor: t.monitor,
                  Assets: t.assets.join(", "),
                  Likelihood: t.likelihood,
                  Consequences: t.consequences,
                  Confidence: t.confidence,
                  Origin: t.origin,
                }}
              />
            </section>
          ))}
        </>
      ) : (
        <FindingList {...{ page, findings, scope, active }} />
      )}
    </div>
  );
}
