import { coverage } from "./owasp.mjs";
import { riskIndex } from "./forecast.mjs";

const LEVELS = ["critical", "high", "medium", "low", "informational"];
const WEIGHT = { critical: 10, high: 6, medium: 3, low: 1, informational: 0.2 };

function Gauge({ value, grade }) {
  // Semicircle from 180° to 0°. Track plus filled arc.
  const r = 70, cx = 90, cy = 86, len = Math.PI * r;
  const arc = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`;
  const level = value >= 80 ? "critical" : value >= 60 ? "high" : value >= 35 ? "medium" : "low";
  return (
    <svg viewBox="0 0 180 100" className="gauge" role="img" aria-label={`Risk exposure ${value} of 100, ${grade}`}>
      <path d={arc} className="gaugeTrack" />
      <path d={arc} className="gaugeFill" style={{ stroke: `var(--${level})` }}
        strokeDasharray={`${(len * value) / 100} ${len}`} />
      <text x={cx} y={cy - 12} textAnchor="middle" className="gaugeValue">{value}</text>
      <text x={cx} y={cy + 8} textAnchor="middle" className="gaugeLabel">{grade}</text>
    </svg>
  );
}

function SeverityBar({ findings }) {
  const counts = LEVELS.map((l) => [l, findings.filter((f) => f.severity === l).length]).filter(([, n]) => n);
  const total = findings.length;
  return (
    <>
      <div className="segBar" role="img" aria-label={counts.map(([l, n]) => `${l} ${n}`).join(", ")}>
        {counts.map(([level, n]) => (
          <span key={level} data-tip={`${level}: ${n} (${Math.round((n / total) * 100)}%)`}
            style={{ flexGrow: n, background: `var(--${level})` }} />
        ))}
      </div>
      <ul className="legend">
        {counts.map(([level, n]) => (
          <li key={level}><i style={{ background: `var(--${level})` }} />{level}<b>{n}</b></li>
        ))}
      </ul>
    </>
  );
}

function Bars({ rows, empty, unit = "findings" }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.some((r) => r.value)) return <p>{empty}</p>;
  return (
    <div className="hbars">
      {rows.map((r) => (
        <div className="hbar" key={r.key} data-tip={`${r.label}: ${r.tip ?? r.value + " " + unit}`}>
          <span className="hbarLabel" title={r.label}>{r.label}</span>
          <span className="hbarTrack">
            {r.value > 0 && <span className="hbarFill" style={{ width: `${(r.value / max) * 100}%`, background: r.color }} />}
          </span>
          <b>{r.display ?? r.value}</b>
        </div>
      ))}
    </div>
  );
}

export default function Insights({ findings }) {
  const index = riskIndex(findings);
  const owasp = coverage(findings).map((row) => ({
    key: row.id, label: `${row.id} ${row.title}`, value: row.related.length,
  }));
  const files = {};
  findings.forEach((f) => {
    const key = f.file || f.url || f.source;
    if (!key) return;
    files[key] = files[key] || { score: 0, n: 0, worst: "informational" };
    files[key].score += WEIGHT[f.severity] ?? 1;
    files[key].n += 1;
    if (LEVELS.indexOf(f.severity) < LEVELS.indexOf(files[key].worst)) files[key].worst = f.severity;
  });
  const hotspots = Object.entries(files).sort((a, b) => b[1].score - a[1].score).slice(0, 8)
    .map(([key, v]) => ({
      key, label: key, value: Math.round(v.score),
      display: <>{v.n} <span className={"badge " + v.worst}>{v.worst}</span></>,
      tip: `${v.n} findings, worst ${v.worst}, weighted score ${Math.round(v.score)}`,
    }));
  const cats = {};
  findings.forEach((f) => (cats[f.category] = (cats[f.category] || 0) + 1));
  const categoryRows = Object.entries(cats).sort((a, b) => b[1] - a[1])
    .map(([key, value]) => ({ key, label: key, value }));

  return (
    <div className="insights">
      <section className="panel riskCard">
        <h2>Risk exposure index</h2>
        <Gauge {...index} />
        <p className="tiny">Weighted by severity and confidence. A heuristic of how much risk was found, not proof of safety.</p>
      </section>
      <section className="panel">
        <h2>Severity mix</h2>
        <p className="tiny">{findings.length} findings</p>
        <SeverityBar findings={findings} />
        <h2 className="mt-5">By category</h2>
        <Bars rows={categoryRows} empty="No findings." />
      </section>
      <section className="panel">
        <h2>OWASP Top 10 (2025) heat</h2>
        <Bars rows={owasp} empty="No finding maps to an OWASP category." />
      </section>
      <section className="panel">
        <h2>Hotspot files</h2>
        <p className="tiny">Bar length is weighted risk. The number is the finding count, with the worst severity.</p>
        <Bars rows={hotspots} empty="No file locations." />
      </section>
    </div>
  );
}
