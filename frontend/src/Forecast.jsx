import { ChevronDown, Radar, ShieldCheck, Sparkles } from "lucide-react";
import { forecast, preventionPlan, riskIndex, WINDOWS } from "./forecast.mjs";

const where = (f) => (f.file || f.url || f.source) + (f.line ? ":" + f.line : "");

function Likelihood({ value }) {
  return (
    <span className="likely" data-tip={`Estimated likelihood ${value}%`}>
      <span className="hbarTrack"><span className="hbarFill" style={{ width: value + "%" }} /></span>
      <b>{value}%</b>
    </span>
  );
}

function Impact({ level }) {
  return <span className={"badge " + level}>{level} impact</span>;
}

export function ForecastSummary({ findings, navigate }) {
  const top = forecast(findings).slice(0, 3);
  if (!top.length) return null;
  return (
    <section className="panel forecastTeaser">
      <h2><Radar size={18} /> Predicted next attacks</h2>
      {top.map((p) => (
        <div className="teaserRow" key={p.id}>
          <span>{p.name}<small className="inline">{WINDOWS[p.window].label}</small></span>
          <Impact level={p.impact} />
          <Likelihood value={p.likelihood} />
        </div>
      ))}
      <button className="link mt-3" onClick={() => navigate("Future Threats")}>
        See the full forecast and what to fix first →
      </button>
    </section>
  );
}

export default function Forecast({ findings }) {
  const predictions = forecast(findings);
  const plan = preventionPlan(findings);
  const index = riskIndex(findings);
  if (!predictions.length)
    return (
      <section className="panel">
        <h2><Radar size={18} /> Attack forecast</h2>
        <p>No finding in this audit matches a known attack path. That does not rule out other risks.</p>
      </section>
    );
  const soon = predictions.filter((p) => p.window === "now").length;
  return (
    <div className="results">
      <section className="panel">
        <h2><Radar size={18} /> Attack forecast</h2>
        <p>
          Which attacks your current findings make likely, how soon, and how to stop them. Estimates come from
          severity, confidence, linked weaknesses and live exposure. They are predictions, not observed attacks.
        </p>
        <div className="stats mt-4">
          <div className="panel">Predicted attacks<b>{predictions.length}</b></div>
          <div className="panel">Expected in 0–30 days<b className={soon ? "critical" : ""}>{soon}</b></div>
          <div className="panel">Highest likelihood<b>{predictions[0].likelihood}%</b></div>
          <div className="panel">Emerging threats<b>{predictions.filter((p) => p.emerging).length}</b></div>
          <div className="panel">Risk index<b>{index.value}</b></div>
        </div>
      </section>

      <section className="panel">
        <h2>Attack timeline</h2>
        <div className="lanes">
          {Object.entries(WINDOWS).map(([key, w]) => {
            const items = predictions.filter((p) => p.window === key);
            return (
              <div className={"lane lane-" + key} key={key}>
                <h3>{w.label}<span>{w.hint}</span></h3>
                {!items.length && <p className="tiny">None predicted</p>}
                {items.map((p) => (
                  <a className="laneCard" href={"#attack-" + p.id} key={p.id}>
                    <b>{p.name}</b>
                    <span className="laneMeta"><Impact level={p.impact} />{p.likelihood}%</span>
                  </a>
                ))}
              </div>
            );
          })}
        </div>
      </section>

      {plan.length > 0 && (
        <section className="panel">
          <h2><ShieldCheck size={18} /> Prevent first</h2>
          <p className="tiny">Fixing every finding of the rule removes this share of the predicted risk.</p>
          <ol className="plan">
            {plan.map((r, i) => (
              <li key={r.rule} data-tip={r.blocks.length ? "Blocks: " + r.blocks.join(" · ") : "Lowers likelihood of linked attacks"}>
                <span className="planRank">{i + 1}</span>
                <span className="planTitle">{r.title}<small className="inline">{r.count} finding{r.count > 1 ? "s" : ""}</small></span>
                <span className="hbarTrack"><span className="hbarFill good" style={{ width: r.reduction + "%" }} /></span>
                <b>−{r.reduction}%</b>
              </li>
            ))}
          </ol>
        </section>
      )}

      {predictions.map((p) => (
        <details className="panel attack" id={"attack-" + p.id} key={p.id}>
          <summary>
            <span className="attackHead">
              <b>{p.name}</b>
              <span className="laneMeta">
                <Impact level={p.impact} />
                <span className="chip">{WINDOWS[p.window].label}</span>
                {p.emerging && <span className="chip emerging"><Sparkles size={12} /> emerging</span>}
                {p.observed && <span className="chip">seen on live site</span>}
              </span>
            </span>
            <Likelihood value={p.likelihood} />
            <ChevronDown size={16} />
          </summary>
          <div className="chain">
            {p.path.split("→").map((step, i) => (
              <span key={i} className="chainStep"><em>{i + 1}</em>{step.trim()}</span>
            ))}
          </div>
          <dl>
            <div><dt>Technique</dt><dd>{p.technique}</dd></div>
            <div><dt>Evidence</dt><dd>{p.hits.map((f) => `${f.id} · ${f.title} · ${where(f)}`).join(" / ")}</dd></div>
            {p.boostRules.length > 0 && (
              <div><dt>Makes it worse</dt><dd>{p.boosters.map((f) => `${f.title} (${where(f)})`).slice(0, 6).join(" / ")}</dd></div>
            )}
            <div><dt>How to prevent</dt><dd><ul className="ticks">{p.prevent.map((x) => <li key={x}>{x}</li>)}</ul></dd></div>
            <div><dt>What to monitor</dt><dd>{p.monitor}</dd></div>
          </dl>
        </details>
      ))}
    </div>
  );
}
