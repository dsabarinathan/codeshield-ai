import { useEffect, useReducer, useState } from "react";
import {
  GitBranch,
  Globe,
  Layers,
  ArrowRight,
  FlaskConical,
  Check,
  ShieldCheck,
  LockKeyhole,
  Sparkles,
  ScanLine,
  ChevronDown,
} from "lucide-react";
const modes = {
  github: [GitBranch, "GitHub Repository", "Source code"],
  website: [Globe, "Live Website", "Passive checks"],
  combined: [Layers, "Combined Audit", "Code + website"],
};
export const categories = {
  bugs: "Functional bugs",
  security: "Cybersecurity",
  privacy: "Data privacy",
  threats: "Future threats",
  quality: "Code quality",
  dependencies: "Dependencies",
  web: "Web security",
  compliance: "Compliance risks",
};
// Add https:// when missing and upgrade http:// so people can paste any address.
export function normalize(url) {
  const value = String(url || "").trim();
  if (!value) return "";
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(value)
    ? value.replace(/^http:\/\//i, "https://")
    : "https://" + value;
}
function allowed(url, github, list, open) {
  try {
    const u = new URL(normalize(url));
    if (u.protocol !== "https:" || (u.port && u.port !== "443") || u.username || u.password)
      return false;
    if (github && (u.hostname.replace(/^www\./, "") !== "github.com" || !/^\/[\w.-]+\/[\w.-]+/.test(u.pathname)))
      return false;
    if (!github && !/^([a-z0-9-]+\.)+[a-z]{2,63}$/i.test(u.hostname)) return false;
    if (open) return true;
    const asset = github
      ? u.pathname.slice(1).split("/").slice(0, 2).join("/").replace(/\.git$/, "")
      : u.hostname;
    return list?.some((item) => item.toLowerCase() === asset.toLowerCase());
  } catch {
    return false;
  }
}
function PageCheck({url,health,authorized}) {
  const [ai,setAI]=useState(false);
  const [report,setReport]=useState(null);
  const [result, update] = useState("");
  async function check() {
    setReport(null);
    update("Checking…");
    try {
      const response = await fetch("/api/page-check", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({url,ai,authorized})});
      const data = await response.json();
      if(response.ok) setReport(data);
      update(response.ok ? `HTTP ${data.status} · ${data.ms} ms · ${data.status >= 300 && data.status < 400 ? "Redirect not followed" : "No redirect"}` : data.error || "Check failed");
    } catch { update("Could not reach CodeShield."); }
  }
  return <section className="mt-4" aria-label="Public page check">
    {health.ai_configured && <label><input type="checkbox" checked={ai} onChange={()=>setAI(!ai)}/> Send rule titles to two {health.ai_provider} specialists for advice. Charges may apply.</label>}
    <h2>Extra: accessibility and page quality</h2>
    <p>One HTTPS request for this page. The security audit below still runs separately.</p>
    <button className="link" type="button" disabled={!authorized || result==="Checking…"} onClick={check}>Run page quality review →</button>
    {!authorized && <p>Tick “I’m authorized to audit the selected targets” first.</p>}
    <p role="status">{result}</p>
    {report?.note && <p>{report.note}</p>}
    {report?.groups?.map(g=><section key={g.name} className="mt-4">
      <h2>{g.name} · {g.issues.length} observations</h2>
      {!g.issues.length && <p>No matching issues in the returned HTML.</p>}
      {g.issues.map((issue,i)=><article key={i} className="mt-4">
        <strong>{issue.title}</strong><p>{issue.evidence}</p><p>Suggested fix · {issue.fix}</p>
      </article>)}
      {g.advice && <p>AI advice · {g.advice}</p>}
    </section>)}
  </section>;
}
function Target({ github, url, setUrl, list = [], open, publicPage }) {
  const Icon = github ? GitBranch : Globe;
  return (
    <label className="target">
      {github ? "GitHub repository" : "Live website"} URL
      <div>
        <Icon size={17} />
        <input
          type="text"
          inputMode="url"
          autoComplete="url"
          spellCheck={false}
          required
          value={url}
          placeholder={
            github
              ? "https://github.com/owner/repository"
              : "https://example.com"
          }
          onChange={(e) => setUrl(github ? e.target.value.trim().replace(/^http:\/\/github\.com\//i, "https://github.com/") : e.target.value.trim())}
          list={github ? "repos" : "hosts"}
        />
        <datalist id={github ? "repos" : "hosts"}>
          {list.map((a) => (
            <option
              key={a}
              value={(github ? "https://github.com/" : "https://") + a}
            />
          ))}
        </datalist>
      </div>
      {url && !publicPage && !allowed(url, github, list, open) && (
        <p className="invalid">
          {github
            ? "Use a public repository link such as https://github.com/owner/repository."
            : open
              ? "Use a public website address such as https://example.com (no username or password)."
              : "This website is outside the configured audit scope. Choose an allowed target."}
        </p>
      )}
    </label>
  );
}
const noApproval = {authorized: false, ai: false};

export function approvalForAudit(state, event) {
  switch (event) {
    case "authorize": return {...state, authorized: !state.authorized};
    case "toggleAdvice": return {...state, ai: !state.ai};
    case "settingsChanged":
    case "categoriesChanged": return state.ai ? {...state, ai: false} : state;
    case "targetChanged":
    case "submitted": return noApproval;
    default: throw new Error("Unknown approval event");
  }
}

export default function ScanForm({ health, busy, start }) {
  const params = new URLSearchParams(globalThis.location?.search);
  const initialSite = params.get("website") || "";
  const initialRepo = (params.get("repo") || "").replace(/^http:\/\/github\.com\//i, "https://github.com/");
  const [mode, setMode] = useState(initialRepo && initialSite ? "combined" : initialRepo ? "github" : initialSite ? "website" : "combined"),
    [repo, setRepo] = useState(initialRepo),
    [site, setSite] = useState(initialSite);
  const [selection, setSelection] = useState(Object.keys(categories));
  const publicReview = mode==="website" && health?.public_pages?.includes(site);
  const [{authorized: auth, ai}, approval] = useReducer(approvalForAudit, noApproval);
  useEffect(() => {
    approval("settingsChanged");
  }, [health?.ai_configured, health?.ai_model]);
  function select(next) {
    setSelection(next);
    approval("categoriesChanged");
  }
  function runSample(sample, advice = false) {
    approval("submitted");
    start(null, sample, advice);
  }
  const git = mode !== "website",
    web = mode !== "github";
  const valid =
    auth &&
    selection.length &&
    !busy &&
    (!git || allowed(repo, true, health?.allowed_repos, health?.open_repos)) &&
    (!web || allowed(site, false, health?.allowed_hosts, health?.open_hosts));
  function submit(e) {
    e.preventDefault();
    if (valid) {
      start({
        mode,
        ...(git && { github_url: normalize(repo) }),
        ...(web && { website_url: normalize(site) }),
        authorized: auth,
        ai_consent: ai && !!health?.ai_configured,
        multi_agent: ai && !!health?.ai_configured,
        categories: selection,
      });
      approval("submitted");
    }
  }
  return (
    <>
      <h1>New Audit</h1>
      <p>Choose your targets and configure the security checks to run.</p>
      <section className="panel flex flex-wrap items-center gap-4 mt-4">
        <div className="mr-auto">
          <h2>Credential-free demos</h2>
          <p>Run Python checks or explore two saved HTTPS test runs.</p>
        </div>
        <button className="link" disabled={busy || !health} onClick={() => runSample("before")}>Python before fixes →</button>
        <button className="link" disabled={busy || !health} onClick={() => runSample("after")}>Python after fixes →</button>
        <a className="link" href="/?demo=before">Website before fixes →</a>
        <a className="link" href="/?demo=after">Website after fixes →</a>
      </section>
      <div className="layout">
        <form className="panel" onSubmit={submit}>
          <h2>Audit mode</h2>
          <div className="modes">
            {Object.entries(modes).map(([key, [Icon, title, desc]]) => (
              <button
                type="button"
                aria-pressed={mode === key}
                key={key}
                onClick={() => {
                  setMode(key);
                  approval("targetChanged");
                }}
              >
                <Icon size={22} />
                <b>{title}</b>
                <p>{desc}</p>
                <span>
                  {mode === key && <Check size={12} strokeWidth={3} />}
                </span>
              </button>
            ))}
          </div>
          <div className="targets">
            {git && (
              <Target
                github
                url={repo}
                setUrl={(v) => {
                  setRepo(v);
                  approval("targetChanged");
                }}
                list={health?.allowed_repos}
                open={health?.open_repos}
              />
            )}
            {web && (
              <Target
                url={site}
                setUrl={(v) => {
                  setSite(v);
                  approval("targetChanged");
                }}
                list={health?.allowed_hosts}
                publicPage={mode==="website" && health?.public_pages?.includes(site)}
                open={health?.open_hosts}
              />
            )}
          </div>
          {git && health?.allowed_repos?.map((name) => (
            <button type="button" key={name} className="link mt-3" onClick={() => {
              setRepo("https://github.com/" + name + ".git");
              approval("targetChanged");
            }}>Use {name} →</button>
          ))}
          {web && health?.allowed_hosts?.length > 0 && (
            <div className="flex flex-wrap gap-4 mt-4">
              {health.allowed_hosts.map((host) => (
                <button key={host} className="link" type="button" onClick={() => {
                  setSite("https://" + host + "/");
                  approval("targetChanged");
                }}>{host}</button>
              ))}
            </div>
          )}
          {mode==="website" && health?.public_pages?.length > 0 && <>
            <div className="flex flex-wrap gap-4 mt-4">Public pages
              {health.public_pages.map(url => <button key={url} type="button" className="link" onClick={()=>{setSite(url);approval("targetChanged");}}>{url.slice(8)}</button>)}
            </div>
            {publicReview && <PageCheck key={site} url={site} health={health} authorized={auth}/>}
          </>}
          <details className="allow">
            <summary>
              Allowed targets <ChevronDown size={14} />
            </summary>
            {git && (
              <p>
                Repositories ·{" "}
                {health?.open_repos ? "Any public GitHub repository" : health?.allowed_repos?.join(", ") || "None configured"}
              </p>
            )}
            {web && (
              <p>
                Websites ·{" "}
                {health?.open_hosts ? "Any public HTTPS website" : health?.allowed_hosts?.join(", ") || "None configured"}
              </p>
            )}
            <p>Private, loopback and cloud-metadata addresses are always blocked. Only scan targets you own or have permission to test.</p>
            {health?.settings_file && <p>Settings file · {health.settings_file}</p>}
          </details>
          <hr />
          <h2>
            Analysis categories{" "}
            <button
              type="button"
              className="link ml-auto"
              onClick={() =>
                select(selection.length === 8 ? [] : Object.keys(categories))
              }
            >
              {selection.length === 8 ? "Clear all" : "Select all"}
            </button>
          </h2>
          <div className="categories">
            {Object.entries(categories).map(([key, title]) => (
              <label key={key}>
                <input
                  type="checkbox"
                  checked={selection.includes(key)}
                  onChange={() =>
                    select(
                      selection.includes(key)
                        ? selection.filter((k) => k !== key)
                        : [...selection, key],
                    )
                  }
                />
                {title}
              </label>
            ))}
          </div>
          <hr />
          <div className="consent">
            <label>
              <input
                type="checkbox"
                checked={auth}
                onChange={() => approval("authorize")}
              />
              I’m authorized to audit the selected targets.
            </label>
            {health?.ai_configured && (
              <label>
                <input
                  type="checkbox"
                  checked={ai}
                  onChange={() => approval("toggleAdvice")}
                />
                <span>
                  <strong>Multi-agent review for this audit</strong><br />
                  Send only finding IDs, rule names, categories, severity and confidence to {health.ai_provider || "the AI provider"} ({health.ai_model}).
                  A specialist and a test planner review up to 32 findings. Tests are proposed only.
                  Each batch of up to 8 findings is one model call, and calls may incur charges.
                </span>
              </label>
            )}
          </div>
          <button className="primary" disabled={!valid}>
            <ScanLine size={18} />
            Start Security Audit
            <ArrowRight size={17} />
          </button>
        </form>
        <div>
          <section className="panel scope">
            <div className="art">
              <img alt="" src="/shield.svg" />
            </div>
            <h2>Audit scope</h2>
            <div className="row">
              <span>Mode</span>
              {modes[mode][1]}
            </div>
            <div className="row">
              <span>Categories</span>
              {selection.length} of 8
            </div>
            <div className="row">
              <span>Report</span>Markdown
            </div>
            <div className="row">
              <span>
                <Sparkles size={14} />
                Multi-agent review
              </span>
              {health?.ai_configured
                ? ai
                  ? "Enabled"
                  : "Off"
                : health ? (health.ai_key_set ? "Setup required" : "Predefined rules") : "Unavailable"}
            </div>
            {health && !health.ai_key_set && <p>No AI key is set, so CodeShield uses its predefined rules and analysis: static code rules, dependency checks, website checks, threat scenarios and the attack forecast. Nothing leaves this computer except the scan requests. To add AI agents, set ANTHROPIC_API_KEY (Claude Sonnet) or OPENAI_API_KEY and OPENAI_MODEL in {health.settings_file || "the settings file"} and restart CodeShield.</p>}
            {health?.ai_key_set && health?.ai_missing?.length > 0 && <p>AI agents need {health.ai_missing.join(" and ")}. Set it in {health.settings_file || "the settings file"} and restart CodeShield.</p>}
            {health?.ai_configured && <p>Model access is checked during a requested review.</p>}
            {health?.ai_model && <div className="row"><span>Review model</span>{health.ai_model}</div>}
            {health?.agents?.length > 0 && <div className="row"><span>Specialist agents</span>{health.agents.filter((a) => a.skill).length} of {health.agents.length} with skills</div>}
            {health?.ai_configured && health?.agents?.length > 0 && <p>{health.agents.map((a) => a.name).join(" · ")}. GitHub findings go to code specialists, website findings to the website specialist.</p>}
            {web && <p>Each redirect is checked before it is followed. A blocked redirect leaves website coverage incomplete.</p>}
            <hr />
            <div className="note">
              <LockKeyhole size={16} />
              <div>
                Read-only analysis
                <p>No code execution or changes to your targets.</p>
              </div>
            </div>
          </section>
          <section className="panel demo">
            <h2>
              <FlaskConical size={18} />
              Try a sample audit
            </h2>
            <p>
              Run local checks on the bundled Python project. No API key required.
            </p>
            <button
              className="link"
              disabled={busy || !health}
              onClick={() => runSample("before")}
            >
              Run sample audit <ArrowRight size={15} />
            </button>
            {health?.ai_configured && <>
              <hr />
              <h2>Optional AI sample</h2>
              <p>Send only finding IDs, rule names, categories, severity and confidence from the original sample to {health.ai_provider || "the AI provider"}. Up to four API calls may incur charges.</p>
              <button type="button" className="link" disabled={busy} onClick={() => runSample("before", true)}>
                Send sample labels for AI advice <ArrowRight size={15} />
              </button>
            </>}
            <hr />
            <h2>HTTPS test reports</h2>
            <p>Saved results from a controlled local website before and after changing its headers and cookie settings.</p>
            <div className="flex gap-5 mt-3">
              <a className="link" href="/website-before.md" download>Before ↓</a>
              <a className="link" href="/website-after.md" download>After ↓</a>
            </div>
          </section>
        </div>
      </div>
    </>
  );
}
