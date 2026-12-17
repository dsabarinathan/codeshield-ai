import { lazy, Suspense, useState, useEffect } from "react";
import axios from "axios";
import {
  ShieldCheck,
  LayoutDashboard,
  ScanLine,
  ListFilter,
  LockKeyhole,
  Shield,
  Radar,
  Wrench,
  FileText,
  ChevronRight,
  PanelLeft,
  Server,
  Menu,
  X,
  RefreshCw,
} from "lucide-react";
import ScanForm from "./ScanForm";
const Results = lazy(() => import("./Results"));

const tabs = {
  Overview: LayoutDashboard,
  "New Audit": ScanLine,
  Findings: ListFilter,
  Privacy: LockKeyhole,
  Cybersecurity: Shield,
  "OWASP Review": ShieldCheck,
  "Future Threats": Radar,
  "Recommended Fixes": Wrench,
  "Audit Report": FileText,
};
const api = axios.create({ baseURL: "/api", timeout: 12000 });
const errorText = (e) =>
  String(e.response?.data?.error || e.response?.data?.message || e.message);
export default function App() {
  const [notes, setNotes] = useState({});
  const [page, setPage] = useState("New Audit"),
    [mobile, setMobile] = useState(false);
  const [scan, setScan] = useState(null),
    [health, setHealth] = useState(null);
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [retry, setRetry] = useState(0);
  const active = scan && ["running", "queued"].includes(scan.status);
  useEffect(() => {
    const example = new URLSearchParams(window.location.search).get("demo");
    if (!["before", "after"].includes(example)) return;
    let abandoned = false;
    setBusy(true);
    axios.get("/website-" + example + ".json")
      .then(({ data }) => {
        if (abandoned) return;
        if (data?.mode !== "website" || data.status !== "completed")
          throw Error("Saved HTTPS test unavailable");
        setScan({ ...data, example });
        const view = new URLSearchParams(location.search).get("view");
        navigate(view === "owasp" ? "OWASP Review" : view === "threats" ? "Future Threats" : "Overview");
      })
      .catch((e) => { if (!abandoned) setError(errorText(e)); })
      .finally(() => { if (!abandoned) setBusy(false); });
    return () => { abandoned = true; };
  }, []);
  useEffect(() => {
    let disposed = false;
    function connect() {
      api
        .get("/health")
        .then(({ data }) => {
          if (!disposed) setHealth(data?.status === "ok" ? data : false);
        })
        .catch(() => {
          if (!disposed) setHealth(false);
        });
    }
    connect();
    const id = setInterval(connect, 15000);
    return () => {
      disposed = true;
      clearInterval(id);
    };
  }, [retry]);
  useEffect(() => {
    if (!active) return;
    let disposed = false,
      id;
    async function poll() {
      try {
        const { data } = await api.get(
          "/scan/" + encodeURIComponent(scan.scan_id),
        );
        if (disposed) return;
        if (!data.status) throw Error("Invalid scan response");
        setScan(data);
        setError("");
        if (["queued", "running"].includes(data.status))
          id = setTimeout(poll, 800);
      } catch (e) {
        if (!disposed) {
          setError(errorText(e));
          if (e.response?.status === 404) {
            setScan(null);
            navigate("New Audit");
          }
        }
      }
    }
    poll();
    return () => {
      disposed = true;
      clearTimeout(id);
    };
  }, [scan?.scan_id, active, retry]);
  function navigate(name) {
    if (name === "New Audit") window.history.replaceState({}, "", "/");
    setPage(name);
    setMobile(false);
    window.scrollTo(0, 0);
  }
  async function start(payload, sample = "before", demoAdvice = false) {
    setBusy(true);
    setError("");
    try {
      const { data } = await api.post(
        payload ? "/scan" : "/demo",
          payload || { sample, ai_consent: demoAdvice },
      );
      if (!data.scan_id) throw Error("No scan ID returned");
      setNotes({});
      setScan(data);
      navigate("Overview");
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div>
      {mobile && (
        <button
          className="overlay"
          aria-label="Close navigation"
          onClick={() => setMobile(false)}
        />
      )}
      <aside className={mobile ? "open" : ""}>
        <div className="brand">
          <ShieldCheck size={31} strokeWidth={2.3} />
          CodeShield <span>AI</span>
          <button
            className="mobile"
            aria-label="Close"
            onClick={() => setMobile(false)}
          >
            <X />
          </button>
        </div>
        <nav>
          {Object.entries(tabs).map(([name, Icon], i) => (
            <div key={name}>
              {[0, 2, 7].includes(i) && (
                <small>
                  {i === 0 ? "Workspace" : i === 2 ? "Analysis" : "Remediation"}
                </small>
              )}
              <button
                aria-current={name === page ? "page" : undefined}
                onClick={() => navigate(name)}
              >
                <Icon size={18} />
                {name}
                {name === "Findings" && scan?.findings?.length > 0 && (
                  <b>{scan.findings.length}</b>
                )}
              </button>
            </div>
          ))}
        </nav>
        <div className="local">
          <Server size={18} />
          <div>
            Local workspace<p>In-memory storage</p>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="mobile"
            onClick={() => setMobile(true)}
            aria-label="Open navigation"
          >
            <Menu />
          </button>
          <PanelLeft className="desktop" size={17} />
          Workspace <ChevronRight size={14} />
          <strong>{page}</strong>
          <button
            className="connection"
            title="Refresh connection"
            onClick={() => setRetry((v) => v + 1)}
          >
            <i className={health ? "online" : ""} />
            {health
              ? "API connected"
              : health === null
                ? "Connecting"
                : "API offline"}
          </button>
        </header>
        <article>
          {error && (
            <div role="alert" className="warning">
              {error}
              {active && (
                <button
                  onClick={() => {
                    setError("");
                    setRetry((v) => v + 1);
                  }}
                >
                  <RefreshCw size={14} />
                  Retry polling
                </button>
              )}
            </div>
          )}
          <div hidden={page !== "New Audit"}>
            <ScanForm {...{ health, start, busy: busy || active }} />
          </div>
          {page !== "New Audit" && (
            <Suspense fallback={<p>Loading audit workspace…</p>}>
              <Results key={page} {...{ page, scan, navigate, active, notes, setNotes }} />
            </Suspense>
          )}
        </article>
      </main>
    </div>
  );
}
