import {useState} from "react";
import {coverage, manualRecord, appendix, referenceProblem} from "./owasp.mjs";
import {pdfBytes, plainText} from "./reportExport.mjs";

const FORMATS = {
  md: { label: "Markdown", type: "text/markdown;charset=utf-8", make: (md) => md },
  pdf: { label: "PDF", type: "application/pdf", make: (md, scan) => pdfBytes(md, { title: "CodeShield AI audit " + scan.scan_id }) },
  txt: { label: "Text", type: "text/plain;charset=utf-8", make: (md) => plainText(md) },
};

export function ReportDownload({scan, notes}) {
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState("");
  async function download(format) {
    setError(false);
    setBusy(format);
    try {
      const res = await fetch(scan.example ? "/website-" + scan.example + ".md" : "/api/report/" + encodeURIComponent(scan.scan_id));
      if (!res.ok) throw Error();
      const text = await res.text();
      if (!text.startsWith("# CodeShield") && !text.includes("\n# CodeShield")) throw Error();
      const md = text + appendix(coverage(scan.findings), notes);
      const { type, make } = FORMATS[format];
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([make(md, scan)], { type }));
      link.download = "codeshield-" + scan.scan_id + "." + format;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    } catch {
      setError(true);
    } finally {
      setBusy("");
    }
  }
  return <div className="downloads">
    <span className="downloadsLabel">↓ Download report</span>
    {Object.entries(FORMATS).map(([key, f]) => (
      <button key={key} type="button" className="downloadBtn" disabled={!!busy} onClick={() => download(key)}
        aria-label={"Download report as " + f.label}>{busy === key ? "…" : f.label}</button>
    ))}
    {error && <p role="alert">Report unavailable. Check the connection or run a fresh audit.</p>}</div>;
}

export default function Owasp({findings, notes, setNotes, navigate}) {
  const rows = coverage(findings);
  const [filter, setFilter] = useState("All");
  const linked = rows.filter(r => r.related.length).length;
  const recorded = rows.filter(r => manualRecord(notes, r.id)).length;
  function edit(id, patch) {
    setNotes(old => ({...old, [id]: {...old[id], ...patch}}));
  }
  return <>
    <section className="panel">
      <h2>OWASP Top 10 · 2025</h2>
      <p>{linked} of 10 categories have related observations · {recorded} manual reviews recorded</p>
      <p>Evidence links are partial. A missing link gives no assurance of safety. Record a reference and select a review status to include it in the dashboard download. Notes clear on refresh or a new scan.</p>
      <div className="mt-4 flex gap-4 flex-wrap">
        <select aria-label="Review filter" value={filter} onChange={e => setFilter(e.target.value)}>
          {["All", "Related observations", "Needs review", "Follow-up needed"].map(v => <option key={v}>{v}</option>)}
        </select>
        <button className="link" onClick={() => navigate("Findings")}>View findings →</button>
        <a href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">OWASP reference ↗</a>
      </div>
    </section>
    {rows.filter(r => filter === "All" || (filter === "Related observations" ? r.related.length > 0 :
      filter === "Needs review" ? !manualRecord(notes, r.id) : manualRecord(notes, r.id)?.status === filter)).map(row => {
      const note = notes[row.id] || {};
      const problem = (note.reference || (note.status && note.status !== "Not assessed"))
        ? referenceProblem(note.reference) : "";
      return <details className="panel" key={row.id}>
        <summary className="flex flex-wrap gap-2">
          <strong>{row.id} · {row.title}</strong>
          <span className="ml-auto">{row.related.length ? row.related.length + " linked" : "No linked observations"} · {manualRecord(notes,row.id)?.status || "Not assessed"} ▾</span>
        </summary>
        <p className="mt-3">{row.guidance}</p>
        {row.related.map(f => <p key={f.id}><b>{f.id} · {f.title}</b> — {f.evidence}</p>)}
        <div className="mt-4 flex flex-wrap gap-3">
          <input className="border rounded p-2 flex-1 min-w-0" aria-label={row.id+" evidence reference"} maxLength={180}
            aria-invalid={!!problem} aria-describedby={problem ? row.id+"-problem" : undefined}
            placeholder="Evidence reference, e.g. ticket number. No secrets." value={note.reference || ""}
            onChange={e => edit(row.id,{reference:e.target.value})}/>
          <select aria-label={row.id+" manual review"} value={note.status || "Not assessed"}
            onChange={e => edit(row.id,{status:e.target.value})}>
            <option>Not assessed</option><option>Reviewed</option><option>Follow-up needed</option>
          </select>
        </div>
        {problem && <p id={row.id+"-problem"} role="alert">{problem}</p>}
      </details>;
    })}
  </>;
}
