import {useMemo, useState} from "react";
import {ChevronDown} from "lucide-react";

const PAGE = 12;

export default function FileInventory({source, findings}) {
  const [group, setGroup] = useState("All");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const rows = useMemo(() => {
    const links = new Map();
    for (const f of findings) {
      if (!f.file) continue;
      const ids = links.get(f.file) || [];
      ids.push(f.id + (f.line ? " · line " + f.line : ""));
      links.set(f.file, ids);
    }
    const reviewed = source.scanned.map(path => ({
      path, group:"Source", checks:source.checks_by_file?.[path] || "Source review",
      detail: links.get(path)?.join(", ") || "No reported matches"
    }));
    const rest = (source.skipped_files || []).map(item => ({
      path:item.path, checks:item.checks, detail:[item.reason, ...(links.get(item.path) || [])].join(" · "),
      group: ["Format only", "Documentation only"].includes(item.reason) ? "Format" : "Limited"
    }));
    return [...reviewed, ...rest];
  }, [source,findings]);
  const filtered = rows.filter(row => (group === "All" || row.group === group) &&
    [row.path,row.detail,row.checks].some(cell => cell.toLowerCase().includes(query.trim().toLowerCase())));
  return <details className="inventory" open>
    <summary>File inventory ({rows.length}) <ChevronDown size={16}/></summary>
    <div className="inventoryTools">
      {["All","Source","Format","Limited"].map(g => <button type="button" key={g}
        aria-pressed={group === g} onClick={() => {setGroup(g); setPage(0);}}>
        {g} {g === "All" ? rows.length : rows.filter(row => row.group === g).length}
      </button>)}
      <input aria-label="Search file inventory" placeholder="Search file, check or issue ID" type="search" value={query}
        onChange={e => {setQuery(e.target.value); setPage(0);}}/>
    </div>
    <div className="inventoryRow inventoryLabels"><span>File</span><span>Checks performed</span><span>Issue IDs or limits</span></div>
    {filtered.slice(page*PAGE, (page+1)*PAGE).map((row,i) =>
      <div className="inventoryRow" key={i}>
        <b>{row.path}</b><span>{row.checks}</span><span>{row.detail}</span>
      </div>)}
    {!filtered.length && <p>No matching files.</p>}
    {filtered.length > PAGE && <div className="inventoryTools">
      <button disabled={!page} onClick={() => setPage(page-1)}>Previous</button>
      <span>{1+page*PAGE}–{Math.min((page+1)*PAGE,filtered.length)} of {filtered.length}</span>
      <button disabled={(page+1)*PAGE>=filtered.length} onClick={() => setPage(page+1)}>Next</button>
    </div>}
  </details>;
}
