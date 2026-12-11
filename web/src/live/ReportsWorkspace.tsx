import {ContentText} from "./ContentLanguage";
import { useCallback, useRef, useState } from "react";
import { request } from "../data/live";
import { useResource } from "./useResource";
import type { Json } from "../data/normalize";
import {PagedReportText} from "./ReportViewer";
export function ReportsWorkspace({refreshRevision=0}:{refreshRevision?:number}) {
  const refreshed=useRef(refreshRevision);
  const load = useCallback((signal:AbortSignal)=>{const force=refreshed.current!==refreshRevision;refreshed.current=refreshRevision;return request<{items:Json[]}>(`web/reports${force ? '?refresh=1' : ''}`,undefined,signal);},[refreshRevision]);
  const reports = useResource(load, 30000);
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<Json>();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  return <section className="panel">
    <h3>Saved investigation reports</h3>
    <input aria-label="Search reports" placeholder="Search report or case" value={search} onChange={e => setSearch(e.target.value)} />
    {reports.loading && <p><ContentText text={"Reading reports…"}/></p>}
    {(reports.error || error) && <p className="inline-error">{reports.error || error}</p>}
    {!reports.loading && !reports.error && !reports.data?.items.length && <p><ContentText text={"No report artifacts have been saved."}/></p>}
    <div className="live-list">{reports.data?.items.filter(r => `${r.title} ${r.caseTitle}`.toLowerCase().includes(search.toLowerCase())).map(r =>
      <div key={r.id} className="status-row">
        <button onClick={async () => { setPending(true); setError(""); try {setSelected({...r, ...await request(`web/reports/${encodeURIComponent(r.id)}`)});} catch(e){setError((e as Error).message);} finally{setPending(false);} }}>{r.title}</button>
        <a href={`#cases/${encodeURIComponent(r.caseId)}`}>{r.caseTitle}</a><small>{r.generatedAt}</small>
        <a href={`/api/web/reports/${encodeURIComponent(r.id)}?download=1`} download>Export {r.format}</a>
      </div>)}</div>
    {pending && <p><ContentText text={"Opening saved artifact…"}/></p>}
    {selected && <section><h3>{selected.name}</h3>
      <a href={`/api/web/reports/${encodeURIComponent(selected.id)}?download=1`} download>Download original</a>
      {selected.format === "html" ? <iframe title="Saved HTML report" sandbox="" srcDoc={selected.content} style={{width: "100%", height: "70vh", border: 0}} /> : <PagedReportText key={selected.id} text={selected.content || ""}/>}
    </section>}
  </section>;
}
