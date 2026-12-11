import {ContentText} from "./ContentLanguage";
import {useState} from "react";
import {apiRead} from "../data/live";
import type {CaseQuery} from "../data/cases";
import {sourceName} from "../data/normalize";
export function SavedQuery({query, caseId, onEvent, findings, findingsLoaded=true, onLoadFindings}: {query:CaseQuery;caseId:string;onEvent:(e:Record<string,any>)=>void;findings:Record<string,any>[];findingsLoaded?:boolean;onLoadFindings?:()=>Promise<void>}) {
  const [open,setOpen]=useState(false), [offset,setOffset]=useState(0);
  const [page,setPage]=useState<{events:Record<string,any>[];nextOffset?:number|null;aggregations?:unknown;total_candidates?:number}>();
  const [busy,setBusy]=useState(false),[error,setError]=useState("");
  const [findingBusy,setFindingBusy]=useState(false),[findingError,setFindingError]=useState("");
  async function load(at:number){setBusy(true);setError("");try{
    const value=query.results ? {events:query.results.slice(at,at+50),nextOffset:at+50<query.results.length?at+50:null} :
      await apiRead(`web/cases/${encodeURIComponent(caseId)}/queries/${encodeURIComponent(query.query_id || "")}/results?offset=${at}&limit=50`);
    setPage(value);setOffset(at);
  }catch(e){setError((e as Error).message);}finally{setBusy(false);}}
  const isAggregation = !!query.query && typeof query.query === "object" && "size" in query.query && query.query.size === 0;
  return <details onToggle={e=>{setOpen(e.currentTarget.open);if(e.currentTarget.open&&!page&&!busy)void load(0);}}>
    <summary>{query.query_id || "Legacy query"} · {query.status || "Status unavailable"} · {isAggregation ? "Aggregation" : `${query.returned_count ?? "Unknown"} source documents`} {query.partial || query.truncated ? "· Partial" : ""}</summary>
    {open && <div><p><ContentText text={(query as any).purpose || "Purpose was not recorded"}/> · {query.executed_at}</p><p>{query.index_pattern}</p>
      <details><summary>Executed DSL and provenance</summary><p>Saved normalization policy: {(query as any).dedup_policy || "Not recorded in this historical execution"}</p><pre>{JSON.stringify(query.query,null,2)}</pre></details>
      <div aria-label="Actual saved result sources"><b>Actual saved result sources</b>
        {query.result_sources?.length ? query.result_sources.map((entry,i)=><p key={i}>{Object.keys(entry.source).length ? sourceName(entry.source) : "Source not recorded"} · {entry.saved_result_documents} saved documents</p>) : <p>{isAggregation ? "Aggregation: inspect saved buckets; no event source documents returned." : "No saved result source documents or historical provenance unavailable."}</p>}
        <small>Purpose describes intent. Sources above describe saved results; partial executions do not establish the sources of unloaded results.</small>
      </div>
      {query.error && <p className="inline-error">{query.error}</p>}{busy&&<p><ContentText text={"Reading saved query results…"}/></p>}{error&&<p className="gap">{error}</p>}
      {page?.aggregations!=null && <details><summary>Saved aggregation response</summary><p>Matched source documents: {page.total_candidates ?? "Not recorded"}. Aggregation queries may return no event rows.</p><pre>{JSON.stringify(page.aggregations,null,2)}</pre></details>}
      <div className="live-list">{page?.events.map((event,i)=><button key={`${offset+i}`} onClick={()=>onEvent(event)}>{event.timestamp || "Event time unavailable"} · {event.rule?.description || event.event?.dataset || event.decoder?.name || event._evidence?.id || "Saved event"}</button>)}</div>
      {page && <div className="toolbar"><button disabled={busy||offset===0} onClick={()=>void load(Math.max(0,offset-50))}>Previous results</button><span>Saved results {page.events.length ? offset+1 : 0}–{offset+page.events.length}</span><button disabled={busy||page.nextOffset==null} onClick={()=>void load(page.nextOffset!)}>Next results</button></div>}
      <details onToggle={async e=>{if(e.currentTarget.open&&!findingsLoaded&&onLoadFindings&&!findingBusy){setFindingBusy(true);setFindingError("");try{await onLoadFindings();}catch(e){setFindingError((e as Error).message);}finally{setFindingBusy(false);}}}}><summary>Linked finding groups{findingsLoaded ? ` (${findings.length})` : ""}</summary>
        {findingBusy && <p>Đang tải nhóm liên quan…</p>}{findingError && <p className="inline-error">{findingError}</p>}
        {findings.map((f,i)=><p key={i}><ContentText text={f.detail || f.kind}/></p>)}</details>
    </div>}
  </details>;
}
