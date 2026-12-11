import {ContentText} from "./ContentLanguage";
import {useState} from "react";
import type {CaseQuery} from "../data/cases";
export function GroupedFinding({finding,queries,onCitation,queriesLoaded=true,onLoadQueries}: {finding:Record<string,any>;queries:CaseQuery[];onCitation:(ref:string)=>void;queriesLoaded?:boolean;onLoadQueries?:()=>Promise<void>}) {
  const [open,setOpen]=useState(false),[page,setPage]=useState(0);
  const [queryBusy,setQueryBusy]=useState(false),[queryError,setQueryError]=useState("");
  const observations:Record<string,any>[]=finding.observations || [finding];
  const refs=new Set((finding.evidence_refs||[]).map((r:any)=>`${r.index}/${r.id}`));
  const related=queries.filter(q=>q.evidence_refs?.some(r=>refs.has(`${r.index}/${r.id}`)));
  return <details onToggle={e=>setOpen(e.currentTarget.open)}><summary title={finding.detail}>{String(finding.kind || "Finding").replaceAll("_"," ")} · {finding.occurrence_count || 1} observation(s) · {finding.status}</summary>
    {open && <div><p style={{overflowWrap:"anywhere"}}><ContentText text={finding.detail}/></p><p>{finding.origin === "investigation_model" ? "Model assessment" : finding.kind === "siem_mitre_detection" ? "SIEM rule association" : "Behavior analysis"} · {finding.status} · {finding.host || finding.agent_id || "Multiple/unspecified owners"}</p>
      <p>{finding.first_seen || finding.timestamp || "Time unavailable"} → {finding.last_seen || finding.timestamp || "Time unavailable"} · {refs.size} source references</p>
      <p><ContentText text={"Grouped observations describe a category; grouping alone does not establish causality or confirmed compromise."}/></p>
      {observations.slice(page*25,(page+1)*25).map((o,i)=><div className="case-note" key={page*25+i}><p>{o.timestamp || "Time unavailable"} · <ContentText text={o.detail || o.kind}/></p><div className="toolbar">{(o.evidence_refs||[]).map((r:any)=><button key={`${r.index}/${r.id}`} onClick={()=>onCitation(`${r.index}/${r.id}`)}>{r.index}/{r.id}</button>)}</div></div>)}
      {observations.length>25 && <div className="toolbar"><button disabled={page===0} onClick={()=>setPage(page-1)}>Previous observations</button><span>Page {page+1}/{Math.ceil(observations.length/25)}</span><button disabled={(page+1)*25>=observations.length} onClick={()=>setPage(page+1)}>Next observations</button></div>}
      <details onToggle={async e=>{if(e.currentTarget.open&&!queriesLoaded&&onLoadQueries&&!queryBusy){setQueryBusy(true);setQueryError("");try{await onLoadQueries();}catch(e){setQueryError((e as Error).message);}finally{setQueryBusy(false);}}}}><summary>Source queries{queriesLoaded ? ` (${related.length})` : ""}</summary>
        {queryBusy && <p>Đang tải query liên quan…</p>}{queryError && <p className="inline-error">{queryError}</p>}
        {related.map(q=><details key={q.query_id}><summary>{q.query_id}</summary><pre>{JSON.stringify(q.query,null,2)}</pre></details>)}</details>
    </div>}
  </details>;
}
