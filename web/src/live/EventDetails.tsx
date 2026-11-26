import {ContentText} from "./ContentLanguage";
import {normalizeSnapshot,type Json} from "../data/normalize";
import {eventKeyFields} from "../data/eventFields";
export function EventDetails({event}:{event:Json}){
  const evidence=normalizeSnapshot({id:"event-detail",snapshotType:"retrieval",events:[event],assessment:{}}).evidence.find(e=>e.raw);
  if(!evidence)return <p><ContentText text={"Event content unavailable."}/></p>;
  const fields=eventKeyFields(evidence.fields||{},event.full_log||"");
  return <article className="panel" style={{minWidth:0,overflowWrap:"anywhere"}}><h4>{evidence.title}</h4><p>{evidence.source} · {evidence.kind} · {evidence.timestamp||"Event time unavailable"}</p>
    <code style={{overflowWrap:"anywhere"}}>{evidence.reference}</code>
    <dl className="event-fields">{fields.slice(0,24).map(([key,value])=><div key={key}><dt>{key}</dt><dd style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere"}}>{value}</dd></div>)}</dl>
    {fields.length>24&&<details><summary>All normalized fields ({fields.length})</summary><dl>{fields.map(([key,value])=><div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl></details>}
    <details><summary>Original raw log / event JSON</summary>{event.full_log&&<pre style={{whiteSpace:"pre-wrap"}}>{event.full_log}</pre>}<pre>{JSON.stringify(event,null,2)}</pre></details>
  </article>;
}
