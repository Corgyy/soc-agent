import {useMemo,useState} from "react";
import {ContentText} from "./ContentLanguage";
import {reportSnapshot} from "../data/report";
import type {Investigation} from "../data/types";
import {REPORT_PAGE_SIZE,reportPageBounds} from "../data/reportPage";

// Slice only the displayed text; exports continue to use the complete source.
export function ReportViewer({investigation,note}:{investigation:Investigation;note:string}){
  const text=useMemo(()=>reportSnapshot(investigation,note,false),[investigation,note]);
  return <PagedReportText key={investigation.runId || investigation.id} text={text}/>;
}

export function PagedReportText({text}:{text:string}){
  const [page,setPage]=useState(0);
  const count=Math.max(1,Math.ceil(text.length/REPORT_PAGE_SIZE));
  const current=Math.min(page,count-1);
  const [start,end]=reportPageBounds(text,current);
  return <>
    <div className="toolbar" aria-label="Report pagination">
      <button disabled={current===0} onClick={()=>setPage(current-1)}>Previous report page</button>
      <label>Report page <input aria-label="Report page" type="number" min={1} max={count} value={current+1} onChange={e=>setPage(Math.max(0,Math.min(count-1,Number(e.target.value)-1 || 0)))}/></label>
      <span>of {count} · {text.length.toLocaleString()} characters · complete report available in export</span>
      <button disabled={current===count-1} onClick={()=>setPage(current+1)}>Next report page</button>
    </div>
    <pre className="report"><ContentText text={text.slice(start,end)}/></pre>
  </>;
}
