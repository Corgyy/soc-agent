import {ContentText} from "./ContentLanguage";
import {useEffect,useState} from "react";
import {request} from "../data/live";
import {mapCaseAnswer,type CaseAnswer} from "../data/cases";
type Exchange={question:string;answer?:CaseAnswer;error?:string};
export function GlobalCaseQuery({caseId,onCitation}:{caseId?:string;onCitation?:(ref:string)=>void}={}){
  const [question,setQuestion]=useState(""),[busy,setBusy]=useState(false),[messages,setMessages]=useState<Exchange[]>([]);
  const [loadedScope,setLoadedScope]=useState<string>();
  useEffect(()=>{try{const saved=sessionStorage.getItem(`soc-case-conversation:${caseId || "global"}`);setMessages(saved?JSON.parse(saved):[]);}catch{setMessages([]);}setLoadedScope(caseId || "global");},[caseId]);
  useEffect(()=>{if(loadedScope!==(caseId || "global"))return;try{sessionStorage.setItem(`soc-case-conversation:${caseId || "global"}`,JSON.stringify(messages.filter(m=>m.answer||m.error)));}catch{}},[messages,caseId,loadedScope]);
  async function ask(){if(!question.trim()||busy)return;const text=question.trim();const index=messages.length;
    setMessages(old=>[...old,{question:text}]);setQuestion("");setBusy(true);
    try{const answer=mapCaseAnswer(await request(caseId?`web/cases/${encodeURIComponent(caseId)}/ask`:"web/cases/ask",{question:text,history:messages.map(m=>({question:m.question,answer:m.answer?.answer,citations:m.answer?.citations,retrieval:m.answer?.retrieval}))}));setMessages(old=>old.map((m,i)=>i===index?{...m,answer}:m));}
    catch(e){setMessages(old=>old.map((m,i)=>i===index?{...m,error:(e as Error).message}:m));}finally{setBusy(false);}}
  return <section className="panel"><h3>{caseId?"Ask this Case":"Case Store conversation"}</h3><p><ContentText text={`${caseId?"Current Case only · all saved turns":"Global scope"} · saved investigations, queries, evidence and reports. Questions read saved data and do not start an investigation.`} vi={`${caseId?"Chỉ Case hiện tại · tất cả lượt điều tra đã lưu":"Phạm vi toàn bộ Case Store"} · đọc cuộc điều tra, truy vấn, bằng chứng và báo cáo đã lưu; hỏi đáp không khởi chạy Investigation.`}/></p>
    <div aria-live="polite" className="case-conversation">{messages.map((message,index)=><article key={index} className="case-note"><h4>You</h4><p>{message.question}</p>
      {message.error&&<p role="alert" className="inline-error">{message.error}</p>}{message.answer&&<><h4>{message.answer.mode==="llm"?"Case Store answer":"Saved evidence excerpts · AI answer unavailable"}</h4><p style={{whiteSpace:"pre-wrap"}}><ContentText text={message.answer.answer}/></p>
      {!caseId&&<nav aria-label="Related investigations" className="toolbar">{[...new Map(message.answer.citations.filter(c=>c.ref.startsWith("case:")).map(c=>[c.ref.slice(5).split("/")[0],c.label.split(" · ")[0]])).entries()].map(([id,title])=><a key={id} href={`#cases/${encodeURIComponent(id)}`} title={title}>{title.length>52?title.slice(0,49)+"…":title}</a>)}</nav>}
      <details><summary>Sources ({message.answer.citations.length})</summary>{message.answer.citations.map(c=>{const id=c.ref.startsWith("case:")?c.ref.slice(5).split("/")[0]:"";return onCitation?<p key={c.ref}><button onClick={()=>onCitation(c.ref)}>{c.label||c.ref}</button></p>:<p key={c.ref}><a href={`#cases/${encodeURIComponent(id)}`} title={c.ref}>{c.label||c.ref}</a></p>;})}</details>
      {message.answer.missing.map(m=><p key={m} className="gap"><ContentText text={m}/></p>)}
      <button onClick={()=>{const answer=message.answer!;const url=URL.createObjectURL(new Blob([answer.answer+"\n\n"+answer.citations.map(c=>c.ref).join("\n")],{type:"text/markdown;charset=utf-8"}));const a=document.createElement("a");a.href=url;a.download="case-store-answer.md";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}}>Export answer / report</button></>}
    </article>)}</div>
    {busy&&<p role="status"><ContentText text={"Reading current saved snapshots…"}/></p>}
    <textarea aria-label={caseId?"Case question":"Global Case Store question"} value={question} onChange={e=>setQuestion(e.target.value)} placeholder="Explain an investigation, trace a finding to its query, compare Cases…"/>
    <button disabled={busy||!question.trim()} onClick={()=>void ask()}>Ask AI</button>
  </section>;
}
