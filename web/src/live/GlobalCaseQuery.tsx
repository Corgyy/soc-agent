import {useEffect,useRef,useState,type FormEvent} from "react";
import {ContentText,useContentText} from "./ContentLanguage";
import {request} from "../data/live";
import {mapCaseAnswer,type CaseAnswer} from "../data/cases";

type Exchange={id?:number;question:string;answer?:CaseAnswer;error?:string;createdAt?:string};
type Page={messages:Exchange[];nextBefore:number|null};
type Conversation={id:string;title:string;turnCount:number;updatedAt:string};
type Props={caseId?:string;onCitation?:(ref:string)=>void};
export function GlobalCaseQuery(props:Props={}){return <ChatWorkspace key={props.caseId||"global"} {...props}/>;}
function ChatWorkspace({caseId,onCitation}:Props){
  const base=caseId?`web/cases/${encodeURIComponent(caseId)}`:"web/cases";
  const [items,setItems]=useState<Conversation[]>([]),[search,setSearch]=useState("");
  const [selected,setSelected]=useState<string>(),[viewKey,setViewKey]=useState("draft");
  const [title,setTitle]=useState(""),[renaming,setRenaming]=useState(false),[name,setName]=useState("");
  const [error,setError]=useState(""),[loading,setLoading]=useState(true),[revision,setRevision]=useState(0);
  const draftSequence=useRef(0);
  useEffect(()=>{const controller=new AbortController();
    const timer=setTimeout(()=>{setLoading(true);void request<{items:Conversation[]}>(`${base}/conversations?q=${encodeURIComponent(search)}`,undefined,controller.signal)
      .then(data=>{setItems(data.items.filter(c=>c.turnCount>0));setError("");const active=data.items.find(c=>c.id===selected);if(active)setTitle(active.title);})
      .catch(e=>{if(!controller.signal.aborted)setError((e as Error).message);})
      .finally(()=>{if(!controller.signal.aborted)setLoading(false);});},search?200:0);
    return()=>{clearTimeout(timer);controller.abort();};
  },[base,search,revision]);
  function fresh(){setSelected(undefined);setTitle("");setSearch("");setRenaming(false);setViewKey(`draft:${++draftSequence.current}`);}
  function open(item:Conversation){setSelected(item.id);setTitle(item.title);setRenaming(false);setViewKey(item.id);}
  async function rename(event:FormEvent){event.preventDefault();if(!selected||!name.trim())return;
    try{await request(`${base}/conversations`,{id:selected,title:name.trim()},undefined,"PATCH");setTitle(name.trim());setRenaming(false);setRevision(r=>r+1);}catch(e){setError((e as Error).message);}}
  return <section className="soc-chat" aria-label="Trợ lý điều tra">
    <aside className="chat-history">
      <button type="button" className="chat-new" onClick={fresh}>＋ Cuộc trò chuyện mới</button>
      <input aria-label="Tìm cuộc trò chuyện" placeholder="Tìm cuộc trò chuyện…" value={search} onChange={e=>setSearch(e.target.value)}/>
      <span className="chat-recents">{search?"Kết quả tìm kiếm":"Gần đây"}</span>
      {loading&&<small role="status">Đang tải…</small>}
      <nav aria-label="Lịch sử trò chuyện">{items.map(item=><button type="button" key={item.id} aria-current={selected===item.id?"true":undefined} title={item.title} onClick={()=>open(item)}>{item.title}</button>)}</nav>
      {!loading&&!items.length&&<small>{search?"Không tìm thấy cuộc trò chuyện.":"Cuộc trò chuyện đã gửi sẽ xuất hiện ở đây."}</small>}
      {error&&<p role="alert" className="inline-error">{error}</p>}
    </aside>
    <div className="chat-main">
      <div className="chat-topbar"><strong>{title||"Tra cứu hồ sơ"}</strong><span>{caseId?"Case hiện tại":"Kho điều tra"}</span>
        {selected&&<button type="button" className="chat-rename" aria-label="Đổi tên cuộc trò chuyện" onClick={()=>{setName(title);setRenaming(v=>!v);}}>···</button>}</div>
      {renaming&&<form className="chat-rename-form" onSubmit={rename}><input autoFocus aria-label="Tên mới" maxLength={120} value={name} onChange={e=>setName(e.target.value)}/><button type="submit">Lưu</button><button type="button" onClick={()=>setRenaming(false)}>Hủy</button></form>}
      <ChatConversation key={viewKey} base={base} conversationId={selected} caseId={caseId} onCitation={onCitation}
        onCreated={(id,question)=>{const short=question.slice(0,80);setSelected(id);setTitle(short);setItems(old=>[{id,title:short,turnCount:1,updatedAt:new Date().toISOString()},...old]);}} onChanged={()=>setRevision(r=>r+1)}/>
    </div>
  </section>;
}
function ChatConversation({base,conversationId,caseId,onCitation,onCreated,onChanged}:Props&{base:string;conversationId?:string;onCreated:(id:string,question:string)=>void;onChanged:()=>void}){
  const id=useRef(conversationId);
  const [messages,setMessages]=useState<Exchange[]>([]),[question,setQuestion]=useState("");
  const [busy,setBusy]=useState(false),[loaded,setLoaded]=useState(!conversationId),[error,setError]=useState("");
  const [nextBefore,setNextBefore]=useState<number|null>(null);
  const scroll=useRef<HTMLDivElement>(null),input=useRef<HTMLTextAreaElement>(null),sending=useRef(false);
  async function load(before?:number,signal?:AbortSignal){if(!id.current)return;
    const page=await request<Page>(`${base}/conversation?conversation_id=${encodeURIComponent(id.current)}${before?`&before=${before}`:""}`,undefined,signal);
    const saved=page.messages.map(m=>({...m,answer:m.answer?mapCaseAnswer(m.answer):undefined}));
    setMessages(old=>before?[...saved,...old]:saved);setNextBefore(page.nextBefore);setLoaded(true);
  }
  useEffect(()=>{const controller=new AbortController();if(id.current)void load(undefined,controller.signal).catch(e=>{if(!controller.signal.aborted)setError((e as Error).message);});
    input.current?.focus();return()=>controller.abort();},[]);
  useEffect(()=>{if(scroll.current)scroll.current.scrollTop=scroll.current.scrollHeight;},[messages,busy]);
  const pending=messages.some(m=>m.id&&!m.answer&&!m.error&&Date.now()-Date.parse(m.createdAt||"")<600000);
  useEffect(()=>{if(busy||!pending)return;const controller=new AbortController();const timer=setTimeout(()=>{void load(undefined,controller.signal).then(onChanged).catch(e=>{if(!controller.signal.aborted)setError((e as Error).message);});},5000);
    return()=>{clearTimeout(timer);controller.abort();};},[messages,busy,pending]);
  async function ask(){const text=question.trim();if(!text||sending.current||!loaded)return;
    sending.current=true;setBusy(true);setError("");setQuestion("");const index=messages.length;setMessages(old=>[...old,{question:text}]);
    try{
      if(!id.current){const created=await request<{id:string}>(`${base}/conversations`,{});id.current=created.id;onCreated(created.id,text);}
      const answer=mapCaseAnswer(await request(`${base}/ask`,{question:text,conversationId:id.current}));
      setMessages(old=>old.map((m,i)=>i===index?{...m,answer}:m));await load();
    }catch(e){setError((e as Error).message);
      if(id.current){try{await load();}catch{setQuestion(text);}}else{setMessages(old=>old.slice(0,index));setQuestion(text);}
    }finally{sending.current=false;setBusy(false);onChanged();input.current?.focus();}}
  function suggest(text:string){setQuestion(text);input.current?.focus();}
  return <>
    <div className="chat-scroll" ref={scroll} aria-live="polite">
      {!loaded&&!error&&<p role="status">Đang mở cuộc trò chuyện…</p>}
      {nextBefore&&<button type="button" className="chat-older" disabled={busy} onClick={()=>void load(nextBefore).catch(e=>setError((e as Error).message))}>Xem tin nhắn trước</button>}
      {!messages.length&&loaded&&<div className="chat-welcome"><h2>Tra cứu hồ sơ</h2>
        <div className="chat-suggestions">{["Tóm tắt các cuộc điều tra gần đây","Đối chiếu kết luận với query và bằng chứng","Những đầu mối nào còn chưa được xác minh?"].map(text=><button type="button" key={text} onClick={()=>suggest(text)}>{text}</button>)}</div></div>}
      {messages.map((message,index)=><div className="chat-exchange" key={message.id||`local:${index}`}>
        <div className="chat-user"><p>{message.question}</p></div>
        {message.error&&<p role="alert" className="inline-error">{message.error}</p>}
        {message.answer?<article className="chat-assistant"><ChatMarkdown text={message.answer.answer}/>
          {message.answer.mode!=="llm"&&<p className="gap">Chưa tổng hợp được câu trả lời; hiển thị dữ liệu tìm thấy.</p>}
          {!!message.answer.citations.length&&<details className="chat-sources"><summary>Nguồn đã đọc · {message.answer.citations.length}</summary>{message.answer.citations.map(c=>{const caseRef=c.ref.startsWith("case:")?c.ref.slice(5).split("/")[0]:caseId;return <p key={c.ref}>{onCitation?<button type="button" onClick={()=>onCitation(c.ref)}>{c.label||c.ref}</button>:caseRef?<a href={`#cases/${encodeURIComponent(caseRef)}`} title={c.ref}>{c.label||c.ref}</a>:<span>{c.label||c.ref}</span>}</p>;})}</details>}
          {!!message.answer.missing.length&&<details className="chat-sources"><summary>Điểm chưa xác minh</summary>{message.answer.missing.map(m=><p key={m}><ContentText text={m}/></p>)}</details>}
          <button type="button" className="chat-export" onClick={()=>{const answer=message.answer!;const url=URL.createObjectURL(new Blob([answer.answer+"\n\n"+answer.citations.map(c=>c.ref).join("\n")],{type:"text/markdown;charset=utf-8"}));const a=document.createElement("a");a.href=url;a.download="soc-answer.md";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}}>Xuất câu trả lời</button>
        </article>:!busy&&<p className="chat-pending">Chưa có câu trả lời hoàn tất. Đang kiểm tra kết quả đã lưu…</p>}
      </div>)}
      {(busy||pending)&&<p role="status" className="chat-thinking">Đang đọc dữ liệu…</p>}
    </div>
    <div className="chat-bottom">
      {error&&<div role="alert" className="chat-error">{error} <button type="button" onClick={()=>{if(id.current)void load().then(()=>setError("")).catch(e=>setError((e as Error).message));}}>Tải lại</button></div>}
      <form className="chat-composer" onSubmit={e=>{e.preventDefault();void ask();}}>
        <textarea ref={input} aria-label={caseId?"Case question":"Global Case Store question"} rows={2} maxLength={2000} value={question}
          placeholder="Nhập câu hỏi…" onChange={e=>setQuestion(e.target.value)}
          onKeyDown={e=>{if(e.key==="Enter"&&!e.shiftKey&&!e.nativeEvent.isComposing){e.preventDefault();void ask();}}}/>
        <button type="submit" aria-label="Gửi câu hỏi" title="Gửi" disabled={busy||!loaded||!question.trim()}>↑</button>
      </form>
    </div>
  </>;
}
function ChatMarkdown({text}:{text:string}){
  const {value}=useContentText(text);
  const inline=(line:string)=>line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part,i)=>part.startsWith("**")?<strong key={i}>{part.slice(2,-2)}</strong>:part.startsWith("`")?<code key={i}>{part.slice(1,-1)}</code>:part);
  return <div className="chat-prose">{value.split(/\n{2,}/).map((block,i)=>{
    if(block.startsWith("```"))return <pre key={i}><code>{block.replace(/^```[^\n]*\n?/,"").replace(/```$/,"")}</code></pre>;
    const lines=block.split("\n");
    if(lines.every(line=>/^[-*] /.test(line)))return <ul key={i}>{lines.map((line,j)=><li key={j}>{inline(line.slice(2))}</li>)}</ul>;
    return <p key={i}>{lines.map((line,j)=><span key={j}>{j>0&&<br/>}{inline(line.replace(/^#{1,6} /,""))}</span>)}</p>;
  })}</div>;
}
