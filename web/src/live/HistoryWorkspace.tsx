import {ContentText} from "./ContentLanguage";
import { useState } from "react";
import { request } from "../data/live";
import { useResource } from "./useResource";
import type { Json } from "../data/normalize";
const load = (signal: AbortSignal) => request<{items: Json[]}>("web/cases", undefined, signal);

function SavedTurns({item}: {item: Json}) {
  const [turns, setTurns] = useState<Json[]>();
  const [error, setError] = useState("");
  return <details onToggle={async e => {
    if (!e.currentTarget.open) return;
    try {const detail = await request<Json>(`web/cases/${encodeURIComponent(item.id)}`); setTurns(detail.turns || []); setError("");}
    catch(e) {setError((e as Error).message);}
  }}><summary>{item.ioc || item.title} · {item.turnCount || 1} turn(s) · {item.runStatus || "Status unavailable"}</summary>
    <p><a href={`#cases/${encodeURIComponent(item.id)}`}>Open Case</a> · Updated {item.updatedAt}</p>
    <p>Event range: {item.window ? `${item.window.start} → ${item.window.end}` : "Unavailable"}</p>
    {error && <p className="inline-error">{error}</p>}
    {turns?.map((turn, index) => <div className="status-row" key={turn.directory}>
      <span>Turn {index + 1} · {turn.runtime_status ? `Runtime ${turn.runtime_status}` : turn.identity?.execution_status || "Legacy lifecycle unavailable"}<small>Saved: {turn.identity?.execution_status || "Unavailable"} · {turn.identity?.created_at || "Run time unavailable"}</small></span>
      {turn.identity?.thread_id ? <a href={`#investigation/session/${turn.identity.thread_id}/${turn.identity.run_id || "latest"}`}>Open {turn.identity?.run_id ? "recorded run" : "thread"}</a> : <small><ContentText text={"Thread/run identity unavailable in legacy artifact"}/></small>}
    </div>)}
  </details>;
}

export function HistoryWorkspace({sessions, error}: {sessions: Json[]; error: string}) {
  const cases = useResource(load, 15000);
  const [search, setSearch] = useState("");
  const saved = cases.data?.items || [];
  const knownThreads = new Set(saved.map(c => c.identity?.thread_id).filter(Boolean));
  return <section className="panel">
    <h3>Investigation history</h3>
    <input aria-label="Search investigation history" placeholder="IOC, title or thread ID" value={search} onChange={e => setSearch(e.target.value)} />
    {cases.error && <p className="inline-error">{cases.error}</p>}
    {error && <p className="gap">Runtime history unavailable. Saved Case history remains available: {error}</p>}
    {saved.filter(c => `${c.title} ${c.ioc} ${c.identity?.thread_id || ""}`.toLowerCase().includes(search.toLowerCase())).map(c => <SavedTurns key={c.id} item={c} />)}
    {sessions.filter(t => !knownThreads.has(t.id) && `${t.id} ${t.ioc || ""}`.toLowerCase().includes(search.toLowerCase())).map(t => <div className="status-row" key={t.id}>
      <a href={`#investigation/session/${t.id}`}>{t.ioc || "Investigation thread"}</a><span>{t.status || "Unavailable"}</span><small>{t.createdAt}</small>
    </div>)}
    {!cases.loading && !saved.length && !sessions.length && <p><ContentText text={"No investigations available."}/></p>}
  </section>;
}
