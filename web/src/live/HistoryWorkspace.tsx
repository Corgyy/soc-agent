import {TitleProvenance} from "./TitleProvenance";
import {ContentText} from "./ContentLanguage";
import { formatTimeWindow, formatUtcTimestamp, statusTone } from "./displayFormat";
import { useCallback, useRef, useState } from "react";
import { request } from "../data/live";
import { useResource } from "./useResource";
import type { Json } from "../data/normalize";

function SavedTurns({item}: {item: Json}) {
  const [turns, setTurns] = useState<Json[]>();
  const [error, setError] = useState("");
  const [loadedRevision, setLoadedRevision] = useState("");
  const revision = `${item.updatedAt}/${item.turnCount}`;
  return <details className="history-card" onToggle={async e => {
    if (!e.currentTarget.open || (turns && loadedRevision === revision)) return;
    try {const detail = await request<Json>(`web/cases/${encodeURIComponent(item.id)}?section=turns`); setTurns(detail.turns || []); setLoadedRevision(revision); setError("");}
    catch(e) {setError((e as Error).message);}
  }}><summary className="history-summary">
    <div className="history-summary-head">
      <strong className="history-title">{item.title}</strong>
      <span className="history-badges">
        <span className={`badge badge--${statusTone(item.runStatus)}`}>{item.runStatus || "Status unavailable"}</span>
        {item.resultStatus && <span className={`badge badge--${statusTone(item.resultStatus)}`}>{item.resultStatus}</span>}
        <span className="badge badge--neutral">{item.turnCount || 1} turn(s)</span>
      </span>
    </div>
    {item.caseSummary && <p className="history-summary-text"><ContentText text={item.caseSummary}/></p>}
    <div className="history-summary-meta">
      <span>IOC: {item.ioc || "Not recorded"}</span>
      <span>{item.findingCount ?? 0} findings · {item.queryCount ?? 0} queries</span>
      <span>Updated {formatUtcTimestamp(item.updatedAt)}</span>
    </div>
    </summary>
    <div className="history-body">
      <div className="history-actions">
        <a className="history-open-link" href={`#cases/${encodeURIComponent(item.id)}`}>Open Case →</a>
      </div>
      <dl className="history-meta-grid">
        <div><dt>Input IOC</dt><dd>{item.ioc || "Not recorded"}</dd></div>
        <div><dt>Recorded result</dt><dd>{item.resultStatus || "Unavailable"}</dd></div>
        <div><dt>Event range</dt><dd>{formatTimeWindow(item.window, "Unavailable")}</dd></div>
        <div><dt>Updated</dt><dd>{formatUtcTimestamp(item.updatedAt)}</dd></div>
        {item.category && <div><dt>Category</dt><dd>{item.category}</dd></div>}
      </dl>
      <TitleProvenance value={item.titleProvenance}/>
      {error && <p className="inline-error">{error}</p>}
      {turns?.map((turn, index) => <div className="status-row" key={turn.directory}>
        <span>Turn {index + 1} · {turn.runtime_status ? `Runtime ${turn.runtime_status}` : turn.identity?.execution_status || "Legacy lifecycle unavailable"}<small>Saved: {turn.identity?.execution_status || "Unavailable"} · {formatUtcTimestamp(turn.identity?.created_at, "Run time unavailable")}</small></span>
        {turn.identity?.thread_id ? <a href={`#investigation/session/${turn.identity.thread_id}/${turn.identity.run_id || "latest"}`}>Open {turn.identity?.run_id ? "recorded run" : "thread"}</a> : <small><ContentText text={"Thread/run identity unavailable in legacy artifact"}/></small>}
      </div>)}
    </div>
  </details>;
}

export function HistoryWorkspace({sessions, error, refreshRevision=0}: {sessions: Json[]; error: string; refreshRevision?:number}) {
  const refreshed=useRef(refreshRevision);
  const load = useCallback((signal:AbortSignal)=>{const force=refreshed.current!==refreshRevision;refreshed.current=refreshRevision;return request<{items:Json[]}>(`web/cases${force ? '?refresh=1' : ''}`,undefined,signal);},[refreshRevision]);
  const cases = useResource(load, 30000);
  const [search, setSearch] = useState("");
  const saved = cases.data?.items || [];
  const knownThreads = new Set(saved.map(c => c.identity?.thread_id).filter(Boolean));
  return <section className="panel">
    <h3>Investigation history</h3>
    <input aria-label="Search investigation history" placeholder="IOC, title or thread ID" value={search} onChange={e => setSearch(e.target.value)} />
    {cases.loading && !cases.data && <p role="status">Đang tải lịch sử điều tra đã lưu…</p>}
    {cases.error && <p className="inline-error">{cases.error}</p>}
    {error && <p className="gap">Runtime history unavailable. Saved Case history remains available: {error}</p>}
    {saved.filter(c => `${c.title} ${c.ioc} ${c.identity?.thread_id || ""}`.toLowerCase().includes(search.toLowerCase())).map(c => <SavedTurns key={c.id} item={c} />)}
    {sessions.filter(t => !knownThreads.has(t.id) && `${t.id} ${t.ioc || ""}`.toLowerCase().includes(search.toLowerCase())).map(t => <div className="status-row" key={t.id}>
      <a href={`#investigation/session/${t.id}`}>{t.ioc || "Investigation thread"}</a><span>{t.status || "Unavailable"}</span><small>{t.createdAt}</small>
    </div>)}
    {!cases.loading && !saved.length && !sessions.length && <p><ContentText text={"No investigations available."}/></p>}
  </section>;
}
