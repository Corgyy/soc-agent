import {ContentText} from "./ContentLanguage";
import { useResource } from "./useResource";
import { request } from "../data/live";
import type { Json } from "../data/normalize";

const load = (signal: AbortSignal) => request<{items: Json[]}>("web/cases", undefined, signal);
export function CaseOverview() {
  const cases = useResource(load, 15000);
  const items = cases.data?.items || [];
  const statuses = new Map<string, number>();
  const activity = new Map<string, number>();
  const models = new Map<string, number>();
  items.forEach(c => {
    const status = c.runStatus || "Unavailable";
    statuses.set(status, (statuses.get(status) || 0) + 1);
    const day = String(c.updatedAt || "").slice(0, 10);
    if (day) activity.set(day, (activity.get(day) || 0) + 1);
    if (c.model) models.set(c.model, (models.get(c.model) || 0) + 1);
  });
  const chart = (data: Map<string, number>) => [...data].sort().map(([label, count]) =>
    <div className="status-row" key={label}>
      <span>{label}</span><meter min={0} max={Math.max(1, items.length)} value={count} aria-label={label} /><b>{count}</b>
    </div>);
  return <>
    {cases.error && <p className="inline-error">{cases.error}</p>}
    {cases.loading && <p><ContentText text={"Reading Case Store…"}/></p>}
    <div className="capability-grid">
      <section className="panel"><h3>Cases</h3><strong>{cases.data?items.length:"—"}</strong></section>
      <section className="panel"><h3>Saved finding entries</h3><strong>{cases.data?items.reduce((n,c)=>n+c.findingCount,0):"—"}</strong><p><ContentText text={"Latest snapshot per Case. Includes legacy event-level findings and newer observation groups; this is not a threat count."}/></p></section>
      <section className="panel"><h3>Executed queries</h3><strong>{cases.data?items.reduce((n,c)=>n+c.queryCount,0):"—"}</strong><p><ContentText text={"Legacy cases may have incomplete query history."}/></p></section>
    </div>
    <div className="overview-grid">
      <section className="panel"><h3>Cases by latest recorded run status</h3>{chart(statuses)}{cases.data&&!items.length&&<p><ContentText text={"No saved cases."}/></p>}</section>
      <section className="panel"><h3>Cases by last update · UTC</h3>{chart(activity)}</section>
      <section className="panel"><h3>Recorded model · Case snapshots</h3>{chart(models)}{cases.data && !models.size && <p><ContentText text={"Model metadata was not recorded for these historical cases."}/></p>}</section>
    </div>
    <section className="panel"><h3>Recent investigations</h3><div className="live-list">
      {items.slice(0, 8).map(c => <a key={c.id} href={`#cases/${encodeURIComponent(c.id)}`}>
        <strong>{c.title}</strong><small>{c.ioc} · {c.runStatus || "Status unavailable"} · {c.updatedAt}</small>
      </a>)}
    </div></section>
  </>;
}
