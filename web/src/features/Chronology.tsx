import { useEffect, useMemo, useRef, useState } from "react";
import {
  Timeline,
  type DataItem,
  type DataGroup,
} from "vis-timeline/standalone";
import { DataSet } from "vis-data";
import "vis-timeline/styles/vis-timeline-graph2d.css";
import type { Evidence } from "../data/types";
const short = (e: Evidence) => {
  const fields = e.fields || {};
  return String(fields.Image || fields.image || fields.event_type || e.title)
    .split(/[\\/]/)
    .at(-1)!
    .slice(0, 45);
};
export function Chronology({
  evidence,
  onSelect,
  selectedEvidenceId,
  keyEvidenceIds = [],
}: {
  evidence: Evidence[];
  onSelect: (e: Evidence) => void;
  selectedEvidenceId?: string;
  keyEvidenceIds?: string[];
}) {
  const [full, setFull] = useState(false),
    [mode, setMode] = useState("key"),
    [source, setSource] = useState("All"),
    [entity, setEntity] = useState(""),
    [search, setSearch] = useState(""),
    [start, setStart] = useState(""),
    [end, setEnd] = useState(""),
    [page, setPage] = useState(0),
    [desc, setDesc] = useState(false),
    [cluster, setCluster] = useState<Evidence[]>([]);
  const view = useRef<{ key: string; start: number; end: number } | undefined>(
    undefined,
  );
  const filterKey = [source, entity, search, start, end].join("|");
  const host = useRef<HTMLDivElement>(null),
    timeline = useRef<Timeline | null>(null),
    cb = useRef(onSelect);
  cb.current = onSelect;
  const matching = useMemo(
    () =>
      evidence
        .filter(
          (e) =>
            Number.isFinite(Date.parse(e.timestamp)) &&
            (source === "All" || e.source === source) &&
            (!entity ||
              (e.entity || "").toLowerCase().includes(entity.toLowerCase())) &&
            `${e.title} ${e.reference}`
              .toLowerCase()
              .includes(search.toLowerCase()) &&
            (!start || Date.parse(e.timestamp) >= Date.parse(start)) &&
            (!end || Date.parse(e.timestamp) <= Date.parse(end)),
        )
        .sort(
          (a, b) =>
            (Date.parse(a.timestamp) - Date.parse(b.timestamp)) *
            (desc ? -1 : 1),
        ),
    [evidence, source, entity, search, start, end, desc],
  );
  const keySet = new Set(keyEvidenceIds),
    keyEvents = matching.filter(
      (e) =>
        keySet.has(e.id) || (!keyEvidenceIds.length && e.kind === "siem_alert"),
    );
  const rows = mode === "key" ? keyEvents : matching;
  useEffect(() => setPage(0), [source, entity, search, start, end, mode]);
  useEffect(() => {
    const index = rows.findIndex((e) => e.id === selectedEvidenceId);
    if (index >= 0) setPage(Math.floor(index / 50));
  }, [selectedEvidenceId, rows.length]);
  const histogram = useMemo(() => {
    const sorted = [...matching].sort(
      (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp),
    );
    if (!sorted.length) return [];
    const min = Date.parse(sorted[0].timestamp),
      max = Date.parse(sorted.at(-1)!.timestamp),
      width = Math.max(1000, (max - min + 1) / 40),
      buckets = Array.from({ length: 40 }, (_, i) => ({
        start: min + i * width,
        end: min + (i + 1) * width,
        events: [] as Evidence[],
      }));
    for (const e of sorted)
      buckets[
        Math.min(39, Math.floor((Date.parse(e.timestamp) - min) / width))
      ].events.push(e);
    return buckets;
  }, [matching]);
  useEffect(() => {
    if (mode !== "forensic" || !host.current || !matching.length) return;
    const sorted = [...matching].sort(
      (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp),
    );
    const lanes = [...new Set(sorted.map((e) => e.source))];
    const items = new DataSet<DataItem>(),
      groups = new DataSet<DataGroup>(
        lanes.map((s) => {
          const el = document.createElement("span");
          el.textContent = s;
          return { id: s, content: el.outerHTML };
        }),
      );
    const t = new Timeline(host.current, items, groups, {
      height: "470px",
      showCurrentTime: false,
      stack: false,
      orientation: "top",
      zoomMin: 1000,
      zoomMax: Math.max(
        86400000,
        (Date.parse(sorted.at(-1)!.timestamp) -
          Date.parse(sorted[0].timestamp)) *
          2,
      ),
      editable: false,
    });
    timeline.current = t;
    let map = new Map<string, Evidence[]>();
    function render(begin: number, finish: number) {
      const width = Math.max(1000, (finish - begin) / 18),
        buckets = new Map<string, Evidence[]>();
      for (const e of sorted) {
        const time = Date.parse(e.timestamp);
        if (time < begin || time > finish) continue;
        const key = e.source + ":" + Math.floor((time - begin) / width);
        if (!buckets.has(key)) buckets.set(key, []);
        buckets.get(key)!.push(e);
      }
      map = buckets;
      items.clear();
      items.add(
        [...buckets].map(([id, events]) => {
          const label = document.createElement("span");
          label.textContent =
            events.length > 1
              ? `${events.length}`
              : short(events[0]).slice(0, 20);
          return {
            id,
            group: events[0].source,
            start: new Date(events[0].timestamp),
            content: label.outerHTML,
            type: "box" as const,
          };
        }),
      );
    }
    const min = Date.parse(sorted[0].timestamp),
      max = Math.max(min + 1000, Date.parse(sorted.at(-1)!.timestamp));
    const begin =
        view.current?.key === filterKey ? view.current.start : min - 1000,
      finish = view.current?.key === filterKey ? view.current.end : max + 1000;
    render(begin, finish);
    t.setWindow(new Date(begin), new Date(finish), { animation: false });
    t.on("rangechanged", (r) => {
      view.current = { key: filterKey, start: +r.start, end: +r.end };
      render(+r.start, +r.end);
    });
    t.on("select", (p) => {
      const events = map.get(String(p.items[0])) || [];
      setCluster(events);
      if (events.length === 1) cb.current(events[0]);
    });
    return () => {
      t.destroy();
      timeline.current = null;
    };
  }, [mode, matching]);
  return (
    <section
      className={`panel timeline-panel ${full ? "workspace-fullscreen" : ""}`}
    >
      <div className="toolbar segmented">
        {[
          ["key", "Key Events"],
          ["forensic", "Forensic Timeline"],
          ["table", "Event Table"],
        ].map(([id, title]) => (
          <button
            key={id}
            className={mode === id ? "active" : ""}
            onClick={() => setMode(id)}
          >
            {title}
          </button>
        ))}
        <button onClick={() => setFull(!full)}>
          {full ? "Exit fullscreen" : "Fullscreen"}
        </button>
      </div>
      <div className="toolbar">
        <select
          aria-label="Timeline source"
          value={source}
          onChange={(e) => setSource(e.target.value)}
        >
          <option>All</option>
          {[...new Set(evidence.map((e) => e.source))].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <input
          aria-label="Timeline entity"
          placeholder="Entity filter"
          value={entity}
          onChange={(e) => setEntity(e.target.value)}
        />
        <input
          aria-label="Search timeline"
          placeholder="Search all loaded events"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <input
          aria-label="Timeline start"
          type="datetime-local"
          value={start}
          onChange={(e) => setStart(e.target.value)}
        />
        <input
          aria-label="Timeline end"
          type="datetime-local"
          value={end}
          onChange={(e) => setEnd(e.target.value)}
        />
        <button onClick={() => setDesc(!desc)}>
          {desc ? "Newest first" : "Oldest first"}
        </button>
      </div>
      <p className="muted">
        {matching.length} matching timestamped references / {evidence.length}{" "}
        loaded. Source event timestamps retain original offsets; axis zone:{" "}
        {Intl.DateTimeFormat().resolvedOptions().timeZone}. Density uses all
        matching loaded references; load remaining source records in Evidence
        when coverage is partial.
      </p>
      {mode === "forensic" ? (
        <>
          <div className="event-density" aria-label="Event density histogram">
            {histogram.map((b, i) => (
              <button
                key={i}
                title={`${new Date(b.start).toISOString()} · ${b.events.length} events`}
                onClick={() => {
                  setCluster(b.events);
                  timeline.current?.setWindow(
                    new Date(b.start),
                    new Date(b.end),
                  );
                }}
                style={{
                  height: `${Math.max(3, (70 * b.events.length) / Math.max(1, ...histogram.map((x) => x.events.length)))}px`,
                }}
              />
            ))}
          </div>
          <div ref={host} />
          <p className="muted">
            Zoom to separate clusters · click a cluster to inspect every member.
            Labels omit full command lines.
          </p>
          {cluster.length > 0 && (
            <details open>
              <summary>{cluster.length} cluster members</summary>
              {cluster.map((e) => (
                <button key={e.id} onClick={() => onSelect(e)}>
                  {e.timestamp} · {short(e)}
                </button>
              ))}
            </details>
          )}
        </>
      ) : (
        <>
          {mode === "key" && (
            <p className="muted">
              Selection: source references linked to actual findings; if no
              finding links exist, recorded SIEM alerts. All timestamped
              evidence remains in Event Table.
            </p>
          )}
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Event time · original offset</th>
                  <th>Source</th>
                  <th>Event / entity</th>
                  <th>Reference</th>
                </tr>
              </thead>
              <tbody>
                {rows.slice(page * 50, (page + 1) * 50).map((e) => (
                  <tr key={e.id}>
                    <td>{e.timestamp}</td>
                    <td>{e.source}</td>
                    <td>
                      <button onClick={() => onSelect(e)} title={e.title}>
                        {short(e)}
                      </button>
                      <small>{e.entity}</small>
                    </td>
                    <td className="doc-ref">{e.reference}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="toolbar">
            <button disabled={!page} onClick={() => setPage(page - 1)}>
              Previous events
            </button>
            <span>
              Page {page + 1} · {rows.length} matching events
            </span>
            <button
              disabled={(page + 1) * 50 >= rows.length}
              onClick={() => setPage(page + 1)}
            >
              Next events
            </button>
          </div>
        </>
      )}
    </section>
  );
}
