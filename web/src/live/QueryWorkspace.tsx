import { useState, useEffect } from "react";
import { readQueryCache, writeQueryCache } from './queryCache';
import { request } from "../data/live";
import {
  normalizeSnapshot,
  type Json,
  type Discovery,
  type LiveInvestigation,
} from "../data/normalize";
import type { Evidence } from "../data/types";

export function exportScope(spec: Json) {
  return (
    "/api/web/query/export?scope=" +
    encodeURIComponent(btoa(unescape(encodeURIComponent(JSON.stringify(spec)))))
  );
}
export function RangeControls({
  range,
  setRange,
  start,
  setStart,
  end,
  setEnd,
}: any) {
  return (
    <>
      <select
        aria-label="Data time range"
        value={range}
        onChange={(e) => setRange(e.target.value)}
      >
        {[
          "All available data",
          "Last 24 hours",
          "Last 7 days",
          "Last 14 days",
          "Custom",
        ].map((x) => (
          <option key={x}>{x}</option>
        ))}
      </select>
      {range === "Custom" && (
        <>
          <input
            aria-label="Start time"
            type="datetime-local"
            value={start}
            onChange={(e) => setStart(e.target.value)}
          />
          <input
            aria-label="End time"
            type="datetime-local"
            value={end}
            onChange={(e) => setEnd(e.target.value)}
          />
        </>
      )}
    </>
  );
}
export function rangeSpec(range: string, start: string, end: string): Json {
  if (range === "All available data") return { range: "all" };
  return {
    range: "custom",
    start:
      range === "Custom"
        ? new Date(start).toISOString()
        : new Date(
            Date.now() -
              (range === "Last 14 days"
                ? 14
                : range === "Last 7 days"
                  ? 7
                  : 1) *
                86400000,
          ).toISOString(),
    end:
      range === "Custom"
        ? new Date(end).toISOString()
        : new Date().toISOString(),
  };
}
export function QueryWorkspace({
  discovery,
  onExplore,
  select,
  structuredOnly = false,
}: {
  discovery?: Discovery;
  onExplore: (c: LiveInvestigation) => void;
  select: (e: Evidence) => void;
  structuredOnly?: boolean;
}) {
  const [mode, setMode] = useState(structuredOnly ? "Structured" : "Natural Language"),
    [question, setQuestion] = useState(readQueryCache()?.question || ""),
    [range, setRange] = useState("All available data"),
    [start, setStart] = useState(""),
    [end, setEnd] = useState(""),
    [source, setSource] = useState("all"),
    [entity, setEntity] = useState("network"),
    [params, setParams] = useState<Json>({}),
    [filters, setFilters] = useState<Json>({}),
    [limit, setLimit] = useState(100),
    [level, setLevel] = useState(0),
    [result, setResult] = useState<Json>(readQueryCache),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [page, setPage] = useState(0);
  const c = result ? normalizeSnapshot(result as any) : undefined;
  useEffect(()=>{if(result&&!writeQueryCache(result))setError('Browser session cache is full. Current results remain available; export or rerun after refresh.');},[result]);
  async function run(more = false) {
    setBusy(true);
    setError("");
    try {
      const spec = more
        ? { ...result!.querySpec, limit, cursor: result!.nextCursor }
        : {
            ...rangeSpec(range, start, end),
            source,
            entityType: entity,
            params: Object.fromEntries(
              Object.entries(params).filter(([, v]) => v !== ""),
            ),
            filters,
            minLevel: level,
            limit,
          };
      const next = await request<Json>(
        more || mode === "Structured" ? "web/query/page" : "web/query/natural",
        more ? spec : { ...spec, question },
      );
      if (more)
        setResult({
          ...result,
          ...next,
          id: result!.id,
          answer: result!.answer,
          plan: result!.plan,
          agentTrace: result!.agentTrace,
          events: [...result!.events, ...next.events],
          assessment: Object.fromEntries(
            [
              ...new Set([
                ...Object.keys(result!.assessment || {}),
                ...Object.keys(next.assessment || {}),
              ]),
            ].map((key) => [
              key,
              Array.isArray(next.assessment?.[key])
                ? [
                    ...(result!.assessment?.[key] || []),
                    ...next.assessment[key],
                  ]
                : (next.assessment?.[key] ?? result!.assessment?.[key]),
            ]),
          ),
          queries: [...(result!.queries || []), ...(next.queries || [])],
        });
      else {
        setResult(next);
        setPage(0);
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <section className="panel query-workspace">
        {!structuredOnly && <div className="toolbar segmented">
          {["Natural Language", "Structured"].map((m) => (
            <button
              key={m}
              className={m === mode ? "active" : ""}
              onClick={() => setMode(m)}
            >
              {m}
            </button>
          ))}
        </div>}
        {mode === "Natural Language" ? (
          <>
            <h3>Ask your evidence</h3>
            <textarea
              aria-label="Natural language question"
              placeholder="Hỏi bằng tiếng Việt or ask in English…"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
            />
            <div className="toolbar">
              {[
                "Tìm những IP có nhiều lần đăng nhập SSH thất bại",
                "Tìm các sự kiện PowerShell bất thường trên Windows",
                "Kiểm tra các cảnh báo Suricata",
              ].map((q) => (
                <button key={q} onClick={() => setQuestion(q)}>
                  {q}
                </button>
              ))}
            </div>
          </>
        ) : (
          <>
            <h3>Structured evidence query</h3>
            <details>
              <summary>
                Advanced filters · applied to all matching source documents
              </summary>
              <div className="query-fields">
                {[
                  "source_ip",
                  "destination_ip",
                  "host",
                  "agent",
                  "event_type",
                  "rule_id",
                  "source",
                  "rule_group",
                  "program",
                ].map((k) => (
                  <label key={k}>
                    {k}
                    <input
                      aria-label={"Filter " + k}
                      value={filters[k] || ""}
                      onChange={(e) =>
                        setFilters({ ...filters, [k]: e.target.value })
                      }
                    />
                  </label>
                ))}
              </div>
              <select
                value={entity}
                onChange={(e) => {
                  setEntity(e.target.value);
                  setParams({});
                }}
              >
                {Object.keys(
                  discovery?.querySchema || {
                    network: {},
                    process: {},
                    auth: {},
                    file: {},
                  },
                ).map((k) => (
                  <option key={k}>{k}</option>
                ))}
              </select>
              <div className="query-fields">
                {Object.keys(discovery?.querySchema[entity] || {}).map((k) => (
                  <label key={k}>
                    {k}
                    <input
                      value={params[k] || ""}
                      onChange={(e) =>
                        setParams({ ...params, [k]: e.target.value })
                      }
                    />
                  </label>
                ))}
              </div>
            </details>
          </>
        )}
        <div className="toolbar">
          <RangeControls
            {...{ range, setRange, start, setStart, end, setEnd }}
          />
          <select
            aria-label="Data source"
            value={source}
            onChange={(e) => setSource(e.target.value)}
          >
            <option value="all">Alerts + archives</option>
            <option value="alerts">Alerts</option>
            <option value="archives">Archives / raw</option>
          </select>
          <label>
            Batch
            <input
              type="number"
              min={1}
              max={500}
              value={limit}
              onChange={(e) => setLimit(+e.target.value)}
            />
          </label>
          <label>
            Min level
            <input
              type="number"
              min={0}
              max={16}
              value={level}
              onChange={(e) => setLevel(+e.target.value)}
            />
          </label>
          <button className="primary" disabled={busy} onClick={() => run()}>
            {busy
              ? "Querying…"
              : mode === "Natural Language"
                ? "Ask AI"
                : "Run query"}
          </button>
        </div>
        <p className="inline-error" role="status">
          {error}
        </p>
      </section>
      {result && c && (
        <section className="panel">
          <div className="section-heading">
            <h3>Query results</h3>
            <button onClick={() => onExplore(c)}>Explore results</button>
            <a href="#investigation">Investigate with AI</a>
            <a
              href={exportScope({
                ...result.querySpec,
                range: "custom",
                start: result.coverage?.start,
                end: result.coverage?.end,
              })}
            >
              Export all matching · JSONL
            </a>
          </div>
          <p className="coverage">
            {result.coverage?.totalAvailable?.toLocaleString()} available ·{" "}
            {result.coverage?.totalMatching?.toLocaleString()} matching ·{" "}
            {result.coverage?.loaded} loaded ·{" "}
            {result.coverage?.complete
              ? "Source traversal complete"
              : "Partial · more records available"}
          </p>
          {result.answer && (
            <div className="ai-answer">
              {String(result.answer)
                .split(/(\[wazuh-[^\]]+\])/g)
                .map((part, i) => {
                  const e = c.evidence.find((e) => `[${e.reference}]` === part);
                  return e ? (
                    <button
                      key={i}
                      className="text-button"
                      onClick={() => select(e)}
                    >
                      {part}
                    </button>
                  ) : (
                    <span key={i}>{part}</span>
                  );
                })}
            </div>
          )}
          {result.coverage?.groups?.length > 0 && (
            <details open>
              <summary>
                Exact aggregation · {result.coverage.groupCoverage}
              </summary>
              <div className="toolbar">
                {result.coverage.groups.map((g: Json) => (
                  <span className="badge" key={String(g.value)}>
                    {g.value ?? "Missing field"}: {g.count}
                  </span>
                ))}
              </div>
              <small>
                {result.coverage.groupCursor
                  ? "Partial group page; no global ranking asserted."
                  : "Groups complete."}
              </small>
              {result.coverage.groupCursor && (
                <button
                  onClick={async () => {
                    try {
                      const n = await request<Json>("web/data/summary", {
                        ...result.querySpec,
                        groupCursor: result.coverage.groupCursor,
                      });
                      setResult({
                        ...result,
                        coverage: {
                          ...n,
                          loaded: result.coverage.loaded,
                          complete: result.coverage.complete,
                          groups: [...result.coverage.groups, ...n.groups],
                        },
                      });
                    } catch (e) {
                      setError((e as Error).message);
                    }
                  }}
                >
                  Load more groups
                </button>
              )}
            </details>
          )}
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Event time</th>
                  <th>Source</th>
                  <th>Evidence</th>
                  <th>Reference</th>
                </tr>
              </thead>
              <tbody>
                {c.evidence.slice(page * 50, (page + 1) * 50).map((e) => (
                  <tr key={e.id}>
                    <td>{e.timestamp}</td>
                    <td>{e.source}</td>
                    <td>
                      <button onClick={() => select(e)}>
                        {e.title.slice(0, 100)}
                      </button>
                    </td>
                    <td className="doc-ref">{e.reference}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="toolbar">
            <button disabled={!page} onClick={() => setPage(page - 1)}>
              Previous
            </button>
            <span>
              Page {page + 1} · {c.evidence.length} loaded refs
            </span>
            <button
              disabled={(page + 1) * 50 >= c.evidence.length}
              onClick={() => setPage(page + 1)}
            >
              Next
            </button>
            {result.nextCursor && (
              <button disabled={busy} onClick={() => run(true)}>
                {busy ? "Loading…" : "Load next source batch"}
              </button>
            )}
          </div>
          <details>
            <summary>Query plan / retrieval trace</summary>
            <pre className="raw-data">
              {JSON.stringify(
                {
                  plan: result.plan,
                  agent: result.agentTrace,
                  queries: result.queries,
                  coverage: result.coverage,
                },
                null,
                2,
              )}
            </pre>
          </details>
          {result.followUps?.map((q: string) => (
            <button key={q} onClick={() => setQuestion(q)}>
              {q}
            </button>
          ))}
        </section>
      )}
    </>
  );
}

export function DataOverview() {
  const [range, setRange] = useState("All available data"),
    [start, setStart] = useState(""),
    [end, setEnd] = useState(""),
    [stats, setStats] = useState<Json>(),
    [error, setError] = useState("");
  async function load() {
    try {
      setStats(
        await request("web/data/summary", {
          ...rangeSpec(range, start, end),
          source: "all",
        }),
      );
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }
  useEffect(() => {
    load();
  }, []);
  return (
    <section className="panel">
      <div className="section-heading">
        <h3>Retained security data</h3>
        <RangeControls {...{ range, setRange, start, setStart, end, setEnd }} />
        <button onClick={load}>Update statistics</button>
      </div>
      {!stats && (
        <button onClick={load}>Read all available data statistics</button>
      )}
      <p role="status">{error}</p>
      {stats && (
        <>
          <div className="toolbar">
            <span className="badge">
              {stats.totalAvailable?.toLocaleString()} retained source documents
            </span>
            <span className="badge">
              {stats.totalMatching?.toLocaleString()} matching · exact
              aggregation
            </span>
          </div>
          <p>
            Retained: {stats.first} → {stats.last}
          </p>
          <p>
            Applied scope: {stats.start} → {stats.end}
          </p>
          <small>
            Updated {stats.checkedAt} · Indexer timestamp range; normalized
            security event timestamps may differ.
          </small>
        </>
      )}
    </section>
  );
}
