import {readQueryCache} from "./queryCache";
import { normalizeSnapshot } from "../data/normalize";
import { request } from "../data/live";
import { WorkflowView } from "./WorkflowView";
import { QueryWorkspace as QueryPanel, DataOverview } from "./QueryWorkspace";
import { ArtifactRaw } from "./ArtifactRaw";
import { PanelBoundary } from "../components/PanelBoundary";
import {
  useCallback,
  useEffect,
  useState,
  useMemo,
  lazy,
  Suspense,
} from "react";
import {
  Shield,
  LayoutDashboard,
  Search,
  FolderOpen,
  Network,
  Info,
  RefreshCw,
  X,
  Activity,
  Play,
  FileText,
} from "lucide-react";
import {
  discover,
  listSessions,
  listArtifacts,
  getSnapshot,
  retrieve,
  startInvestigation,
  cancelRun,
} from "../data/live";
import type { Discovery, Json, LiveInvestigation } from "../data/normalize";
import type { Evidence } from "../data/types";
import { reportSnapshot } from "../data/report";
import { useResource } from "./useResource";
const AttackPath = lazy(() =>
  import("../features/AttackPath").then((m) => ({ default: m.AttackPath })),
);
const Chronology = lazy(() =>
  import("../features/Chronology").then((m) => ({ default: m.Chronology })),
);
const navigation = [
  ["overview", "Overview", LayoutDashboard],
  ["query", "AI Query", Search],
  ["history", "Investigation History", FolderOpen],
  ["reports", "Reports", FileText],
  ["cases", "Cases", FolderOpen],
  ["architecture", "Lab Architecture", Network],
  ["investigation", "New Investigation", Network],
] as const;
const tabNames = [
  "Summary",
  "Attack Path",
  "Timeline",
  "Findings & Review",
  "Agent Execution",
  "Report",
  "Evidence",
];
const recentAlerts = (signal: AbortSignal) =>
  retrieve({ operation: "alerts", limit: 8 }, signal);
function download(c: LiveInvestigation, note: string) {
  const blob = new Blob([reportSnapshot(c, note, false)], {
      type: "text/markdown;charset=utf-8",
    }),
    url = URL.createObjectURL(blob),
    a = document.createElement("a");
  a.href = url;
  a.download = `${c.id}-${c.runId || c.sourceType}.md`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function ErrorLine({
  message,
  retry,
}: {
  message: string;
  retry?: () => void;
}) {
  return message ? (
    <div className="inline-error" role="status">
      {message}
      {retry && <button onClick={retry}>Retry</button>}
    </div>
  ) : null;
}
function EvidenceTable({
  events,
  select,
  focusIds,
}: {
  focusIds?: string[];
  events: Evidence[];
  select: (e: Evidence) => void;
}) {
  const [filter, setFilter] = useState("");
  const [showContext, setShowContext] = useState(false);
  const [source, setSource] = useState("All"),
    [kindFilter, setKindFilter] = useState("All"),
    [entityFilter, setEntityFilter] = useState("");
  const [page, setPage] = useState(0);
  const rows = events
    .filter(
      (e) =>
        (!focusIds?.length || focusIds.includes(e.id)) &&
        (source === "All" || e.source === source) &&
        (kindFilter === "All" || e.kind === kindFilter) &&
        (!entityFilter ||
          (e.entity || "").toLowerCase().includes(entityFilter.toLowerCase())),
    )
    .filter((e) =>
      `${e.title} ${e.source} ${e.reference} ${e.entity} ${JSON.stringify(e.fields)}`
        .toLowerCase()
        .includes(filter.toLowerCase()),
    );
  return (
    <>
      <div className="toolbar">
        <input
          aria-label="Filter evidence"
          placeholder="Filter evidence, source, entity or document ID"
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value);
            setPage(0);
          }}
        />
        <small>
          {rows.length} / {events.length} loaded references
        </small>
        <label>
          <input
            type="checkbox"
            checked={showContext}
            onChange={(e) => setShowContext(e.target.checked)}
          />
          Host, rule and network context
        </label>
      </div>
      <div className="toolbar">
        <select
          aria-label="Evidence source"
          value={source}
          onChange={(e) => {
            setSource(e.target.value);
            setPage(0);
          }}
        >
          <option>All</option>
          {[...new Set(events.map((e) => e.source))].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <select
          aria-label="Evidence event type"
          value={kindFilter}
          onChange={(e) => {
            setKindFilter(e.target.value);
            setPage(0);
          }}
        >
          <option>All</option>
          {[...new Set(events.map((e) => e.kind))].map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
        <input
          aria-label="Evidence entity"
          placeholder="Filter entity"
          value={entityFilter}
          onChange={(e) => {
            setEntityFilter(e.target.value);
            setPage(0);
          }}
        />
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Event time · ISO offset</th>
              <th>Source</th>
              <th>Evidence</th>
              <th>Document reference</th>
              {showContext && <th>Context / all fields</th>}
            </tr>
          </thead>
          <tbody>
            {rows.slice(page * 100, (page + 1) * 100).map((e) => (
              <tr key={e.id}>
                <td>{e.timestamp || "Timestamp not supplied"}</td>
                <td>
                  {e.source}
                  <small>{e.kind}</small>
                </td>
                <td>
                  <button className="text-button" onClick={() => select(e)}>
                    {e.title.length > 150
                      ? e.title.slice(0, 147) + "…"
                      : e.title}
                  </button>
                </td>
                <td className="doc-ref">{e.reference}</td>
                {showContext && (
                  <td>
                    <details>
                      <summary>
                        {String(
                          e.fields?.host ||
                            (e.fields?.agent as Json)?.name ||
                            e.entity ||
                            "Event metadata",
                        )}
                      </summary>
                      <p>
                        Rule {String((e.fields?.rule as Json)?.id || "—")} ·
                        level {String((e.fields?.rule as Json)?.level ?? "—")} ·{" "}
                        {String(e.fields?.src_ip || e.fields?.SourceIp || "—")}{" "}
                        →{" "}
                        {String(
                          e.fields?.destination_ip ||
                            e.fields?.DestinationIp ||
                            "—",
                        )}
                      </p>
                      <pre className="raw-data">
                        {JSON.stringify(e.fields, null, 2)}
                      </pre>
                    </details>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!rows.length && (
        <div className="empty">No source-cited evidence available yet.</div>
      )}
      <div className="toolbar">
        <button disabled={!page} onClick={() => setPage(page - 1)}>
          Previous
        </button>
        <span>
          Page {page + 1} · {rows.length} matching loaded references
        </span>
        <button
          disabled={(page + 1) * 100 >= rows.length}
          onClick={() => setPage(page + 1)}
        >
          Next
        </button>
      </div>
    </>
  );
}
function StartPanel({
  onStarted,
  initial = "",
}: {
  onStarted: (id: string, run: string) => void;
  initial?: string;
}) {
  const [ioc, setIoc] = useState(initial),
    [timestamp, setTimestamp] = useState(""),
    [windowMinutes, setWindow] = useState(15),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  return (
    <section className="panel start-panel">
      <div className="section-heading">
        <h3>Start a live investigation</h3>
        <span className="badge">Existing LangGraph agent</span>
      </div>
      <p className="muted">
        IOC / host or time-first hunting. Runs independently of Case Store. This
        explicitly invokes the existing agent and may call configured LLM /
        enrichment providers.
      </p>
      <div className="toolbar">
        <input
          aria-label="Investigation IOC"
          placeholder="IP, host, domain or IOC"
          value={ioc}
          onChange={(e) => setIoc(e.target.value)}
        />
        <input
          aria-label="Investigation timestamp"
          type="datetime-local"
          value={timestamp}
          onChange={(e) => setTimestamp(e.target.value)}
        />
        <label>
          Window ± minutes
          <input
            aria-label="Investigation window minutes"
            type="number"
            min={1}
            max={120}
            value={windowMinutes}
            onChange={(e) => setWindow(Number(e.target.value))}
          />
        </label>
        <button
          className="primary"
          disabled={busy || (!ioc.trim() && !timestamp)}
          onClick={async () => {
            setBusy(true);
            setError("");
            try {
              const result = await startInvestigation({
                ioc,
                timestamp: timestamp
                  ? new Date(timestamp).toISOString()
                  : undefined,
                windowMinutes,
              });
              onStarted(result.id, result.runId);
            } catch (e) {
              setError((e as Error).message);
            } finally {
              setBusy(false);
            }
          }}
        >
          <Play size={15} />
          {busy ? "Starting…" : "Start investigation"}
        </button>
      </div>
      <ErrorLine message={error} />
    </section>
  );
}
export function LiveWorkspace({ onDemo }: { onDemo: () => void }) {
  const [route, setRoute] = useState(location.hash.slice(1) || "overview"),
    [tab, setTab] = useState(
      Math.max(
        0,
        [
          "summary",
          "attack-path",
          "timeline",
          "findings",
          "execution",
          "report",
          "evidence",
        ].indexOf(location.hash.split("/")[4] || "summary"),
      ),
    ),
    [selection, setSelection] = useState<{
      title: string;
      ids: string[];
      detail: string;
    }>(),
    [selectedEvidence, setSelectedEvidence] = useState<string>(),
    [transient, setTransient] = useState<LiveInvestigation | undefined>(()=>{const cached=readQueryCache();return location.hash.split("/")[1]==="retrieval"&&cached?.id===location.hash.split("/")[2]?normalizeSnapshot(cached):undefined}),
    [note, setNote] = useState(""),
    [search, setSearch] = useState(""),
    [actionError, setActionError] = useState("");
  const [evidenceFocus, setEvidenceFocus] = useState<string[]>();
  const [rawLoading, setRawLoading] = useState(false);
  const [rawExtra, setRawExtra] = useState<{ key: string; events: Json[] }>();
  const [listPages, setListPages] = useState<Record<string, number>>({});
  const [listSort, setListSort] = useState("Newest");
  const [inspectionPage, setInspectionPage] = useState(0);
  useEffect(() => setInspectionPage(0), [selection]);
  const [queryEvidence, setQueryEvidence] = useState<Evidence>();
  const [originals, setOriginals] = useState<Record<string, Evidence>>({});
  const [documentError, setDocumentError] = useState("");
  const [documentLoading, setDocumentLoading] = useState("");
  const parts = route.split("/"),
    page = parts[0],
    kind = parts[1],
    identifier = parts[2],
    runId = parts[3] && parts[3] !== "latest" ? parts[3] : undefined;
  const caps = useResource(discover, 30000),
    sessions = useResource(listSessions, 15000),
    artifacts = useResource(listArtifacts, 45000),
    alerts = useResource(recentAlerts, 60000);
  const loadSnapshot = useCallback(
    async (signal: AbortSignal) =>
      identifier && kind !== "retrieval"
        ? getSnapshot(kind, identifier, runId, signal)
        : undefined,
    [kind, identifier, runId],
  );
  const snapshot = useResource(loadSnapshot, 10000),
    base = kind === "retrieval" ? transient : snapshot.data;
  const rawKey = `${kind}/${identifier}/${runId}`;
  const c = useMemo(
    () =>
      base && rawExtra?.key === rawKey
        ? normalizeSnapshot({
            ...base.metadata.snapshot,
            events: rawExtra.events,
            coverage: {
              ...base.metadata.coverage,
              loadedRaw: rawExtra.events.length,
              complete:
                rawExtra.events.length >= base.metadata.coverage?.totalRaw,
            },
          })
        : base,
    [base, rawExtra, rawKey],
  );
  useEffect(() => {
    setSelectedEvidence(undefined);
    setEvidenceFocus(undefined);
    setNote("");
  }, [kind, identifier, runId]);
  const visibleFindings = evidenceFocus?.length
    ? (c?.findings || []).filter((f) =>
        f.evidenceIds.some((id) => evidenceFocus.includes(id)),
      )
    : c?.findings || [];
  function go(path: string) {
    location.hash = path;
  }
  function openSession(id: string, run?: string) {
    go(`investigation/session/${id}${run ? "/" + run : ""}`);
  }
  function inspect(e: Evidence) {
    setQueryEvidence(e);
    setSelectedEvidence(e.id);
    setSelection({
      title: e.title,
      ids: [e.id],
      detail: `${e.source} · ${e.kind}`,
    });
  }
  useEffect(() => {
    const change = () => {
      setRoute(location.hash.slice(1) || "overview");
      setSelection(undefined);

      setTab(
        Math.max(
          0,
          [
            "summary",
            "attack-path",
            "timeline",
            "findings",
            "execution",
            "report",
            "evidence",
          ].indexOf(location.hash.split("/")[4] || "summary"),
        ),
      );

      setActionError("");
    };
    addEventListener("hashchange", change);
    return () => removeEventListener("hashchange", change);
  }, []);
  const moduleList = caps.data?.capabilities || [];
  const visibleSessions = (sessions.data?.items || []).filter((t) =>
    `${t.id} ${t.ioc} ${t.resultStatus}`
      .toLowerCase()
      .includes(search.toLowerCase()),
  );
  const visibleArtifacts = (artifacts.data?.items || []).filter((t) =>
    `${t.id} ${t.ioc} ${t.title}`.toLowerCase().includes(search.toLowerCase()),
  );
  function list(items: Json[], type: string) {
    const paged = ["history", "reports"].includes(page),
      current = paged ? listPages[type] || 0 : 0;
    const sorted = [...items].sort(
      (a, b) =>
        String(b.updatedAt || b.createdAt || "").localeCompare(
          String(a.updatedAt || a.createdAt || ""),
        ) * (listSort === "Newest" ? 1 : -1),
    );
    return (
      <div className="live-list">
        {(paged ? sorted.slice(current * 20, (current + 1) * 20) : sorted).map(
          (item) => (
            <button
              key={item.id}
              onClick={() =>
                type === "session"
                  ? openSession(item.id)
                  : go(`investigation/artifact/${item.id}`)
              }
            >
              <div>
                <strong>
                  {type === "artifact"
                    ? item.title
                    : item.ioc || "Investigation session"}
                </strong>
                <small>
                  {type === "session"
                    ? "LangGraph session"
                    : "Saved report artifact"}{" "}
                  · {item.ioc} · {item.mode || "mode not supplied"}
                </small>
                <code>{item.id}</code>
              </div>
              <div>
                <span className="badge">
                  {item.resultStatus || item.status || "Unknown"}
                </span>
                <small>{item.updatedAt || item.createdAt}</small>
              </div>
            </button>
          ),
        )}
        {paged && (
          <div className="toolbar">
            <button
              disabled={!current}
              onClick={() =>
                setListPages({ ...listPages, [type]: current - 1 })
              }
            >
              Previous {type}s
            </button>
            <span>
              {items.length} matching · Page {current + 1}
            </span>
            <button
              disabled={(current + 1) * 20 >= items.length}
              onClick={() =>
                setListPages({ ...listPages, [type]: current + 1 })
              }
            >
              Next {type}s
            </button>
          </div>
        )}
        {!items.length && (
          <div className="empty">
            No {type === "session" ? "sessions" : "saved artifacts"} returned.
          </div>
        )}
      </div>
    );
  }
  const sourceSnapshot = selection?.ids.length
    ? c?.evidence.some((e) => e.id === selection.ids[0])
      ? c
      : alerts.data
    : undefined;
  return (
    <div className="app live-workspace">
      <aside className="sidebar">
        <a className="brand" href="#overview">
          <Shield />
          <div>
            Sentinel<span>INVESTIGATION STUDIO</span>
          </div>
        </a>
        <div className="nav-label">WORKSPACE</div>
        <nav>
          {navigation.map(([id, label, Icon]) => (
            <button
              key={id}
              className={page === id ? "active" : ""}
              onClick={() => go(id)}
            >
              <Icon size={19} />
              {label}
            </button>
          ))}
        </nav>
        <div className="side-bottom">
          <button onClick={() => go("system")}>
            <Info size={18} /> System Status
          </button>
          <p>
            LIVE WORKSPACE
            <br />
            <small>Existing agents & evidence</small>
          </p>
        </div>
      </aside>
      <main>
        <header>
          <span>
            Workspace /{" "}
            <b>
              {page === "system"
                ? "System Info"
                : page === "investigation" && identifier
                  ? "Investigation"
                  : navigation.find((n) => n[0] === page)?.[1] || "Overview"}
            </b>
          </span>
          <div>
            <span className="badge live">LIVE · REAL SOURCES</span>
            <button
              onClick={() => {
                caps.refresh();
                sessions.refresh();
                artifacts.refresh();
                alerts.refresh();
                snapshot.refresh();
              }}
              title="Refresh live modules"
            >
              <RefreshCw size={15} /> Refresh
            </button>
            <select
              aria-label="Data mode"
              value="live"
              onChange={(e) => {
                if (e.target.value === "demo") onDemo();
              }}
            >
              <option value="live">Live workspace</option>
              <option value="demo">Demo workspace</option>
            </select>
          </div>
        </header>
        <div className="workspace">
          <div className="page-heading">
            <div>
              <span className="eyebrow">SOC / LIVE OPERATIONS</span>
              <h1>
                {page === "overview"
                  ? "Evidence in context."
                  : page === "query"
                    ? "Query live evidence."
                    : page === "cases"
                      ? "Cases & investigation history"
                      : page === "history"
                        ? "Investigation History"
                        : page === "reports"
                          ? "Reports Library"
                          : page === "architecture"
                            ? "Lab Architecture"
                            : page === "investigation"
                              ? c?.title || "Investigation workspace"
                              : "System capabilities"}
              </h1>
              <p className="muted">
                {c && page === "investigation"
                  ? `${c.sourceType} · ${c.runId || "No LangGraph run ID"} · ${c.status}`
                  : "Partial availability is supported. Each module refreshes independently."}
              </p>
            </div>
          </div>
          {page === "overview" && <DataOverview />}
          {page === "architecture" && (
            <section className="panel">
              <h3>Evidence architecture</h3>
              <p>
                Agents → Wazuh Manager → Indexer → existing retrieval /
                investigation graph → Web adapters → investigation workspace.
              </p>
              <p>
                Zeek observes passively. Suricata alerts do not prove a DROP.
                Wazuh is telemetry, not a packet hop. Case Store is pending
                integration.
              </p>
            </section>
          )}
          {page === "overview" && (
            <>
              <div className="capability-grid">
                {moduleList
                  .filter((m) =>
                    ["wazuh", "query", "investigation", "agents"].includes(
                      m.id,
                    ),
                  )
                  .map((m) => (
                    <section className="panel capability-card" key={m.id}>
                      <span
                        className={`availability ${m.available ? "ready" : ""}`}
                      >
                        {m.available ? "Available" : "Unavailable"}
                      </span>
                      <h3>{m.name}</h3>
                      <small>{m.source}</small>
                      <p>{m.operations.join(" · ")}</p>
                      {m.reason && <small>{m.reason}</small>}
                    </section>
                  ))}
              </div>
              <ErrorLine message={caps.error} retry={caps.refresh} />
              <div className="overview-grid">
                <section className="panel">
                  <div className="section-heading">
                    <h3>Recent Wazuh alerts</h3>
                    <button onClick={alerts.refresh}>Refresh alerts</button>
                  </div>
                  {alerts.loading && <p>Retrieving alerts…</p>}
                  <ErrorLine message={alerts.error} retry={alerts.refresh} />
                  {alerts.data && (
                    <>
                      <small>
                        {alerts.updatedAt} · bounded last-24-hour retrieval
                      </small>
                      <EvidenceTable
                        events={alerts.data.evidence.filter((e) => e.raw)}
                        select={inspect}
                      />
                    </>
                  )}
                </section>
                <section className="panel">
                  <h3>Model / source visibility</h3>
                  <p>
                    {caps.data?.model.provider ||
                      "Checking provider configuration"}
                  </p>
                  <p>{caps.data?.model.model}</p>
                  <span className="badge">
                    {!caps.data
                      ? "Provider configuration pending"
                      : caps.data.model.configured
                        ? "Configured · inference not probed"
                        : "No model key configured"}
                  </span>
                  <h3 className="spaced">Wazuh agents</h3>
                  {caps.data?.sources.agents.map((a) => (
                    <div className="status-row" key={a.id}>
                      <span>
                        {a.name}
                        <small>{a.ip}</small>
                      </span>
                      <b>{a.status}</b>
                    </div>
                  ))}
                  <p className="muted">
                    No autonomous AI invocation when opening pages.
                  </p>
                  <button onClick={() => go("investigation")}>
                    Start investigation
                  </button>
                </section>
              </div>
              <section className="panel">
                <div className="section-heading">
                  <h3>Recent investigation sessions</h3>
                  <button onClick={() => go("history")}>All history</button>
                </div>
                <ErrorLine message={sessions.error} retry={sessions.refresh} />
                {list((sessions.data?.items || []).slice(0, 5), "session")}
              </section>
              <section className="panel">
                <h3>Saved report artifacts</h3>
                <ErrorLine
                  message={artifacts.error}
                  retry={artifacts.refresh}
                />
                {list((artifacts.data?.items || []).slice(0, 5), "artifact")}
              </section>
            </>
          )}
          <div style={{ display: page === "query" ? "block" : "none" }}>
            <QueryPanel
              discovery={caps.data}
              select={(e) => {
                setTransient(undefined);
                setSelection({ title: e.title, ids: [e.id], detail: e.source });
                setSelectedEvidence(e.id);
                setQueryEvidence(e);
              }}
              onExplore={(v) => {
                setTransient(v);
                go(`investigation/retrieval/${v.id}`);
              }}
            />
          </div>
          {page === "cases" && (
            <section className="panel">
              <h3>Cases</h3>
              <p>Persistent Case Store is not configured.</p>
              <a href="#history">Investigation History</a> ·{" "}
              <a href="#reports">Reports</a>
            </section>
          )}
          {["history", "reports"].includes(page) && (
            <>
              <section className="panel">
                <div className="toolbar">
                  <input
                    aria-label="Search live history"
                    placeholder="Search IOC, session ID, artifact name or result status"
                    value={search}
                    onChange={(e) => {
                      setSearch(e.target.value);
                      setListPages({});
                    }}
                  />
                  <button
                    onClick={() => {
                      sessions.refresh();
                      artifacts.refresh();
                    }}
                  >
                    Refresh history
                  </button>
                  <select
                    aria-label="History sort"
                    value={listSort}
                    onChange={(e) => {
                      setListSort(e.target.value);
                      setListPages({});
                    }}
                  >
                    <option>Newest</option>
                    <option>Oldest</option>
                  </select>
                </div>
                {page === "history" && (
                  <>
                    <h3>LangGraph sessions</h3>
                    <ErrorLine
                      message={sessions.error}
                      retry={sessions.refresh}
                    />
                    {list(visibleSessions, "session")}
                  </>
                )}
                {page === "reports" && (
                  <>
                    <h3 className="spaced">
                      Saved artifacts · standalone directory snapshots
                    </h3>
                    <ErrorLine
                      message={artifacts.error}
                      retry={artifacts.refresh}
                    />
                    {list(visibleArtifacts, "artifact")}
                  </>
                )}
              </section>
            </>
          )}
          {page === "investigation" && (
            <>
              {!identifier && (
                <>
                  <StartPanel onStarted={openSession} />
                  <section className="panel">
                    <h3>Open an existing session or artifact</h3>
                    <ErrorLine
                      message={sessions.error}
                      retry={sessions.refresh}
                    />
                    {list((sessions.data?.items || []).slice(0, 8), "session")}
                    <button onClick={() => go("history")}>
                      Browse all history
                    </button>
                  </section>
                </>
              )}
              {identifier && (
                <div className="toolbar">
                  <span className="badge">
                    {kind === "session"
                      ? "LangGraph session"
                      : kind === "artifact"
                        ? "Saved report artifact"
                        : "Retrieval snapshot"}
                  </span>
                  <a
                    href={
                      kind === "artifact"
                        ? "#reports"
                        : kind === "retrieval"
                          ? "#query"
                          : "#history"
                    }
                  >
                    ← Back to{" "}
                    {kind === "artifact"
                      ? "Reports"
                      : kind === "retrieval"
                        ? "Results"
                        : "Investigations"}
                  </a>
                  <a href="#overview">Overview</a> /{" "}
                  <a href="#history">Investigations</a>
                  <details>
                    <summary>Identity</summary>
                    <code className="doc-ref">
                      {identifier} / {runId}
                    </code>
                  </details>
                  <select
                    aria-label="Switch session"
                    value={kind === "session" ? identifier : ""}
                    onChange={(e) => openSession(e.target.value)}
                  >
                    <option value="">Switch session…</option>
                    {(sessions.data?.items || []).map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.ioc || t.createdAt || t.id}
                      </option>
                    ))}
                  </select>
                  {c?.runs.length ? (
                    <select
                      aria-label="Investigation run"
                      value={runId || c.runId}
                      onChange={(e) => openSession(identifier, e.target.value)}
                    >
                      {c.runs.map((r) => (
                        <option key={r.run_id} value={r.run_id}>
                          {r.run_id} · {r.status}
                        </option>
                      ))}
                    </select>
                  ) : null}
                  <button onClick={snapshot.refresh}>Refresh snapshot</button>
                  {c && ["pending", "running"].includes(c.runStatus || "") && (
                    <button
                      onClick={async () => {
                        try {
                          await cancelRun(c.id, c.runId);
                          snapshot.refresh();
                        } catch (e) {
                          setActionError((e as Error).message);
                        }
                      }}
                    >
                      Interrupt run
                    </button>
                  )}
                </div>
              )}
              <div className="tabs">
                {tabNames.map((t, i) => (
                  <button
                    key={t}
                    className={i === tab ? "active" : ""}
                    onClick={() => {
                      setTab(i);
                      go(
                        `investigation/${kind}/${identifier}/${runId || c?.runId || "latest"}/${["summary", "attack-path", "timeline", "findings", "execution", "report", "evidence"][i]}`,
                      );
                    }}
                  >
                    {t}
                  </button>
                ))}
              </div>
              <ErrorLine
                message={identifier ? snapshot.error : ""}
                retry={snapshot.refresh}
              />
              <ErrorLine message={actionError} />
              {evidenceFocus?.length && (
                <div className="toolbar">
                  <span>
                    Related evidence filter: {evidenceFocus.length} source
                    references
                  </span>
                  <button onClick={() => setEvidenceFocus(undefined)}>
                    Clear related evidence filter
                  </button>
                </div>
              )}
              {identifier && snapshot.loading && kind !== "retrieval" && (
                <section className="panel">Loading run snapshot…</section>
              )}
              {c ? (
                <>
                  {tab === 0 && (
                    <>
                      <div className="overview-grid">
                        <section className="panel">
                          <h3>Investigation summary</h3>
                          <p>{c.summary}</p>
                          <small>
                            {c.sourceType === "retrieval"
                              ? "Existing Python assessment; no AI inference in this retrieval."
                              : `Backend interpretation — analyst verification required. Hypothesis provider: ${c.metadata.state?.initial_hypothesis?.llm_provider || "not supplied"}`}
                          </small>
                          <div className="toolbar">
                            <span className="badge">{c.dataMode}</span>
                            <span className="badge">{c.status}</span>
                            <span className="badge">
                              {c.evidence.length} refs
                            </span>
                            <span className="badge">
                              {c.findings.length} findings
                            </span>
                          </div>
                          <p className="muted">{c.hypothesis}</p>
                          <p>
                            MITRE:{" "}
                            {c.techniques.join(", ") || "No mapping supplied"}
                          </p>
                        </section>
                        <section className="panel">
                          <h3>Limitations / missing evidence</h3>
                          {c.missingEvidence.map((s, i) => (
                            <p className="gap" key={i}>
                              {s}
                            </p>
                          ))}
                        </section>
                      </div>
                      <section className="panel">
                        <details>
                          <summary>
                            Threat intelligence / enrichment (existing output)
                          </summary>
                          <pre className="raw-data">
                            {JSON.stringify(c.enrichment, null, 2)}
                          </pre>
                        </details>
                        <details>
                          <summary>
                            Assessment metadata / correlation results
                          </summary>
                          <pre className="raw-data">
                            {JSON.stringify(
                              {
                                techniques: c.techniques,
                                clockSkew: c.metadata.assessment?.clock_skew,
                                correlation:
                                  c.metadata.state?.correlation_results,
                                tier: c.metadata.state?.investigation_tier,
                              },
                              null,
                              2,
                            )}
                          </pre>
                        </details>
                      </section>
                    </>
                  )}
                  {tab === 6 && (
                    <section className="panel">
                      <h3>Evidence workspace</h3>
                      <EvidenceTable
                        events={c.evidence}
                        select={inspect}
                        focusIds={evidenceFocus}
                      />
                      {kind === "artifact" && (
                        <>
                          <button
                            disabled={rawLoading}
                            onClick={async () => {
                              setRawLoading(true);
                              try {
                                let offset = 0;
                                const events: Json[] = [];
                                while (true) {
                                  const batch = await request<Json>(
                                    `web/artifacts/${identifier}/events?offset=${offset}&limit=500`,
                                  );
                                  events.push(...batch.events);
                                  if (batch.nextOffset === null) break;
                                  offset = batch.nextOffset;
                                }
                                setRawExtra({ key: rawKey, events });
                              } catch (e) {
                                setActionError((e as Error).message);
                              } finally {
                                setRawLoading(false);
                              }
                            }}
                          >
                            Load all saved raw events into investigation views
                          </button>
                          <p className="muted">
                            {c.metadata.coverage?.totalRaw} saved raw events;
                            current views include loaded raw and all structured
                            references. Source search below reads all raw
                            records.
                          </p>
                          <ArtifactRaw id={identifier} select={inspect} />
                        </>
                      )}
                    </section>
                  )}
                  {tab === 1 && (
                    <PanelBoundary>
                      <Suspense
                        fallback={
                          <section className="panel">Loading graph…</section>
                        }
                      >
                        <AttackPath
                          key={c.id + ":" + c.runId}
                          investigation={c}
                          selectedEvidenceId={selectedEvidence}
                          onSelect={(title, ids, detail) => {
                            setSelectedEvidence(ids[0]);
                            setSelection({ title, ids, detail });
                          }}
                        />
                      </Suspense>
                    </PanelBoundary>
                  )}
                  {tab === 2 && (
                    <PanelBoundary>
                      <Suspense
                        fallback={
                          <section className="panel">Loading timeline…</section>
                        }
                      >
                        <Chronology
                          key={c.id + ":" + c.runId}
                          keyEvidenceIds={c.findings.flatMap(
                            (f) => f.evidenceIds,
                          )}
                          evidence={c.evidence}
                          selectedEvidenceId={selectedEvidence}
                          onSelect={inspect}
                        />
                      </Suspense>
                    </PanelBoundary>
                  )}
                  {tab === 3 && (
                    <div className="overview-grid">
                      <section className="panel">
                        <h3>Findings · existing assessment</h3>
                        {[
                          ...new Set(
                            visibleFindings.map(
                              (f) =>
                                f.techniqueId ||
                                String(f.metadata?.kind || f.type),
                            ),
                          ),
                        ].map((group) => (
                          <details key={group}>
                            <summary>
                              {group} ·{" "}
                              {
                                visibleFindings.filter(
                                  (f) =>
                                    (f.techniqueId ||
                                      String(f.metadata?.kind || f.type)) ===
                                    group,
                                ).length
                              }{" "}
                              findings
                            </summary>
                            {visibleFindings
                              .filter(
                                (f) =>
                                  (f.techniqueId ||
                                    String(f.metadata?.kind || f.type)) ===
                                  group,
                              )
                              .map((f) => (
                                <article
                                  className={`finding ${f.type}`}
                                  key={f.id}
                                >
                                  <span className="eyebrow">
                                    {f.type}{" "}
                                    {f.techniqueId ? `· ${f.techniqueId}` : ""}
                                  </span>
                                  <p>{f.text}</p>
                                  {f.confidence && (
                                    <small>Confidence: {f.confidence}</small>
                                  )}
                                  <div className="toolbar">
                                    {f.evidenceIds.map((id) => (
                                      <button
                                        key={id}
                                        onClick={() => {
                                          const e = c.evidence.find(
                                            (e) => e.id === id,
                                          );
                                          if (e) inspect(e);
                                        }}
                                      >
                                        {id.length > 35 ? id.slice(-35) : id}
                                      </button>
                                    ))}
                                  </div>
                                  <details>
                                    <summary>Finding metadata</summary>
                                    <pre className="raw-data">
                                      {JSON.stringify(f.metadata, null, 2)}
                                    </pre>
                                  </details>
                                </article>
                              ))}
                          </details>
                        ))}
                        {!visibleFindings.length && (
                          <p className="muted">
                            No structured findings in the current checkpoint.
                          </p>
                        )}
                      </section>
                      <section className="panel">
                        <h3>Analyst review</h3>
                        <p className="muted">
                          Session-only notes. Persistent review storage is not
                          implemented; no backend save is claimed. Export
                          includes this note.
                        </p>
                        <textarea
                          aria-label="Live analyst note"
                          value={note}
                          onChange={(e) => setNote(e.target.value)}
                        />
                        <button onClick={() => download(c, note)}>
                          Export with note
                        </button>
                        <h3 className="spaced">
                          Hypothesis · requires validation
                        </h3>
                        <p>{c.hypothesis}</p>
                      </section>
                    </div>
                  )}
                  {tab === 4 && (
                    <section className="panel">
                      <h3>Agent execution · actual checkpoints</h3>
                      <WorkflowView
                        execution={c.execution}
                        runStatus={c.runStatus}
                      />
                      {!c.execution.length && (
                        <p className="muted">
                          {c.sourceType === "session"
                            ? "No checkpoints for this run yet. Pending runs refresh automatically."
                            : "This source is not a LangGraph execution. No trace is fabricated."}
                        </p>
                      )}
                      <details>
                        <summary>
                          Tool/query activity and recorded verification chain
                        </summary>
                        <pre className="raw-data">
                          {JSON.stringify(
                            {
                              queries: c.queries,
                              verification:
                                c.metadata.state?.verification_chain,
                              reTriage: c.metadata.state?.re_triage_history,
                              errors: c.metadata.state?.errors,
                            },
                            null,
                            2,
                          )}
                        </pre>
                      </details>
                    </section>
                  )}
                  {tab === 5 && kind === "artifact" && (
                    <div className="toolbar">
                      <a
                        href={`/api/web/artifacts/${identifier}/export?original=1`}
                      >
                        Download original report
                      </a>
                      <a href={`/api/web/artifacts/${identifier}/export`}>
                        Export all saved raw events
                      </a>
                    </div>
                  )}
                  {tab === 5 && (
                    <section className="panel">
                      <div className="section-heading">
                        <h3>Current snapshot report</h3>
                        <button
                          className="primary"
                          onClick={() => download(c, note)}
                        >
                          <FileText size={15} /> Export Markdown
                        </button>
                      </div>
                      <pre className="report">
                        {reportSnapshot(c, note, false)}
                      </pre>
                    </section>
                  )}
                </>
              ) : (
                <section className="panel empty">
                  {tabNames[tab]} remains available. Select a session, saved
                  artifact, or start a supported investigation. Data appears as
                  the existing agent produces it.
                </section>
              )}
            </>
          )}
          {page === "system" && (
            <>
              <section className="panel">
                <div className="section-heading">
                  <h3>Verified capability registry</h3>
                  <button onClick={caps.refresh}>Recheck capabilities</button>
                </div>
                <ErrorLine message={caps.error} retry={caps.refresh} />
                <p className="muted">
                  Last checked: {caps.data?.checkedAt || "Checking…"} ·
                  30-second cached discovery; independent background refresh
                  with backoff.
                </p>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Capability</th>
                        <th>Status</th>
                        <th>Operations</th>
                        <th>Source / reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {moduleList.map((m) => (
                        <tr key={m.id}>
                          <td>{m.name}</td>
                          <td>{m.available ? "Available" : "Unavailable"}</td>
                          <td>{m.operations.join(", ") || "None"}</td>
                          <td>
                            {m.source}
                            <small>{m.reason}</small>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
              <section className="panel">
                <h3>Runtime boundaries</h3>
                <p>
                  Browser → existing Nginx → existing LangGraph server + thin
                  Python adapters → Wazuh client / saved artifacts. No separate
                  service, persistent case database or realtime infrastructure
                  added.
                </p>
                <p>
                  Ask AI invokes the Query Agent; Start investigation invokes
                  the Investigation Agent. Timeline event time remains distinct
                  from checkpoint execution time. Backend clocks, provider
                  errors and telemetry gaps are preserved.
                </p>
              </section>
            </>
          )}
          <footer className="workspace-footer">
            <Activity size={14} /> Live sources · no demo substitution ·{" "}
            {snapshot.error
              ? "snapshot refresh error"
              : snapshot.refreshing
                ? "refreshing snapshot"
                : "independent module refresh"}
          </footer>
        </div>
      </main>
      {selection && (
        <div
          className="drawer-backdrop"
          onClick={() => setSelection(undefined)}
        >
          <aside
            className="inspector"
            role="dialog"
            aria-label="Evidence inspector"
            aria-modal="true"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="section-heading">
              <span className="eyebrow">LIVE EVIDENCE / METADATA</span>
              <button
                aria-label="Close inspector"
                onClick={() => setSelection(undefined)}
              >
                <X size={18} />
              </button>
            </div>
            <h2>{selection.title}</h2>
            <p className="muted">{selection.detail}</p>
            {c && (
              <div className="toolbar">
                {[
                  ["View Evidence", 6],
                  ["View Timeline", 2],
                  ["View Findings", 3],
                  ["View Attack Path", 1],
                ].map(([label, index]) => (
                  <button
                    key={label}
                    onClick={() => {
                      if (Number(index) === 6 || Number(index) === 3)
                        setEvidenceFocus(selection.ids);
                      setTab(Number(index));
                      go(
                        `investigation/${kind}/${identifier}/${runId || c.runId || "latest"}/${["summary", "attack-path", "timeline", "findings", "execution", "report", "evidence"][Number(index)]}`,
                      );
                      setSelection(undefined);
                    }}
                  >
                    {label}
                  </button>
                ))}
                <button
                  onClick={() =>
                    navigator.clipboard.writeText(selection.ids.join("\n"))
                  }
                >
                  Copy evidence IDs
                </button>
                <button
                  onClick={() => {
                    const blob = new Blob(
                      [
                        JSON.stringify(
                          c.evidence.filter((e) =>
                            selection.ids.includes(e.id),
                          ),
                          null,
                          2,
                        ),
                      ],
                      { type: "application/json" },
                    );
                    const url = URL.createObjectURL(blob),
                      a = document.createElement("a");
                    a.href = url;
                    a.download = "selected-evidence.json";
                    a.click();
                    setTimeout(() => URL.revokeObjectURL(url), 1000);
                  }}
                >
                  Export selected references
                </button>
              </div>
            )}
            {!selection.ids.length && (
              <p>No source evidence supplied for this relationship.</p>
            )}
            <div className="toolbar">
              <button
                disabled={!inspectionPage}
                onClick={() => setInspectionPage(inspectionPage - 1)}
              >
                Previous references
              </button>
              <span>
                {selection.ids.length} references · page {inspectionPage + 1}
              </span>
              <button
                disabled={(inspectionPage + 1) * 20 >= selection.ids.length}
                onClick={() => setInspectionPage(inspectionPage + 1)}
              >
                Next references
              </button>
            </div>
            {selection.ids
              .slice(inspectionPage * 20, (inspectionPage + 1) * 20)
              .map((id) => {
                const e =
                  sourceSnapshot?.evidence.find((e) => e.id === id) ||
                  (queryEvidence?.id === id && queryEvidence);
                return e ? (
                  <article className="evidence-detail" key={id}>
                    <h3>{e.source}</h3>
                    <time>{e.timestamp || "No valid event timestamp"}</time>
                    <p className="doc-ref">{e.reference}</p>
                    <p>{e.description}</p>
                    <h3>Normalized fields</h3>
                    <pre className="raw-data">
                      {JSON.stringify(e.fields, null, 2)}
                    </pre>
                    <h3>Raw event</h3>
                    {e.raw || originals[id]?.raw ? (
                      <pre className="raw-data">
                        {JSON.stringify(e.raw || originals[id]?.raw, null, 2)}
                      </pre>
                    ) : (
                      <>
                        <p>
                          Raw source is not included in this snapshot; source
                          document reference is preserved.
                        </p>
                        <button
                          disabled={documentLoading === id}
                          onClick={async () => {
                            setDocumentError("");
                            setDocumentLoading(id);
                            try {
                              const original = await retrieve({
                                operation: "document",
                                limit: 1,
                                reference: e.metadata?.sourceReference,
                              });
                              const found = original.evidence.find(
                                (record) => record.id === id,
                              );
                              if (!found)
                                throw new Error(
                                  "Source document is no longer available in the Indexer.",
                                );
                              setOriginals((current) => ({
                                ...current,
                                [id]: found,
                              }));
                            } catch (error) {
                              setDocumentError((error as Error).message);
                            } finally {
                              setDocumentLoading("");
                            }
                          }}
                        >
                          {documentLoading === id
                            ? "Loading original…"
                            : "Load original document"}
                        </button>
                        <ErrorLine message={documentError} />
                      </>
                    )}
                  </article>
                ) : (
                  <p key={id}>
                    Reference not present in current snapshot: {id}
                  </p>
                );
              })}
          </aside>
        </div>
      )}
    </div>
  );
}
