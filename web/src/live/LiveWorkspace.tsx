import {BrandMark} from "../components/BrandMark";
import {ContentText} from "./ContentLanguage";
import { StartPanel } from "./InvestigationStart";
import {readQueryCache} from "./queryCache";
import { normalizeSnapshot } from "../data/normalize";
import { request } from "../data/live";
import { WorkflowView } from "./WorkflowView";
import { QueryWorkspace as QueryPanel, DataOverview } from "./QueryWorkspace";
import { ArtifactRaw } from "./ArtifactRaw";
import { CasesWorkspace } from "./CasesWorkspace";
import { GlobalCaseQuery } from "./GlobalCaseQuery";
import { CaseOverview } from "./CaseOverview";
import { ReportsWorkspace } from "./ReportsWorkspace";
import {ReportViewer} from "./ReportViewer";
import { EventDetails } from "./EventDetails";
import { HistoryWorkspace } from "./HistoryWorkspace";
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
  LayoutDashboard,
  Search,
  FolderOpen,
  Network,
  Info,
  RefreshCw,
  X,
  Play,
  FileText,
} from "lucide-react";
import {
  discover,
  listSessions,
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
  ["query", "Tra cứu", Search],
  ["history", "Investigation History", FolderOpen],
  ["reports", "Reports", FileText],
  ["cases", "Cases", FolderOpen],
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
  const sourceCounts = new Map<string, number>();
  for (const event of events) sourceCounts.set(event.source, (sourceCounts.get(event.source) || 0) + 1);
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
      <p className="muted"><ContentText text={"Sources represented by the references below. A network connection can be recorded by Windows or by a network sensor; source availability alone does not prove it was investigated."}/></p>
      <div className="toolbar" aria-label="Evidence source coverage">
        {[...sourceCounts].sort(([a], [b]) => a.localeCompare(b)).map(([name, count]) => <button key={name} className="badge" onClick={() => { setSource(name); setPage(0); }}>{name} · {count} refs</button>)}
      </div>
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
export function LiveWorkspace() {
  const [aiTab, setAiTab] = useState("Natural Language");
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
  const [refreshRevision, setRefreshRevision] = useState(0);
  const [recordedExecution, setRecordedExecution] = useState<{key: string; steps: Json[]}>();
  const [sessionPickerActive, setSessionPickerActive] = useState(false);
  const [originals, setOriginals] = useState<Record<string, Evidence>>({});
  const [documentError, setDocumentError] = useState("");
  const [documentLoading, setDocumentLoading] = useState("");
  const parts = route.split("/"),
    page = parts[0],
    kind = parts[1],
    identifier = parts[2],
    runId = parts[3] && parts[3] !== "latest" ? parts[3] : undefined;
  // Historical review must not start unrelated live SIEM/runtime reads.
  const needsCaps = page === "system" || (page === "query" && aiTab === "Structured");
  const liveSessions = page === "history" || (page === "investigation" && (!identifier || (kind === "session" && !runId)));
  const needsSessions = liveSessions || (page === "investigation" && sessionPickerActive);
  const loadCaps = useCallback((signal: AbortSignal) => needsCaps ? discover(signal) : Promise.resolve(undefined), [needsCaps]);
  const loadSessions = useCallback((signal: AbortSignal) => needsSessions ? listSessions(signal) : Promise.resolve(undefined), [needsSessions]);
  const caps = useResource(loadCaps, needsCaps ? 30000 : 0),
    sessions = useResource(loadSessions, liveSessions ? 15000 : 0);
  const snapshotRunId = kind === "artifact" ? undefined : runId;
  const loadSnapshot = useCallback(
    async (signal: AbortSignal) =>
      page === "investigation" && identifier && kind !== "retrieval"
        ? getSnapshot(kind, identifier, snapshotRunId, signal)
        : undefined,
    [page, kind, identifier, snapshotRunId],
  );
  const pollSnapshot = useCallback((value: LiveInvestigation | undefined) => kind === "session" && !["success","completed","failed","error","interrupted","cancelled","canceled","timeout"].includes(value?.runStatus || ""), [kind]);
  const snapshot = useResource(loadSnapshot, kind === "artifact" ? 0 : 10000, pollSnapshot),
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
  const retainExecution = useCallback((steps: Json[]) => {
    if (!["success","completed","failed","error","interrupted","cancelled","canceled","timeout"].includes(c?.runStatus || "")) return;
    setRecordedExecution(old => old?.key === rawKey && old.steps === steps ? old : {key: rawKey, steps});
  }, [rawKey, c?.runStatus]);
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
      : undefined
    : undefined;
  return (
    <div className="app live-workspace">
      <aside className="sidebar">
        <a className="brand" href="#overview">
          <BrandMark />
          <div>
            SOC Trace<span>ĐIỀU TRA SỰ CỐ</span>
          </div>
        </a>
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

        </div>
      </aside>
      <main>
        <header>
          <span>
            <b>
              {page === "system"
                ? "System Info"
                : page === "investigation" && identifier
                  ? "Investigation"
                  : navigation.find((n) => n[0] === page)?.[1] || "Overview"}
            </b>
          </span>
          <div>
            <button
              onClick={() => {
                setRefreshRevision(value => value + 1);
                caps.refresh();
                sessions.refresh();
                snapshot.refresh();
              }}
              title="Refresh live modules"
            >
              <RefreshCw size={15} /> Refresh
            </button>
          </div>
        </header>
        <div className={`workspace ${page==="query"&&aiTab==="Natural Language"?"chat-workspace":""}`}>
          <div className="page-heading" hidden={page==="query"&&aiTab==="Natural Language"}>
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
              {c && page === "investigation" && <p className="muted">{`${c.sourceType} · ${c.runId || "No LangGraph run ID"} · ${c.status}`}</p>}
            </div>
          </div>
          {page === "overview" && <CaseOverview />}
          <div style={{ display: page === "query" ? "block" : "none" }}>
            <div className="toolbar segmented">{["Natural Language", "Structured", "New Investigation"].map(t =>
              <button key={t} className={aiTab === t ? "active" : ""} onClick={() => setAiTab(t)}>{{"Natural Language":"Hội thoại","Structured":"Truy vấn","New Investigation":"Điều tra mới"}[t]}</button>)}</div>
            <div hidden={aiTab !== "Natural Language"}><GlobalCaseQuery /></div>
            <div hidden={aiTab !== "New Investigation"}><StartPanel onStarted={openSession} /></div>
            <div hidden={aiTab !== "Structured"}>
            <QueryPanel
              structuredOnly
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
          </div>
          {page === "cases" && (
            <CasesWorkspace
              caseId={parts[1]}
              refreshRevision={refreshRevision}
              onOpenCase={(id) => go(`cases/${id}`)}
            />
          )}
          {page === "history" && <HistoryWorkspace sessions={sessions.data?.items || []} error={sessions.error} refreshRevision={refreshRevision} />}
          {page === "reports" && <ReportsWorkspace refreshRevision={refreshRevision} />}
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
                      {c?.metadata.snapshot?.dataOrigin && ` · ${c.metadata.snapshot.dataOrigin}`}
                      {c?.metadata.snapshot?.identity?.turn_id && ` · turn ${c.metadata.snapshot.identity.turn_id}`}
                    </code>
                  </details>
                  <select
                    aria-label="Switch session"
                    onFocus={() => setSessionPickerActive(true)}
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
              {c && <section className="panel" aria-label="Investigation evidence sources">
                <strong>Sources in {c.metadata.sourceCoverageScope}</strong>
                <div className="toolbar">{Object.entries(c.metadata.sourceCoverage || {}).sort(([a], [b]) => a.localeCompare(b)).map(([name, count]) => <span className="badge" key={name}>{name} · {String(count)} refs</span>)}</div>
                <small><ContentText text={"Counts refer to saved document references, not unique sessions or confirmed findings. Sources merely available in Wazuh are not included. Network Route shows only connections with recorded endpoints."}/></small>
              </section>}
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
                      {c.metadata.caseSummary && <section className="panel"><h3>Case Summary</h3><p><ContentText text={c.metadata.caseSummary}/></p>{c.metadata.category && <span className="badge">{c.metadata.category}</span>}</section>}
                      <div className="overview-grid">
                        <section className="panel">
                          <h3>Investigation summary</h3>
                          <p><ContentText text={c.summary}/></p>
                          <small>
                            {c.sourceType === "retrieval"
                              ? "Existing Python assessment; no AI inference in this retrieval."
                              : c.metadata.summarySource}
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
                          <h4>Initial Triage Assessment</h4>
                          <p><ContentText text={c.metadata.initialTriageAssessment || "Not supplied in this snapshot; original saved metadata remains available."}/></p>
                          {c.hypothesis!==c.metadata.initialTriageAssessment && c.hypothesis!=="No hypothesis supplied." && <><h4>Initial investigation hypothesis</h4><p className="muted"><ContentText text={c.hypothesis}/></p></>}
                          <h4>Investigation Verdict</h4>
                          <p><ContentText text={c.metadata.investigationVerdict}/></p>
                          <h4>Key Findings</h4>
                          <p>{c.findings.length} saved findings · references alone do not validate every claim. Review Findings &amp; Review for all findings and their source evidence.</p>
                          <p><strong>Evidence sources:</strong> {[...new Set(c.evidence.map(e => e.source))].sort().join(" · ") || "No source-cited evidence yet"}</p>
                          <small><ContentText text={"Sources in the current evidence projection; available SIEM sources are not counted as investigated evidence."}/></small>
                          <p>
                            MITRE ATT&amp;CK:{" "}
                            {c.techniques.join(", ") || "No mapping supplied"}
                          </p>
                        </section>
                        <section className="panel">
                          <h3>Limitations / missing evidence</h3>
                          {c.missingEvidence.map((s, i) => (
                            <p className="gap" key={i}><ContentText text={s}/></p>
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
                      {(kind === "artifact" || c?.metadata.snapshot?.artifactId) && (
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
                                    `web/artifacts/${c?.metadata.snapshot?.artifactId || identifier}/events?offset=${offset}&limit=500`,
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
                          <ArtifactRaw key={c?.metadata.snapshot?.artifactId || identifier} id={c?.metadata.snapshot?.artifactId || identifier} select={inspect} />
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
                                  <p><ContentText text={f.text}/></p>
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
                          <p className="muted"><ContentText text={"No structured findings in the current checkpoint."}/></p>
                        )}
                      </section>
                      <section className="panel">
                        <h3>Analyst review</h3>
                        <p className="muted"><ContentText text={"Session-only notes. Persistent review storage is not implemented; no backend save is claimed. Export includes this note."}/></p>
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
                        <p><ContentText text={c.hypothesis}/></p>
                      </section>
                    </div>
                  )}
                  {tab === 4 && (
                    <section className="panel">
                      <h3>Agent execution · actual checkpoints</h3>
                      <WorkflowView
                        execution={recordedExecution?.key === rawKey ? recordedExecution.steps : c.execution}
                        onExecution={retainExecution}
                        runStatus={c.runStatus}
                        threadId={kind === 'session' ? identifier : c.metadata.snapshot?.threadId}
                        runId={c.runId}
                      />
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
                  {tab === 5 && (kind === "artifact" || c?.metadata.snapshot?.artifactId) && (
                    <div className="toolbar">
                      <a
                        href={`/api/web/artifacts/${c?.metadata.snapshot?.artifactId || identifier}/export?original=1`}
                      >
                        Download original report
                      </a>
                      <a href={`/api/web/artifacts/${c?.metadata.snapshot?.artifactId || identifier}/export`}>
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
                      <ReportViewer investigation={c} note={note}/>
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
                  <h3>Service availability</h3>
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
                      {moduleList.filter(m => ["wazuh", "investigation", "query-agent", "case-store", "langsmith"].includes(m.id)).map((m) => (
                        <tr key={m.id}>
                          <td>{m.name}</td>
                          <td>{m.id === "langsmith" ? (m.available ? "Configured · remote unverified" : "Not configured") : m.id === "query-agent" ? (m.available ? "Saved reader available" : "Unavailable") : m.available ? "Available" : "Unavailable"}</td>
                          <td>{m.operations.join(", ") || "None"}</td>
                          <td>
                            {m.source}
                            <small><ContentText text={m.reason}/></small>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
              <section className="panel"><h3>AI model configuration</h3><p>{caps.data?.model.provider || "Unavailable"} · {caps.data?.model.model || "Model unavailable"}</p><p>{caps.data?.model.status || "Configuration has not been read"}. Configured credentials do not verify provider balance or successful inference.</p></section>
            </>
          )}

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
              <p><ContentText text={"No source evidence supplied for this relationship."}/></p>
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
                    <p><ContentText text={e.description}/></p>
                    <details><summary>Normalized fields / JSON</summary>
                    <pre className="raw-data">
                      {JSON.stringify(e.fields, null, 2)}
                    </pre></details>
                    {e.raw || originals[id]?.raw ? (
                      <EventDetails event={(e.raw || originals[id]?.raw) as Json} />
                    ) : (
                      <>
                        <p><ContentText text={"Raw source is not included in this snapshot; source document reference is preserved."}/></p>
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
