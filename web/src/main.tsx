import { PanelBoundary } from "./components/PanelBoundary";
import { LiveWorkspace } from "./live/LiveWorkspace";
import { useEffect, useState, useRef, lazy, Suspense } from "react";
import { createRoot } from "react-dom/client";
import {
  Shield,
  LayoutDashboard,
  Search,
  FolderOpen,
  Network,
  Info,
  ChevronRight,
  FileText,
  Activity,
  X,
  Copy,
} from "lucide-react";
import { demoAdapter } from "./data/demo";
import { apiRead, liveAdapter, capabilities } from "./data/live";
import { reportSnapshot, loadReview } from "./data/report";
import type { Investigation, Evidence } from "./data/types";
const AttackPath = lazy(() =>
  import("./features/AttackPath").then((m) => ({ default: m.AttackPath })),
);
const Chronology = lazy(() =>
  import("./features/Chronology").then((m) => ({ default: m.Chronology })),
);
import "./styles.css";
const nav = [
  ["overview", "Overview", LayoutDashboard],
  ["query", "AI Query", Search],
  ["cases", "Cases", FolderOpen],
  ["investigation", "Investigation", Network],
] as const;
const tabs = [
  "Overview / Evidence",
  "Attack Path",
  "Timeline",
  "Findings & Review",
  "Report",
];
function App() {
  const [route, setRoute] = useState(location.hash.slice(1) || "overview");
  const [mode, setMode] = useState<"demo" | "live">("live");
  const [items, setItems] = useState<Investigation[]>([]),
    [loading, setLoading] = useState(false),
    [error, setError] = useState(""),
    [revision, setRevision] = useState(0);
  const [tab, setTab] = useState(0),
    [search, setSearch] = useState(""),
    [status, setStatus] = useState("All");
  const [question, setQuestion] = useState(""),
    [queryCase, setQueryCase] = useState("CASE-024"),
    [range, setRange] = useState("Case window"),
    [start, setStart] = useState(""),
    [end, setEnd] = useState(""),
    [answer, setAnswer] = useState<Investigation>(),
    [queryState, setQueryState] = useState("idle");
  const [api, setApi] = useState("Checking…"),
    [inspector, setInspector] = useState<{
      title: string;
      ids: string[];
      detail: string;
    }>(),
    [note, setNote] = useState(""),
    [reviewed, setReviewed] = useState(false),
    [storageMessage, setStorageMessage] = useState("");
  const queryVersion = useRef(0);
  const page = route.split("/")[0],
    caseId = route.split("/")[1],
    c = items.find((x) => x.id === caseId) ?? (!caseId ? items[0] : undefined),
    adapter = mode === "demo" ? demoAdapter : liveAdapter;
  const reviewKey = `soc-web:demo:${c?.id}:${c?.runId}`;
  useEffect(() => {
    queryVersion.current++;
    setAnswer(undefined);
    setQueryState("idle");
  }, [mode, queryCase, question, range, start, end]);
  function go(path: string) {
    location.hash = path;
  }
  useEffect(() => {
    const h = () => {
      setRoute(location.hash.slice(1) || "overview");
      setInspector(undefined);
      setTab(0);
    };
    addEventListener("hashchange", h);
    return () => removeEventListener("hashchange", h);
  }, []);
  useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    setItems([]);
    setAnswer(undefined);
    setQueryState("idle");
    adapter
      .listCases()
      .then((v) => {
        if (active) setItems(v);
      })
      .catch((e) => {
        if (active) setError(e.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [adapter, revision]);
  useEffect(() => {
    setInspector(undefined);
    setStorageMessage("");
    const r = loadReview(reviewKey);
    setNote(r.note || "");
    setReviewed(!!r.reviewed);
  }, [reviewKey]);
  async function health() {
    setApi("Checking…");
    try {
      const r = await apiRead("ok");
      setApi(r.ok ? "Connected" : "Unexpected health response");
    } catch {
      setApi("Unavailable");
    }
  }
  useEffect(() => {
    health();
  }, []);
  function inspect(e: Evidence) {
    setInspector({
      title: e.title,
      ids: [e.id],
      detail: `${e.id} · ${e.kind}`,
    });
  }
  function saveReview() {
    try {
      localStorage.setItem(reviewKey, JSON.stringify({ note, reviewed }));
      setStorageMessage("Saved locally · DEMO review only");
    } catch {
      setStorageMessage("Browser storage unavailable · review not saved");
    }
  }
  async function query() {
    const version = ++queryVersion.current;
    setQueryState("loading");
    setAnswer(undefined);
    try {
      let from = start,
        to = end;
      if (range === "Case window") {
        const es = items.find((c) => c.id === queryCase)?.evidence || [];
        from = es[0]?.timestamp || "";
        to = es.at(-1)?.timestamp || "";
      } else if (range !== "Custom") {
        to = new Date().toISOString();
        from = new Date(
          Date.now() - (range === "Last hour" ? 3600000 : 86400000),
        ).toISOString();
      }
      if (
        range === "Custom" &&
        (!from || !to || Date.parse(from) > Date.parse(to))
      ) {
        setQueryState("error: Select a valid custom start and end.");
        return;
      }
      const result = await adapter.runQuery({
        question,
        caseId: queryCase,
        start: from,
        end: to,
      });
      if (version !== queryVersion.current) return;
      setAnswer(result);
      setQueryState(result ? "ready" : "empty");
    } catch (e) {
      if (version !== queryVersion.current) return;
      setQueryState(`error: ${(e as Error).message}`);
    }
  }
  const filtered = items.filter(
    (c) =>
      `${c.id} ${c.title} ${c.ip} ${c.host}`
        .toLowerCase()
        .includes(search.toLowerCase()) &&
      (status === "All" || c.status === status),
  );
  function caseList(list: Investigation[]) {
    return (
      <div className="case-list">
        {list.map((c) => (
          <button key={c.id} onClick={() => go(`investigation/${c.id}`)}>
            <div className={`severity ${c.severity.toLowerCase()}`} />
            <FolderOpen size={21} />
            <div>
              <small>{c.id} · DEMO</small>
              <strong>{c.title}</strong>
              <span>
                {c.host} · {c.ip}
              </span>
            </div>
            <span className="badge">{c.status}</span>
            <ChevronRight size={18} />
          </button>
        ))}
        {!list.length && <div className="empty">No cases found.</div>}
      </div>
    );
  }
  function evidenceTable(es: Evidence[]) {
    return (
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Event time (ISO offset)</th>
              <th>Source / type</th>
              <th>Evidence</th>
              <th>Reference</th>
            </tr>
          </thead>
          <tbody>
            {es.map((e) => (
              <tr key={e.id}>
                <td>{e.timestamp}</td>
                <td>
                  {e.source}
                  <small>{e.kind}</small>
                </td>
                <td>
                  <button className="text-button" onClick={() => inspect(e)}>
                    {e.title}
                  </button>
                </td>
                <td>{e.reference}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!es.length && <div className="empty">No evidence available.</div>}
      </div>
    );
  }
  if (mode === "live") return <LiveWorkspace onDemo={() => setMode("demo")} />;
  return (
    <div className="app">
      <aside className="sidebar">
        <a className="brand" href="#overview">
          <Shield />
          <div>
            Sentinel<span>INVESTIGATION STUDIO</span>
          </div>
        </a>
        <div className="nav-label">WORKSPACE</div>
        <nav>
          {nav.map(([id, label, Icon]) => (
            <button
              key={id}
              className={page === id ? "active" : ""}
              onClick={() =>
                go(id === "investigation" && c ? `investigation/${c.id}` : id)
              }
            >
              <Icon size={19} />
              {label}
            </button>
          ))}
        </nav>
        <div className="side-bottom">
          <button onClick={() => go("system")}>
            <Info size={18} /> System info
          </button>
          <p>
            LOCAL WORKSPACE
            <br />
            <small>Read-oriented investigation</small>
          </p>
        </div>
      </aside>
      <main>
        <header>
          <span>
            Workspace <ChevronRight size={14} />{" "}
            <b>{nav.find((n) => n[0] === page)?.[1] || "System Info"}</b>
          </span>
          <div>
            <span className={`badge ${mode === "demo" ? "demo" : ""}`}>
              {mode === "demo" ? "DEMO · FIXTURE DATA" : "LIVE · NO DEMO DATA"}
            </span>
            <select
              aria-label="Data mode"
              value={mode}
              onChange={(e) => {
                setMode(e.target.value as "demo" | "live");
                setInspector(undefined);
              }}
            >
              <option value="demo">Demo workspace</option>
              <option value="live">Live workspace</option>
            </select>
          </div>
        </header>
        <div className="workspace">
          <div className="page-heading">
            <div>
              <div className="eyebrow">SOC AI / {mode.toUpperCase()}</div>
              <h1>
                {page === "investigation"
                  ? c?.title || "Investigation"
                  : page === "overview"
                    ? "Investigate with context."
                    : page === "query"
                      ? "Ask the evidence."
                      : page === "cases"
                        ? "Case workspace"
                        : "System information"}
              </h1>
              <p className="muted">
                {page === "overview"
                  ? "From a question to a defensible conclusion. Keep every claim connected to its evidence."
                  : page === "investigation"
                    ? `${c?.id || "No case selected"} · ${c?.runId || "No run"} · ${c?.status || "Unavailable"}`
                    : "Evidence first. Facts, hypotheses and gaps stay distinguishable."}
              </p>
            </div>
            {c && page === "investigation" && (
              <span className="badge demo">{c.severity} · DEMO</span>
            )}
          </div>
          {loading && <section className="panel">Loading cases…</section>}
          {error && (
            <section className="notice">
              <strong>Live data unavailable</strong>
              <p>{error}</p>
              <button onClick={() => setRevision((r) => r + 1)}>Retry</button>
              <button onClick={() => setMode("demo")}>Choose DEMO</button>
            </section>
          )}
          {page === "overview" && (
            <>
              <div className="overview-grid">
                <section className="panel hero">
                  <span className="eyebrow">AI-ASSISTED INVESTIGATION</span>
                  <h2>
                    Start with a question.
                    <br />
                    Follow the evidence.
                  </h2>
                  <p>
                    Explore authentication, network reconnaissance or web
                    activity in a focused investigation workspace.
                  </p>
                  <textarea
                    aria-label="Overview question"
                    placeholder="Investigate SSH authentication failures on APP01…"
                    value={question}
                    onChange={(e) => setQuestion(e.target.value)}
                  />
                  <div className="toolbar">
                    <span className="muted">
                      {mode === "demo"
                        ? "Local fixtures · no LLM invoked"
                        : "Query adapter not configured"}
                    </span>
                    <button className="primary" onClick={() => go("query")}>
                      Open AI Query
                    </button>
                  </div>
                </section>
                <section className="panel">
                  <h3>Connections</h3>
                  <div className="status-row">
                    <span>LangGraph API</span>
                    <b>{api}</b>
                  </div>
                  <div className="status-row">
                    <span>Case Store</span>
                    <b>Not configured</b>
                  </div>
                  <div className="status-row">
                    <span>Query Agent API</span>
                    <b>Not configured</b>
                  </div>
                  <div className="status-row">
                    <span>Data source</span>
                    <b>{mode === "demo" ? "DEMO fixtures" : "Live adapter"}</b>
                  </div>
                  <button className="text-button" onClick={() => go("system")}>
                    View system information
                  </button>
                </section>
              </div>
              <section className="panel">
                <div className="section-heading">
                  <h3>Recent cases</h3>
                  <button onClick={() => go("cases")}>All cases</button>
                </div>
                {caseList(items)}
              </section>
              <div className="shortcut-grid">
                {[
                  ["SSH authentication", "CASE-024"],
                  ["Network reconnaissance", "CASE-023"],
                  ["Suspicious web request", "CASE-022"],
                ].map(([q, id]) => (
                  <button
                    key={id}
                    onClick={() => {
                      setQuestion(q);
                      setQueryCase(id);
                      go("query");
                    }}
                  >
                    <Search size={18} />
                    {q}
                  </button>
                ))}
              </div>
            </>
          )}
          {page === "cases" && (
            <section className="panel">
              <div className="toolbar">
                <input
                  aria-label="Search cases"
                  placeholder="Search ID, title, IP or host…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                <select
                  aria-label="Case status"
                  value={status}
                  onChange={(e) => setStatus(e.target.value)}
                >
                  <option>All</option>
                  {[...new Set(items.map((c) => c.status))].map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
                <span className="muted">
                  {filtered.length} cases · {mode.toUpperCase()}
                </span>
              </div>
              {caseList(filtered)}
            </section>
          )}
          {page === "query" && (
            <>
              <section className="panel">
                <label htmlFor="question">Investigation question</label>
                <textarea
                  id="question"
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  placeholder="Try SSH, Nmap scan, or Nginx web request…"
                />
                <div className="toolbar">
                  <select
                    aria-label="Query dataset"
                    value={queryCase}
                    onChange={(e) => {
                      setQueryCase(e.target.value);
                      setAnswer(undefined);
                      setQueryState("idle");
                    }}
                  >
                    {items.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.id} · {c.title}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Time range"
                    value={range}
                    onChange={(e) => setRange(e.target.value)}
                  >
                    {[
                      "Case window",
                      "Last hour",
                      "Last 24 hours",
                      "Custom",
                    ].map((v) => (
                      <option key={v}>{v}</option>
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
                  <button
                    className="primary"
                    disabled={!question.trim() || queryState === "loading"}
                    onClick={query}
                  >
                    {queryState === "loading" ? "Searching…" : "Run query"}
                  </button>
                </div>
                <small>
                  DEMO matches selected fixture topic and time window. Presets
                  use current time; historical fixtures may have no results.
                </small>
              </section>
              {queryState === "empty" && (
                <section className="panel empty">
                  No demo match in this dataset / time range. No AI conclusion
                  was generated.<button onClick={query}>Retry query</button>
                </section>
              )}
              {queryState.startsWith("error") && (
                <section className="notice">
                  {queryState}
                  <button onClick={query}>Retry</button>
                </section>
              )}
              {answer && (
                <section className="panel">
                  <div className="section-heading">
                    <h3>Sample answer · DEMO / NOT AI</h3>
                    <button onClick={() => go(`investigation/${answer.id}`)}>
                      Open investigation
                    </button>
                  </div>
                  <p>{answer.summary}</p>
                  {evidenceTable(answer.evidence)}
                  <details>
                    <summary>Retrieval trace · DEMO</summary>
                    <p>
                      Dataset: {answer.id} · local fixture adapter ·{" "}
                      {answer.evidence.length} records · LLM not invoked. This
                      is not a LangGraph execution trace.
                    </p>
                  </details>
                </section>
              )}
            </>
          )}
          {page === "investigation" && c && (
            <>
              <div className="tabs">
                {tabs.map((t, i) => (
                  <button
                    key={t}
                    className={i === tab ? "active" : ""}
                    onClick={() => {
                      setTab(i);
                      setInspector(undefined);
                    }}
                  >
                    {t}
                  </button>
                ))}
              </div>
              {tab === 0 && (
                <>
                  <div className="overview-grid">
                    <section className="panel">
                      <h3>Investigation summary</h3>
                      <p>{c.summary}</p>
                      <div className="toolbar">
                        <span className="badge">{c.host}</span>
                        <span className="badge">{c.ip}</span>
                        <span className="badge">
                          {c.evidence.length} references
                        </span>
                      </div>
                      <small>
                        DEMO timestamps assume UTC+07:00. Source references are
                        illustrative.
                      </small>
                    </section>
                    <section className="panel">
                      <h3>Evidence gaps</h3>
                      {c.missingEvidence.map((s) => (
                        <p key={s} className="gap">
                          {s}
                        </p>
                      ))}
                    </section>
                  </div>
                  <section className="panel">
                    <h3>Evidence register</h3>
                    {evidenceTable(c.evidence)}
                    <details>
                      <summary>Run history / execution trace</summary>
                      <p>
                        Not integrated: fixture run {c.runId} is not a real
                        LangGraph run. Existing agent history requires a
                        verified case-to-thread/run mapping.
                      </p>
                    </details>
                  </section>
                </>
              )}
              {tab === 1 && (
                <PanelBoundary>
                  <Suspense
                    fallback={
                      <section className="panel">Loading graph…</section>
                    }
                  >
                    <AttackPath
                      key={c.id}
                      investigation={c}
                      onSelect={(title, ids, detail) =>
                        setInspector({ title, ids, detail })
                      }
                    />
                  </Suspense>
                </PanelBoundary>
              )}{" "}
              {tab === 2 && (
                <PanelBoundary>
                  <Suspense
                    fallback={
                      <section className="panel">Loading timeline…</section>
                    }
                  >
                    <Chronology
                      key={c.id}
                      evidence={c.evidence}
                      onSelect={inspect}
                    />
                  </Suspense>
                </PanelBoundary>
              )}{" "}
              {tab === 3 && (
                <div className="overview-grid">
                  <section className="panel">
                    <h3>Findings & confidence</h3>
                    {c.findings.map((f) => (
                      <article className={`finding ${f.type}`} key={f.id}>
                        <span className="eyebrow">
                          {f.type} ·{" "}
                          {f.type === "hypothesis"
                            ? "unconfirmed"
                            : "fixture observation"}
                        </span>
                        <p>{f.text}</p>
                        <div className="toolbar">
                          {f.evidenceIds.map((id) => (
                            <button
                              key={id}
                              onClick={() => {
                                const e = c.evidence.find((e) => e.id === id);
                                if (e) inspect(e);
                              }}
                            >
                              {id}
                            </button>
                          ))}
                        </div>
                      </article>
                    ))}
                    <h3>Missing evidence / next queries</h3>
                    {c.missingEvidence.map((s) => (
                      <button
                        className="followup"
                        key={s}
                        onClick={() => {
                          setQueryCase(c.id);
                          setQuestion(s);
                          setAnswer(undefined);
                          setQueryState("idle");
                          go("query");
                        }}
                      >
                        {s}
                      </button>
                    ))}
                  </section>
                  <section className="panel">
                    <h3>Analyst review</h3>
                    <p className="muted">
                      DEMO · saved only in this browser, scoped by case and run.
                    </p>
                    <textarea
                      aria-label="Analyst note"
                      value={note}
                      onChange={(e) => {
                        setNote(e.target.value);
                        setStorageMessage("Unsaved changes");
                      }}
                    />
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={reviewed}
                        onChange={(e) => {
                          setReviewed(e.target.checked);
                          setStorageMessage("Unsaved changes");
                        }}
                      />{" "}
                      Mark locally reviewed
                    </label>
                    <button className="primary" onClick={saveReview}>
                      Save local review
                    </button>
                    <p role="status">{storageMessage}</p>
                  </section>
                </div>
              )}{" "}
              {tab === 4 && (
                <section className="panel">
                  <div className="section-heading">
                    <h3>Report snapshot · DEMO</h3>
                    <button
                      className="primary"
                      onClick={() => {
                        const blob = new Blob(
                            [reportSnapshot(c, note, reviewed)],
                            { type: "text/markdown;charset=utf-8" },
                          ),
                          url = URL.createObjectURL(blob);
                        const a = document.createElement("a");
                        a.href = url;
                        a.download = `${c.id}-${c.runId}.md`;
                        a.click();
                        setTimeout(() => URL.revokeObjectURL(url), 1000);
                      }}
                    >
                      <FileText size={16} /> Export Markdown
                    </button>
                  </div>
                  <pre className="report">
                    {reportSnapshot(c, note, reviewed)}
                  </pre>
                </section>
              )}
            </>
          )}
          {page === "investigation" && !c && !loading && !error && (
            <section className="panel empty">
              Case not found. Select a case from the case workspace.
              <button onClick={() => go("cases")}>Open cases</button>
            </section>
          )}
          {page === "system" && (
            <section className="panel">
              <h3>Integration capabilities</h3>
              <p>
                Browser → Nginx Web → optional LangGraph API. Wazuh and LLM
                remain behind the existing agent.
              </p>
              <div className="status-row">
                <span>API health: {api}</span>
                <button onClick={health}>Retry health check</button>
              </div>
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Module</th>
                      <th>Verified mapping</th>
                      <th>Status / limits</th>
                    </tr>
                  </thead>
                  <tbody>
                    {capabilities.map(([a, b, c]) => (
                      <tr key={a}>
                        <td>{a}</td>
                        <td>{b}</td>
                        <td>{c}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p>
                Network Route illustrates lab design; it does not prove packet
                routing. No response or host execution controls are exposed.
              </p>
            </section>
          )}
          <footer className="workspace-footer">
            <Activity size={14} /> Sentinel Studio ·{" "}
            {mode === "demo"
              ? "DEMO data / no live conclusions"
              : "Live integrations only"}{" "}
            · Evidence-led, analyst-reviewed
          </footer>
        </div>
      </main>
      {inspector && (
        <div
          className="drawer-backdrop"
          onClick={() => setInspector(undefined)}
        >
          <aside
            className="inspector"
            role="dialog"
            aria-modal="true"
            aria-label="Evidence inspector"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="section-heading">
              <span className="eyebrow">
                EVIDENCE INSPECTOR · {mode.toUpperCase()}
              </span>
              <button
                aria-label="Close inspector"
                onClick={() => setInspector(undefined)}
              >
                <X size={18} />
              </button>
            </div>
            <h2>{inspector.title}</h2>
            <p className="muted">{inspector.detail}</p>
            {!inspector.ids.length && (
              <p>No evidence refs. Designed topology / unverified.</p>
            )}
            {inspector.ids.map((id) => {
              const e = (page === "query" ? answer : c)?.evidence.find(
                (e) => e.id === id,
              );
              return e ? (
                <article className="evidence-detail" key={id}>
                  <h3>
                    {e.id} · {e.source}
                  </h3>
                  <time>{e.timestamp}</time>
                  <p>{e.description}</p>
                  <dl>
                    <dt>Kind</dt>
                    <dd>{e.kind}</dd>
                    <dt>Reference</dt>
                    <dd>{e.reference}</dd>
                  </dl>
                  <p>Raw source event is not present in this fixture.</p>
                  {e.fields && <pre>{JSON.stringify(e.fields, null, 2)}</pre>}
                  <button
                    onClick={() =>
                      navigator.clipboard
                        .writeText(JSON.stringify(e, null, 2))
                        .catch(() => {})
                    }
                  >
                    <Copy size={15} /> Copy evidence
                  </button>
                </article>
              ) : (
                <p key={id}>Reference {id} unavailable in current snapshot.</p>
              );
            })}
          </aside>
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
