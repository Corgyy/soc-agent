import { useEffect, useState } from "react";
import {
  apiRead,
  askCase,
  caseQueryPlan,
  getCase,
  listCases,
  updateCase,
} from "../data/live";
import {
  citationLabel,
  defaultTimeRange,
  mapCaseAnswer,
  mapCaseDetail,
  mapCaseSummary,
  type CaseAnswer,
  type CaseDetail,
  type CaseQueryPlan,
  type CaseSummary,
} from "../data/cases";

const STATUSES = ["new", "investigating", "needs_review", "closed"];
const ENTITIES = ["auth", "network", "process", "file"];

type CitationPeek = {
  ref: string;
  loading: boolean;
  events: unknown[];
  error: string;
};

export function CasesWorkspace({
  caseId,
  onOpenCase,
}: {
  caseId?: string;
  onOpenCase: (id: string) => void;
}) {
  const [items, setItems] = useState<CaseSummary[]>([]);
  const [listState, setListState] = useState("loading");
  const [listError, setListError] = useState("");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [detail, setDetail] = useState<CaseDetail>();
  const [detailState, setDetailState] = useState("idle");
  const [detailError, setDetailError] = useState("");
  const [statusDraft, setStatusDraft] = useState("new");
  const [note, setNote] = useState("");
  const [saveMessage, setSaveMessage] = useState("");
  const [question, setQuestion] = useState("");
  const [asking, setAsking] = useState(false);
  const [answer, setAnswer] = useState<CaseAnswer>();
  const [askError, setAskError] = useState("");
  const [entity, setEntity] = useState("auth");
  const [paramsText, setParamsText] = useState("{}");
  const [rangeStart, setRangeStart] = useState("");
  const [rangeEnd, setRangeEnd] = useState("");
  const [plan, setPlan] = useState<CaseQueryPlan>();
  const [planError, setPlanError] = useState("");
  const [peek, setPeek] = useState<CitationPeek>();

  useEffect(() => {
    let active = true;
    setListState("loading");
    listCases()
      .then((result) => {
        if (!active) return;
        setItems(result.items.map(mapCaseSummary));
        setListState("ready");
      })
      .catch((error: Error) => {
        if (!active) return;
        setListError(error.message);
        setListState("error");
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!caseId) {
      setDetail(undefined);
      setDetailState("idle");
      return;
    }
    let active = true;
    setDetailState("loading");
    setDetailError("");
    setAnswer(undefined);
    setPlan(undefined);
    getCase(caseId)
      .then((raw) => {
        if (!active) return;
        const mapped = mapCaseDetail(raw);
        setDetail(mapped);
        setStatusDraft(mapped.analyst.status);
        setNote("");
        setEntity(mapped.attackerIp ? "network" : "auth");
        setParamsText(JSON.stringify(mapped.attackerIp ? { src_ip: mapped.attackerIp } : {}));
        const range = defaultTimeRange(mapped.window);
        setRangeStart(range?.start || "");
        setRangeEnd(range?.end || "");
        setDetailState("ready");
      })
      .catch((error: Error) => {
        if (!active) return;
        setDetailError(error.message);
        setDetailState("error");
      });
    return () => {
      active = false;
    };
  }, [caseId]);

  const visible = items.filter((item) => {
    const text = `${item.title} ${item.ioc || ""} ${item.victimIp || ""} ${item.attackerIp || ""}`.toLowerCase();
    return (
      text.includes(search.toLowerCase()) &&
      (!statusFilter || item.analystStatus === statusFilter)
    );
  });

  async function save() {
    if (!caseId) return;
    setSaveMessage("Saving…");
    try {
      const updated = mapCaseDetail(await updateCase(caseId, {
        analystStatus: statusDraft,
        note: note.trim() || undefined,
      }));
      setDetail(updated);
      setItems((current) =>
        current.map((item) => (item.id === updated.id ? mapCaseSummary(updated) : item)),
      );
      setNote("");
      setSaveMessage("Saved to case.json");
    } catch (error) {
      setSaveMessage((error as Error).message);
    }
  }

  async function ask() {
    if (!caseId || !question.trim()) return;
    setAsking(true);
    setAskError("");
    setAnswer(undefined);
    try {
      setAnswer(mapCaseAnswer(await askCase(caseId, question.trim())));
    } catch (error) {
      setAskError((error as Error).message);
    } finally {
      setAsking(false);
    }
  }

  async function generatePlan() {
    if (!caseId) return;
    setPlan(undefined);
    setPlanError("");
    let params: unknown;
    try {
      params = paramsText.trim() ? JSON.parse(paramsText) : {};
    } catch {
      setPlanError("params phải là JSON hợp lệ.");
      return;
    }
    try {
      const result = (await caseQueryPlan(caseId, {
        entity_type: entity,
        params,
        time_range: rangeStart && rangeEnd ? { start: rangeStart, end: rangeEnd } : undefined,
      })) as CaseQueryPlan;
      setPlan(result);
    } catch (error) {
      setPlanError((error as Error).message);
    }
  }

  async function openCitation(ref: string) {
    setPeek({ ref, loading: !ref.startsWith("query:"), events: [], error: "" });
    if (ref.startsWith("query:")) return;
    const identifier = ref.split("/").pop() || ref;
    try {
      const result = (await apiRead(
        `web/artifacts/${encodeURIComponent(caseId || "")}/events?search=${encodeURIComponent(identifier)}&limit=3`,
      )) as { events?: unknown[] };
      setPeek({ ref, loading: false, events: result.events || [], error: "" });
    } catch (error) {
      setPeek({ ref, loading: false, events: [], error: (error as Error).message });
    }
  }

  if (!caseId) {
    return (
      <section className="panel">
        <div className="toolbar">
          <input
            aria-label="Search cases"
            placeholder="Search case, IOC, host"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
          <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value="">All analyst statuses</option>
            {STATUSES.map((status) => (
              <option key={status} value={status}>{status}</option>
            ))}
          </select>
          <span className="badge">{visible.length} cases</span>
        </div>
        {listState === "loading" && <p>Loading cases…</p>}
        {listState === "error" && <p className="gap">Cases unavailable: {listError}</p>}
        {listState === "ready" && !visible.length && (
          <p className="gap">Chưa có case nào khớp. Case được tạo từ mỗi folder trong reports/.</p>
        )}
        <div className="case-rows">
          {visible.map((item) => (
            <button className="case-row" key={item.id} onClick={() => onOpenCase(item.id)}>
              <strong>{item.title}</strong>
              <span>{item.ioc || "no IOC"} · {item.mode}</span>
              <span>
                {item.findingCount} findings · {item.queryCount} queries
                {item.integrity === "changed" ? " · evidence changed" : ""}
              </span>
              <span className="badge">{item.analystStatus}</span>
              {item.runStatus && <span className="badge">{item.runStatus}</span>}
            </button>
          ))}
        </div>
      </section>
    );
  }

  if (detailState === "loading") return <section className="panel">Loading case…</section>;
  if (detailState === "error") {
    return (
      <section className="panel">
        <p className="gap">Case unavailable: {detailError}</p>
        <a href="#cases">← All cases</a>
      </section>
    );
  }
  if (!detail) return null;

  return (
    <div className="case-detail">
      <section className="panel">
        <div className="toolbar">
          <a href="#cases">← All cases</a>
          <span className="badge">{detail.analystStatus}</span>
          {detail.runStatus && <span className="badge">{detail.runStatus}</span>}
          <span className="badge">{detail.mode}</span>
          <span className="badge">{detail.integrity}</span>
        </div>
        <h3>{detail.title}</h3>
        <p>
          IOC: {detail.ioc || "—"} · Victim: {detail.victimIp || "—"} · Attacker: {detail.attackerIp || "—"}
        </p>
        <p>
          Window: {detail.window ? `${detail.window.start} → ${detail.window.end}` : "unknown"} ·{" "}
          {detail.findingCount} findings · {detail.queryCount} queries
        </p>
        {detail.integrity === "changed" && (
          <p className="gap">Evidence đã thay đổi sau khi case.json được tạo; notes có thể lệch thời điểm.</p>
        )}
        {detail.case_json_error && <p className="gap">case.json lỗi: {detail.case_json_error}</p>}
      </section>

      <section className="panel">
        <h3>Analyst review</h3>
        <div className="toolbar">
          <select value={statusDraft} onChange={(event) => setStatusDraft(event.target.value)}>
            {STATUSES.map((status) => (
              <option key={status} value={status}>{status}</option>
            ))}
          </select>
          <button onClick={save}>Save</button>
          {saveMessage && <span>{saveMessage}</span>}
        </div>
        <textarea
          aria-label="Case note"
          placeholder="Ghi chú của analyst (lưu vào case.json)"
          value={note}
          onChange={(event) => setNote(event.target.value)}
        />
        {detail.analyst.notes.map((item, index) => (
          <p key={`${item.at}-${index}`} className="case-note">
            <strong>{item.at}</strong> · {item.author}: {item.text}
          </p>
        ))}
      </section>

      <section className="panel">
        <h3>Coverage</h3>
        <p>
          triage: {String(detail.coverage.hasTriage)} · assessment: {String(detail.coverage.hasAssessment)} ·{" "}
          raw evidence: {String(detail.coverage.hasEvidence)} · report: {String(detail.coverage.hasReport)} ·{" "}
          html: {String(detail.coverage.hasHtml)}
        </p>
      </section>

      <section className="panel">
        <h3>Queries ({detail.queries.length})</h3>
        {!detail.queries.length && (
          <p className="gap">Case không ghi lại query history (offline run hoặc chưa bật audit).</p>
        )}
        {detail.queries.map((query, index) => (
          <details key={index}>
            <summary>
              query:{index} · {query.index_pattern || "index"} · returned {query.returned_count ?? 0}
              {query.truncated ? " · truncated" : ""}
            </summary>
            <pre>{JSON.stringify(query.query, null, 2)}</pre>
          </details>
        ))}
      </section>

      <section className="panel">
        <h3>Ask this case (read-only)</h3>
        <div className="toolbar">
          <input
            aria-label="Ask the case"
            placeholder="Ví dụ: Có bằng chứng đăng nhập SSH thành công không?"
            value={question}
            onChange={(event) => setQuestion(event.target.value)}
          />
          <button onClick={ask} disabled={asking || !question.trim()}>
            {asking ? "Asking…" : "Ask"}
          </button>
        </div>
        {askError && <p className="gap">{askError}</p>}
        {answer && (
          <div className="case-answer">
            <p>{answer.answer}</p>
            <div className="toolbar">
              {answer.citations.map((citation) => (
                <button key={citation.ref} className="chip" onClick={() => openCitation(citation.ref)}>
                  {citationLabel(citation)}
                </button>
              ))}
            </div>
            {answer.missing.length > 0 && (
              <>
                <h4>Case chưa có</h4>
                {answer.missing.map((item) => (
                  <p key={item} className="gap">{item}</p>
                ))}
              </>
            )}
            {!answer.answerable && <p className="gap">Không đủ bằng chứng trong case để trả lời.</p>}
            <p><small>Nguồn: case evidence đã lưu · không gọi SIEM.</small></p>
          </div>
        )}
        {peek && (
          <div className="case-peek">
            <strong>{peek.ref}</strong>{" "}
            <button onClick={() => setPeek(undefined)}>close</button>
            {peek.loading && <p>Loading event…</p>}
            {peek.error && <p className="gap">{peek.error}</p>}
            {!peek.loading && !peek.error && peek.events.length === 0 && (
              <p className="gap">Không tìm thấy raw event cho ref này; chỉ có metadata.</p>
            )}
            {peek.events.map((event, index) => (
              <pre key={index}>{JSON.stringify(event, null, 2).slice(0, 2000)}</pre>
            ))}
          </div>
        )}
      </section>

      <section className="panel">
        <h3>Generate query (chưa chạy)</h3>
        <div className="toolbar">
          <select value={entity} onChange={(event) => setEntity(event.target.value)}>
            {ENTITIES.map((item) => (
              <option key={item} value={item}>{item}</option>
            ))}
          </select>
          <input value={rangeStart} onChange={(event) => setRangeStart(event.target.value)} placeholder="start ISO" />
          <input value={rangeEnd} onChange={(event) => setRangeEnd(event.target.value)} placeholder="end ISO" />
        </div>
        <textarea
          aria-label="Query params JSON"
          value={paramsText}
          onChange={(event) => setParamsText(event.target.value)}
        />
        <div className="toolbar">
          <button onClick={generatePlan}>Generate query</button>
          {planError && <span className="gap">{planError}</span>}
        </div>
        {plan && (
          <>
            <p>{plan.reason}</p>
            {plan.warnings.map((warning) => <p key={warning} className="gap">{warning}</p>)}
            {plan.dsl ? (
              <>
                <p>Index: {plan.index_pattern}</p>
                <pre>{JSON.stringify(plan.dsl, null, 2)}</pre>
                <button onClick={() => navigator.clipboard?.writeText(JSON.stringify(plan.dsl, null, 2))}>
                  Copy DSL
                </button>
              </>
            ) : null}
          </>
        )}
      </section>

      <section className="panel">
        <h3>Report</h3>
        {detail.report.name ? (
          <details>
            <summary>{detail.report.name}</summary>
            <pre>{detail.report.markdown || "Report content unavailable."}</pre>
          </details>
        ) : (
          <p className="gap">Case không có report markdown.</p>
        )}
      </section>
    </div>
  );
}
