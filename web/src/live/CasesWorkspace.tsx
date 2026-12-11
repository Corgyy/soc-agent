import {TitleProvenance} from "./TitleProvenance";
import {sourceName} from "../data/normalize";
import {ContentText} from "./ContentLanguage";
import { formatTimeWindow, formatUtcTimestamp, statusTone } from "./displayFormat";
import { useEffect, useRef, useState } from "react";
import { GlobalCaseQuery } from "./GlobalCaseQuery";
import { SavedQuery } from "./SavedQuery";
import { GroupedFinding } from "./GroupedFinding";
import { EventDetails } from "./EventDetails";
import { StartPanel } from "./InvestigationStart";
import {
  apiRead,
  caseQueryPlan,
  getCase,
  listCases,
  updateCase,
} from "../data/live";
import {
  defaultTimeRange,
  mapCaseDetail,
  mapCaseSummary,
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
  records?: Record<string,any>[];
  error: string;
};

export function CasesWorkspace({
  caseId,
  onOpenCase,
  refreshRevision = 0,
}: {
  caseId?: string;
  onOpenCase: (id: string) => void;
  refreshRevision?: number;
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
  const [entity, setEntity] = useState("auth");
  const [paramsText, setParamsText] = useState("{}");
  const [rangeStart, setRangeStart] = useState("");
  const [rangeEnd, setRangeEnd] = useState("");
  const [plan, setPlan] = useState<CaseQueryPlan>();
  const [planError, setPlanError] = useState("");
  const [peek, setPeek] = useState<CitationPeek>();
  const [event, setEvent] = useState<Record<string, any>>();
  const [section,setSection]=useState("overview");
  const [loadedSections,setLoadedSections]=useState<Record<string,boolean>>({});
  const [sectionLoading,setSectionLoading]=useState(false);
  const [sectionError,setSectionError]=useState("");
  const [sectionRetry,setSectionRetry]=useState(0);
  const [findingSearch, setFindingSearch] = useState("");
  const [findingPage, setFindingPage] = useState(0);
  const [trace, setTrace] = useState<Record<string, any>>();
  const currentCase=useRef(caseId); currentCase.current=caseId;
  const refreshedList=useRef(refreshRevision);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const controller = new AbortController();
    async function refresh() {
      try {
        if (!caseId) {
          const result = await listCases(controller.signal);
          if (active) setItems(result.items.map(mapCaseSummary));
        }
        if (caseId && detail?.runStatus === "running") {
          const raw = await getCase(caseId, controller.signal);
          if (active) {setDetail(current=>mapCaseDetail({...current,...raw as object}));setLoadedSections({});setSectionRetry(n=>n+1);}
        }
      } catch (e) {
        if (active) setListError((e as Error).message);
      }
      if (active) timer = setTimeout(refresh, 15000);
    }
    timer = setTimeout(refresh, 15000);
    return () => { active = false; clearTimeout(timer); controller.abort(); };
  }, [caseId, detail?.runStatus]);

  useEffect(() => {
    setEvent(undefined);
    if (caseId) return;
    let active = true;
    const controller = new AbortController();
    setListState("loading");
    const force=refreshedList.current!==refreshRevision;
    refreshedList.current=refreshRevision;
    listCases(controller.signal, force)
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
      controller.abort();
    };
  }, [caseId, refreshRevision]);

  useEffect(() => {
    if (!caseId) {
      setDetail(undefined);
      setDetailState("idle");
      return;
    }
    let active = true;
    const controller = new AbortController();
    setFindingPage(0);
    setSection("overview");
    setLoadedSections({});
    setFindingSearch("");
    setTrace(undefined);
    setPeek(undefined);
    setEvent(undefined);
    setDetailState("loading");
    setDetailError("");
    setPlan(undefined);
    getCase(caseId, controller.signal)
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
      controller.abort();
    };
  }, [caseId, refreshRevision]);

  useEffect(()=>{
    if (!caseId || detailState!=="ready" || ["overview","ask"].includes(section) || loadedSections[section]) return;
    const controller=new AbortController(); let active=true;
    setSectionLoading(true); setSectionError("");
    apiRead(`web/cases/${encodeURIComponent(caseId)}?section=${section}`,controller.signal)
      .then(payload=>{if(active){setDetail(current=>mapCaseDetail({...current,...payload}));setLoadedSections(current=>({...current,[section]:true}));}})
      .catch(error=>{if(active)setSectionError((error as Error).message);})
      .finally(()=>{if(active)setSectionLoading(false);});
    return ()=>{active=false;controller.abort();setSectionLoading(false);};
  },[caseId,section,detailState,refreshRevision,sectionRetry]);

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
    if (ref.startsWith("query:")) {
      const id = ref.slice(6);
      const query = detail?.queries.find((q, i) => (q.query_id || String(i)) === id);
      try {
        const result=query?.results ? {events:query.results.slice(0,50)} : await apiRead(`web/cases/${encodeURIComponent(caseId||"")}/queries/${encodeURIComponent(id)}/results?limit=50`);
        setPeek({ref,loading:false,events:result.events||[],error:""});
      }catch(e){setPeek({ref,loading:false,events:[],error:(e as Error).message});}
      return;
    }
    try {
      const result=await apiRead(`web/cases/${encodeURIComponent(caseId||"")}/citation?ref=${encodeURIComponent(ref)}`) as {items:Record<string,any>[]};
      setPeek({ref,loading:false,events:result.items.filter(r=>r.kind==="event").map(r=>r.data), records:result.items.filter(r=>r.kind!=="event"),error:""});
    }catch(error){setPeek({ref,loading:false,events:[],error:(error as Error).message});}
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
        {listState === "loading" && <p><ContentText text={"Loading cases…"}/></p>}
        {listState === "error" && <p className="gap">Cases unavailable: {listError}</p>}
        {listState === "ready" && !visible.length && (
          <p className="gap"><ContentText text={"Chưa có case nào khớp. Case được tạo từ mỗi folder trong reports/."}/></p>
        )}
        <div className="case-rows">
          {visible.map((item) => (
            <button className="case-row" key={item.id} onClick={() => onOpenCase(item.id)}>
              <div className="case-row-head">
                <strong className="case-row-title">{item.title}</strong>
                <div className="case-row-badges">
                  {item.runStatus && (
                    <span className={`badge badge--${statusTone(item.runStatus)}`}>{item.runStatus}</span>
                  )}
                  {item.resultStatus && (
                    <span className={`badge badge--${statusTone(item.resultStatus)}`}>{item.resultStatus}</span>
                  )}
                  <span className={`badge badge--${statusTone(item.analystStatus)}`}>{item.analystStatus}</span>
                  {item.integrity === "changed" && (
                    <span className="badge badge--warn">evidence changed</span>
                  )}
                </div>
              </div>
              {item.caseSummary && (
                <p className="case-row-summary"><ContentText text={item.caseSummary}/></p>
              )}
              {item.category && <div className="case-row-category">{item.category}</div>}
              <div className="case-row-meta">
                <span>IOC: {item.ioc || "None"}</span>
                <span>Mode: {item.mode}</span>
                <span>{item.findingCount} findings · {item.queryCount} queries · {item.turnCount} turn(s)</span>
                <span>Window: {formatTimeWindow(item.window)}</span>
                <span>Updated: {formatUtcTimestamp(item.updatedAt)}</span>
              </div>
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

  const filteredFindings = detail.findings.filter(f => JSON.stringify(f).toLowerCase().includes(findingSearch.toLowerCase()));
  const page = Math.min(findingPage, Math.max(0, Math.ceil(filteredFindings.length / 30) - 1));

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
        <h3>{detail.title}</h3><TitleProvenance value={detail.titleProvenance}/>
        {detail.caseSummary && <p><ContentText text={detail.caseSummary}/></p>}
        {section === "overview" && detail.investigationSummary && <section className="panel"><h4>Investigation Summary</h4><p><ContentText text={detail.investigationSummary}/></p></section>}
        <nav className="toolbar" aria-label="Case sections">{["overview","queries","findings","leads","ask","report"].map(name=><button key={name} aria-pressed={section===name} onClick={()=>setSection(name)}>{name === "ask" ? "Ask this Case" : name.charAt(0).toUpperCase()+name.slice(1)}</button>)}</nav>
        {sectionLoading && <p role="status">Đang tải nội dung…</p>}
        {sectionError && <p className="inline-error">{sectionError} <button onClick={()=>setSectionRetry(n=>n+1)}>Thử lại</button></p>}
        {section === "overview" && <><p><ContentText text={`Assessment: ${detail.assessment.requires_investigation ? "Evidence requires investigation" : "Review saved evidence and unresolved questions"}. Model observations: ${detail.modelObservationCount}.`}/></p>{(detail.assessment.telemetry_gaps||[]).map((gap:string)=><p className="gap" key={gap}><ContentText text={gap}/></p>)}
        <details><summary>Source coverage and selection</summary>{(detail.sourceDiscovery.sources||[]).map((source:any,i:number)=><p key={i}>{sourceName((Object.keys(source.source_descriptor || {}).length ? source.source_descriptor : null) || source.examples?.[0]?._source || source.examples?.[0] || {event:{dataset:source.identity?.["event.dataset"]},decoder:{name:source.identity?.["decoder.name"]}})} · {source.document_count} available documents · {JSON.stringify(source.identity)}</p>)}{(detail.sourceDiscovery.source_assessment||[]).map((choice:any,i:number)=><p key={i}>{choice.source}: {choice.decision} — <ContentText text={choice.reason}/></p>)}</details></>}
        <div className="toolbar"><a href={`#investigation/artifact/${encodeURIComponent(detail.artifactId)}`}>Open investigation result / timeline / relationships</a><a href="#reports">Reports</a></div>
        <button onClick={async () => {try {setTrace(await apiRead(`web/cases/${encodeURIComponent(caseId)}/trace`));} catch(e){setTrace({status:"unavailable", reason:(e as Error).message});}}}>Check recorded LangSmith trace</button>
        {trace && <p>Remote trace: {trace.status} {trace.reason || ""} {trace.url && <a href={trace.url}>Open verified trace</a>}</p>}
        <details><summary>Investigation turns ({detail.turns.length})</summary>{detail.turns.map(turn => <div key={turn.directory}>
          <span>{turn.identity?.turn_id || turn.directory} · {turn.identity?.execution_status || "Legacy status unavailable"}</span>
          {turn.identity?.thread_id && <a href={`#investigation/session/${turn.identity.thread_id}/${turn.identity.run_id || "latest"}`}>Open run</a>}
        </div>)}</details>
        <p>
          IOC: {detail.ioc || "—"} · Victim: {detail.victimIp || "—"} · Attacker: {detail.attackerIp || "—"}
        </p>
        <p>
          Window: {detail.window ? `${detail.window.start} → ${detail.window.end}` : "unknown"} ·{" "}
          {detail.findingCount} findings · {detail.queryCount} queries
        </p>
        {detail.integrity === "changed" && (
          <p className="gap"><ContentText text={"Evidence đã thay đổi sau khi case.json được tạo; notes có thể lệch thời điểm."}/></p>
        )}
        {detail.case_json_error && <p className="gap">case.json lỗi: {detail.case_json_error}</p>}
      </section>

      <section className="panel" hidden={section!=="overview"}>
        <details><summary>Analyst review</summary>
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
        </details>
      </section>

      <section className="panel" hidden={section!=="overview"}>
        <h3>Coverage</h3>
        <p>
          triage: {String(detail.coverage.hasTriage)} · assessment: {String(detail.coverage.hasAssessment)} ·{" "}
          raw evidence: {String(detail.coverage.hasEvidence)} · report: {String(detail.coverage.hasReport)} ·{" "}
          html: {String(detail.coverage.hasHtml)}
        </p>
      </section>

      {section === "queries" && <section className="panel"><h3>Executed queries ({detail.queries.length})</h3>
        {loadedSections.queries && !detail.queries.length && <p className="gap"><ContentText text={"Query history was not recorded for this legacy Case."}/></p>}
        {detail.queries.map((query,index)=><SavedQuery key={query.query_id || index} caseId={caseId} query={query} onEvent={setEvent} findingsLoaded={!!loadedSections.findings}
          onLoadFindings={async()=>{const payload=await apiRead(`web/cases/${encodeURIComponent(caseId)}?section=findings`);if(currentCase.current===caseId){setDetail(current=>mapCaseDetail({...current,...payload}));setLoadedSections(current=>({...current,findings:true}));}}}
          findings={detail.findings.filter(f=>(f.evidence_refs||[]).some((r:any)=>query.evidence_refs?.some(q=>q.id===r.id&&q.index===r.index)))} />)}
      </section>}
      {event && <div className="drawer-backdrop" onClick={()=>setEvent(undefined)}><aside className="inspector" role="dialog" aria-label="Case event details" onClick={e=>e.stopPropagation()}><button onClick={()=>setEvent(undefined)}>Close event</button><EventDetails event={event}/></aside></div>}
      <section className="panel" hidden={section!=="leads"}><h3>Investigation leads</h3>{(detail.leadTracking.leads || []).map((lead: any) => <details key={lead.id}><summary>{lead.description} · {lead.status}</summary><p><ContentText text={lead.reason}/></p><p><ContentText text={lead.resolution_reason}/></p><pre>{JSON.stringify({evidence:lead.evidence_refs, queries:lead.query_ids}, null, 2)}</pre></details>)}{detail.leadTracking.stop_reason && <p><ContentText text={detail.leadTracking.stop_reason}/></p>}</section>
      {section === "findings" && <section className="panel"><h3>Finding groups ({filteredFindings.length})</h3>
        <p><ContentText text={`${detail.observationCount} observations; ${detail.eventCount ?? "Unknown"} normalized events. Groups are not counts of confirmed threats.`}/></p>
        <div className="toolbar"><input aria-label="Filter findings" placeholder="Search finding or evidence" value={findingSearch} onChange={e=>{setFindingSearch(e.target.value);setFindingPage(0);}} />
        <button disabled={page===0} onClick={()=>setFindingPage(page-1)}>Previous findings</button><span>Page {page+1}/{Math.max(1,Math.ceil(filteredFindings.length/30))}</span><button disabled={(page+1)*30>=filteredFindings.length} onClick={()=>setFindingPage(page+1)}>Next findings</button></div>
        {filteredFindings.slice(page*30,(page+1)*30).map((f,i)=><GroupedFinding key={page*30+i} finding={f} queries={detail.queries} onCitation={openCitation} queriesLoaded={!!loadedSections.queries}
          onLoadQueries={async()=>{const payload=await apiRead(`web/cases/${encodeURIComponent(caseId)}?section=queries`);if(currentCase.current===caseId){setDetail(current=>mapCaseDetail({...current,...payload}));setLoadedSections(current=>({...current,queries:true}));}}} />)}
      </section>}
      <div hidden={section!=="ask"}><GlobalCaseQuery key={caseId} caseId={caseId} onCitation={openCitation}/></div>
      {peek && <div className="drawer-backdrop" onClick={()=>setPeek(undefined)}><aside className="inspector" role="dialog" aria-label="Saved citation details" onClick={e=>e.stopPropagation()}>
        {peek && (
          <div className="case-peek">
            <strong>{peek.ref}</strong>{" "}
            <button onClick={() => setPeek(undefined)}>close</button>
            {peek.loading && <p><ContentText text={"Loading event…"}/></p>}
            {peek.error && <p className="gap">{peek.error}</p>}
            {!peek.loading && !peek.error && peek.events.length === 0 && !peek.records?.length && (
              <p className="gap"><ContentText text={"Không tìm thấy raw event cho ref này; chỉ có metadata."}/></p>
            )}
            {peek.events.map((event, index) => (
              <EventDetails key={index} event={event as Record<string, any>} />
            ))}

            {peek.records?.map((record,index)=><details key={index}><summary>{record.kind} · {record.label}</summary><pre>{JSON.stringify(record.data,null,2)}</pre></details>)}
          </div>
        )}
      </aside></div>}

      <section className="panel" hidden={section!=="ask"}>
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
            <p><ContentText text={plan.reason}/></p>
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

      <section className="panel" hidden={section!=="report"}>
        <h3>Report</h3>
        {detail.report.name ? (
          <details>
            <summary>{detail.report.name}</summary><a href={`/api/web/artifacts/${encodeURIComponent(detail.artifactId)}/export?original=1`} download>Download original report</a>
            <pre><ContentText text={detail.report.markdown || "Report content unavailable."}/></pre>
          </details>
        ) : (
          <p className="gap"><ContentText text={"Case không có report markdown."}/></p>
        )}
      </section>
      <details hidden={section!=="overview"}><summary>Continue this Case</summary><StartPanel key={caseId} caseId={caseId} initial={detail.ioc || ""} window={detail.window}
        onStarted={(id, run) => {location.hash = `investigation/session/${id}/${run}`;}} /></details>
    </div>
  );
}
