// Case Store models and pure mappers (no API imports; safe for node tests).

export type CaseWindow = { start: string; end: string };
export interface CaseCitation {
  ref: string;
  kind: string;
  label: string;
  timestamp?: string | null;
}
export interface CaseNote {
  at: string;
  author: string;
  text: string;
}
export interface CaseQuery {
  result_sources?: {source: Record<string, any>; saved_result_documents: number}[];
  query_id?: string;
  executed_at?: string;
  error?: string;
  partial?: boolean;
  results?: Record<string, any>[];
  evidence_refs?: {index: string; id: string}[];
  index_pattern?: string | null;
  query?: unknown;
  pages?: number | null;
  returned_count?: number | null;
  truncated?: boolean | null;
  status?: string | null;
  total_candidates?: number | null;
}
export type TitleProvenance = {source?:string;generationStatus?:string;method?:string;model?:string;generated_at?:string;run_id?:string;turn_id?:string;thread_id?:string;source_fingerprint?:string;reviewed?:boolean;field?:string;kinds?:string[];stalePresentation?:boolean};
export interface CaseSummary {
  titleProvenance?:TitleProvenance;
  caseSummary?: string;
  investigationSummary?: string;
  category?: string;
  id: string;
  title: string;
  turnCount: number;
  resultStatus: string | null;
  mode: string;
  reportMode: string | null;
  ioc: string | null;
  victimIp: string | null;
  attackerIp: string | null;
  analystStatus: string;
  runStatus: string | null;
  updatedAt: string;
  window: CaseWindow | null;
  findingCount: number;
  observationCount: number;
  eventCount: number | null;
  modelObservationCount: number;
  queryCount: number;
  hasReport: boolean;
  hasEvidence: boolean;
  hasHtml: boolean;
  integrity: string;
}
export interface CaseDetail extends CaseSummary {
  artifactId: string;
  assessment: Record<string, any>;
  sourceDiscovery: Record<string, any>;
  turns: Record<string, any>[];
  leadTracking: Record<string, any>;
  findings: Record<string, any>[];
  analyst: { status: string; notes: CaseNote[] };
  queries: CaseQuery[];
  report: { name: string | null; markdown: string | null };
  coverage: Record<string, unknown>;
  case_json_error?: string | null;
}
export interface CaseAnswer {
  retrieval?: {reads?: unknown[];case_ids?: string[]};
  mode: "llm" | "search";
  answerable: boolean;
  answer: string;
  citations: CaseCitation[];
  missing: string[];
  suggestedQuery: null;
}
export interface CaseQueryPlan {
  entity_type: string | null;
  dsl: unknown;
  index_pattern: string | null;
  reason: string;
  warnings: string[];
}

const array = <T>(value: unknown): T[] => (Array.isArray(value) ? (value as T[]) : []);
const text = (value: unknown, fallback = ""): string =>
  typeof value === "string" ? value : fallback;
const number = (value: unknown): number =>
  typeof value === "number" && Number.isFinite(value) ? value : 0;

export function mapCaseSummary(raw: unknown): CaseSummary {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const window = r.window as Record<string, unknown> | undefined;
  return {
    id: text(r.id),
    title: text(r.title),
    titleProvenance: r.titleProvenance && typeof r.titleProvenance === "object" ? r.titleProvenance as TitleProvenance : undefined,
    caseSummary: text(r.caseSummary) || undefined,
    investigationSummary: text(r.investigationSummary) || undefined,
    category: text(r.category) || undefined,
    turnCount: number(r.turnCount),
    resultStatus: typeof r.resultStatus === "string" ? r.resultStatus : null,
    mode: text(r.mode, "unknown"),
    reportMode: typeof r.reportMode === "string" ? r.reportMode : null,
    ioc: typeof r.ioc === "string" ? r.ioc : null,
    victimIp: typeof r.victimIp === "string" ? r.victimIp : null,
    attackerIp: typeof r.attackerIp === "string" ? r.attackerIp : null,
    analystStatus: text(r.analystStatus, "new"),
    runStatus: typeof r.runStatus === "string" ? r.runStatus : null,
    updatedAt: text(r.updatedAt),
    window:
      window && typeof window.start === "string" && typeof window.end === "string"
        ? { start: window.start, end: window.end }
        : null,
    findingCount: number(r.findingCount),
    observationCount: number(r.observationCount),
    eventCount: typeof r.eventCount === "number" ? r.eventCount : null,
    modelObservationCount: number(r.modelObservationCount),
    queryCount: number(r.queryCount),
    hasReport: Boolean(r.hasReport),
    hasEvidence: Boolean(r.hasEvidence),
    hasHtml: Boolean(r.hasHtml),
    integrity: text(r.integrity, "unknown"),
  };
}

export function mapCaseDetail(raw: unknown): CaseDetail {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const summary = mapCaseSummary(r);
  const analyst = (r.analyst && typeof r.analyst === "object" ? r.analyst : {}) as Record<string, unknown>;
  const report = (r.report && typeof r.report === "object" ? r.report : {}) as Record<string, unknown>;
  return {
    ...summary,
    artifactId: text(r.artifactId, summary.id),
    assessment: (r.assessment || {}) as Record<string, any>,
    sourceDiscovery: (r.sourceDiscovery || {}) as Record<string, any>,
    turns: array<Record<string, any>>(r.turns),
    leadTracking: (r.leadTracking || {}) as Record<string, any>,
    analyst: {
      status: text(analyst.status, "new"),
      notes: array<Record<string, unknown>>(analyst.notes).map((note) => ({
        at: text(note.at),
        author: text(note.author, "analyst"),
        text: text(note.text),
      })),
    },
    queries: array<CaseQuery>(r.queries),
    findings: array<Record<string, any>>(r.findings),
    report: {
      name: typeof report.name === "string" ? report.name : null,
      markdown: typeof report.markdown === "string" ? report.markdown : null,
    },
    coverage: (r.coverage && typeof r.coverage === "object" ? r.coverage : {}) as Record<string, unknown>,
    case_json_error: typeof r.case_json_error === "string" ? r.case_json_error : null,
  };
}

export function mapCaseAnswer(raw: unknown): CaseAnswer {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  return {
    mode: r.mode === "llm" ? "llm" : "search",
    answerable: Boolean(r.answerable),
    answer: text(r.answer),
    citations: array<Record<string, unknown>>(r.citations)
      .filter((item) => typeof item.ref === "string" && item.ref)
      .map((item) => ({
        ref: text(item.ref),
        kind: text(item.kind),
        label: text(item.label, text(item.ref)),
        timestamp: typeof item.timestamp === "string" ? item.timestamp : null,
      })),
    missing: array<unknown>(r.missing).map((item) => text(item)).filter(Boolean),
    suggestedQuery: null,
    retrieval: r.retrieval && typeof r.retrieval === "object" ? r.retrieval as CaseAnswer["retrieval"] : undefined,
  };
}

export function citationLabel(citation: CaseCitation): string {
  return citation.label || citation.ref;
}

export function defaultTimeRange(window: CaseWindow | null | undefined): CaseWindow | null {
  if (!window || typeof window.start !== "string" || typeof window.end !== "string") {
    return null;
  }
  if (!window.start || !window.end) return null;
  return { start: window.start, end: window.end };
}
