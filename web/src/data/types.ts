export type Claim = "observed" | "correlated" | "hypothesis" | "unknown";
export interface Evidence {
  id: string;
  timestamp: string;
  source: string;
  title: string;
  description: string;
  reference: string;
  kind: "source_event" | "siem_alert" | "derived";
  fields?: Record<string, unknown>;
  raw?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  entity?: string;
}
export interface Finding {
  id: string;
  type: Claim;
  text: string;
  evidenceIds: string[];
  techniqueId?: string;
  confidence?: string;
  metadata?: Record<string, unknown>;
}
export interface GraphNode {
  id: string;
  label: string;
  subtitle: string;
  kind: string;
  status: Claim;
  evidenceIds: string[];
  metadata?: Record<string, unknown>;
}
export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  status: Claim;
  evidenceIds: string[];
  kind?: string;
  metadata?: Record<string, unknown>;
}
export interface Investigation {
  id: string;
  runId: string;
  mode: "demo" | "live";
  title: string;
  host: string;
  ip: string;
  status: string;
  severity: string;
  summary: string;
  hypothesis: string;
  missingEvidence: string[];
  evidence: Evidence[];
  findings: Finding[];
  nodes: GraphNode[];
  edges: GraphEdge[];
}
export interface QueryInput {
  question: string;
  caseId: string;
  start: string;
  end: string;
}
export interface Adapter {
  listCases(): Promise<Investigation[]>;
  getCase(id: string): Promise<Investigation | undefined>;
  runQuery(input: QueryInput): Promise<Investigation | undefined>;
}
