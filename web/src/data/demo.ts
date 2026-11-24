import fixtures from "./fixtures.json";
import type { Adapter, Investigation, GraphNode, GraphEdge } from "./types";
export const cases: Investigation[] = fixtures.map((c) => {
  const evidence = c.events.map((e) => ({
    id: e.id,
    timestamp: `${e.date}T${e.time}+07:00`,
    source: e.source,
    title: e.title,
    description: e.detail,
    reference: e.ref,
    kind: (e.kind === "derived"
      ? "derived"
      : e.kind === "alert"
        ? "siem_alert"
        : "source_event") as "derived" | "siem_alert" | "source_event",
  }));
  const selected =
    c.id === "CASE-024"
      ? [evidence[0], evidence[3], evidence[5]]
      : c.id === "CASE-023"
        ? evidence
        : [evidence[0]];
  const nodes: GraphNode[] = selected.map((e) => ({
    id: e.id,
    label: e.title,
    subtitle: e.source,
    kind: e.kind,
    status: "observed",
    evidenceIds: [e.id],
  }));
  const edges: GraphEdge[] = nodes.slice(1).map((n, i) => ({
    id: `link-${i}`,
    source: nodes[i].id,
    target: n.id,
    relation:
      c.id === "CASE-024" && i === 1
        ? "Detection from auth"
        : "Time correlation only",
    status: "correlated",
    evidenceIds: [nodes[i].id, n.id],
  }));
  if (evidence.length > 1) {
    nodes.push({
      id: "hypothesis",
      label: c.id === "CASE-024" ? "Credential guessing?" : "Reconnaissance?",
      subtitle: "Unconfirmed hypothesis",
      kind: "hypothesis",
      status: "hypothesis",
      evidenceIds: [selected[0].id],
    });
    edges.push({
      id: "inference",
      source: selected[0].id,
      target: "hypothesis",
      relation: "Needs validation",
      status: "hypothesis",
      evidenceIds: [selected[0].id],
    });
  }
  return {
    id: c.id,
    runId: `demo-${c.id}`,
    mode: "demo",
    title: c.title,
    host: c.host,
    ip: c.ip,
    status: c.status,
    severity: c.severity,
    summary: c.summary,
    hypothesis: c.hypothesis,
    missingEvidence: c.missing,
    evidence,
    nodes,
    edges,
    findings: [
      {
        id: "observed",
        type: "observed",
        text: c.summary,
        evidenceIds: selected.map((e) => e.id),
      },
      {
        id: "hypothesis",
        type: "hypothesis",
        text: c.hypothesis,
        evidenceIds: [selected[0].id],
      },
    ],
  };
});
export const demoAdapter: Adapter = {
  async listCases() {
    return cases;
  },
  async getCase(id) {
    return cases.find((c) => c.id === id);
  },
  async runQuery(q) {
    const c = cases.find((c) => c.id === q.caseId);
    if (!c) return;
    const pattern =
      c.id === "CASE-024"
        ? /ssh|auth|đăng nhập|mật khẩu|brute|credential/i
        : c.id === "CASE-023"
          ? /recon|scan|nmap|quét|trinh sát|probe/i
          : /nginx|web|http|request|url/i;
    if (!pattern.test(q.question)) return;
    const evidence = c.evidence.filter(
      (e) =>
        (!q.start || Date.parse(e.timestamp) >= Date.parse(q.start)) &&
        (!q.end || Date.parse(e.timestamp) <= Date.parse(q.end)),
    );
    return evidence.length ? { ...c, evidence } : undefined;
  },
};
export function networkGraph(c: Investigation): {
  nodes: GraphNode[];
  edges: GraphEdge[];
} {
  const sources = (s: string) =>
    c.evidence.filter((e) => e.source === s).map((e) => e.id);
  const nodes: GraphNode[] = [
    ["external", "External / Kali", "Source identity unverified", "actor", []],
    ["fw", "FW01 · pfSense", "Firewall / NAT", "host", sources("pfSense")],
    ["sensor", "SENSOR01", "Suricata inline", "host", sources("Suricata")],
    [
      "target",
      c.host,
      c.id === "CASE-024" ? "SSH service" : "Protected application",
      "host",
      c.evidence
        .filter((e) => ["Linux", "Nginx"].includes(e.source))
        .map((e) => e.id),
    ],
    [
      "zeek",
      "Zeek",
      "Passive observation · not a hop",
      "service",
      sources("Zeek"),
    ],
    [
      "wazuh",
      "Wazuh",
      "Telemetry receiver · not a hop",
      "service",
      sources("Wazuh"),
    ],
  ].map(
    ([id, label, subtitle, kind, evidenceIds]) =>
      ({
        id,
        label,
        subtitle,
        kind,
        evidenceIds,
        status: "unknown",
      }) as GraphNode,
  );
  const edges: GraphEdge[] = [
    ["external", "fw", "Designed ingress", "topology"],
    ["fw", "sensor", "Designed transit", "topology"],
    ["sensor", "target", "Designed packet path", "topology"],
    ["sensor", "zeek", "Passive copy", "passive"],
    ["zeek", "wazuh", "Selected telemetry", "telemetry"],
    ["target", "wazuh", "Host telemetry", "telemetry"],
    ["sensor", "wazuh", "Suricata EVE", "telemetry"],
  ].map(([source, target, relation, kind], i) => ({
    id: `route-${i}`,
    source,
    target,
    relation,
    kind,
    status: "unknown",
    evidenceIds: [],
  }));
  return { nodes, edges };
}
