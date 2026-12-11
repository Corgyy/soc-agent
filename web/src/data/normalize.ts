import type {
  Investigation,
  Evidence,
  GraphNode,
  GraphEdge,
  Finding,
} from "./types";
export type Json = Record<string, any>;

// Reuse only a named narrative section, never an initial triage or generic AI verdict.
export function savedInvestigationSummary(report:string):string {
  const lines=report.split(/\r?\n/);
  for(let i=0;i<lines.length;i++){
    const heading=lines[i].match(/^#{1,6}\s+(.+)$/)?.[1]
      .replace(/^\d+(?:\.\d+)*[.)]?\s*/,"").replace(/[*_]/g,"").trim().toLowerCase();
    if(!heading || !["investigation summary","executive summary","tóm tắt điều tra","tổng quan điều tra","tóm tắt kịch bản quan sát được"].includes(heading))continue;
    const paragraphs:string[]=[];let paragraph:string[]=[];
    for(let j=i+1;j<=lines.length;j++){
      const line=lines[j] || "";
      if(/^\s*(?:#{1,6}\s|[-*+]\s|\d+[.)]\s|\|)/.test(line))break;
      if(!line.trim()){
        if(paragraph.length){paragraphs.push(paragraph.join(" "));paragraph=[];}
        if(paragraphs.join(" ").split(/\s+/).length>=80)break;
      }else paragraph.push(line.trim());
    }
    if(paragraph.length)paragraphs.push(paragraph.join(" "));
    if(paragraphs.length)return paragraphs.join("\n\n");
  }
  return "";
}
export interface Capability {
  id: string;
  name: string;
  available: boolean;
  operations: string[];
  source: string;
  checkedAt: string;
  reason?: string;
  version?: string;
}
export interface Discovery {
  capabilities: Capability[];
  checkedAt: string;
  sources: {
    indexer: boolean;
    manager: boolean;
    agents: Json[];
    agent_error?: string;
  };
  model: Json;
  querySchema: Record<string, Record<string, string>>;
}
export interface Snapshot {
  caseSummary?: string;
  investigationSummary?: string;
  category?: string;
  presentationProvenance?: Json;
  artifactId?: string;
  dataOrigin?: string;
  coverage?: Json;
  evidenceSources?: Record<string, Json>;
  nextCursor?: string;
  querySpec?: Json;
  answer?: string;
  id: string;
  runId?: string;
  snapshotType: "retrieval" | "session" | "artifact";
  title?: string;
  state?: Json;
  assessment?: Json;
  events?: Json[];
  report?: string;
  execution?: Json[];
  queries?: Json[];
  runs?: Json[];
  runStatus?: string;
  createdAt?: string;
  limitations?: string[];
  recon?: Json;
  window?: Json;
  durationMs?: number;
}
export interface LiveInvestigation extends Investigation {
  sourceType: string;
  dataMode?: string;
  execution: Json[];
  queries: Json[];
  runs: Json[];
  techniques: string[];
  enrichment: Json;
  metadata: Json;
  report?: string;
  runStatus?: string;
}
const reference = (r: Json | undefined) =>
  r?.id ? `${r.index || "source"}/${r.id}` : "";
export function sourceName(e: Json) {
  const name =
    e.event?.dataset ||
    e.event?.module ||
    e.data?.integration ||
    e.decoder?.name ||
    e.decoder?.parent ||
    e.location ||
    "Wazuh";
  const text = JSON.stringify([
    name,
    e.data?.win?.system?.providerName || e.provider,
  ]).toLowerCase();
  if (e.format === "filterlog" || /(?:^|\s)filterlog(?:\[\d+\])?:/.test(e.full_log || "")) return "Firewall / filterlog";
  if (text.includes("sysmon")) return "Windows / Sysmon";
  if (text.includes("suricata")) return e.event?.dataset ? `Suricata / ${e.event.dataset}` : "Suricata";
  if (text.includes("zeek")) return e.event?.dataset ? `Zeek / ${e.event.dataset}` : "Zeek";
  if (text.includes("filterlog") || text.includes("pfsense")) return "pfSense";
  if (text.includes("auth") || text.includes("sshd"))
    return "Linux authentication";
  if (text.includes("windows") || e.data?.win || e.provider) return `Windows / ${e.provider || e.data?.win?.system?.providerName || name}`;
  return String(name);
}
export function normalizeSnapshot(s: Snapshot): LiveInvestigation {
  const state = s.state || {},
    a = s.assessment || state.evidence_assessment || {},
    evidence = new Map<string, Evidence>();
  const limitations = [...(s.limitations || []), ...(a.telemetry_gaps || [])];
  function add(
    ref: Json | undefined,
    time: unknown,
    source: string,
    title: string,
    fields: Json,
    raw?: Json,
  ) {
    const id = reference(ref);
    if (!id) return "";
    const old = evidence.get(id);
    evidence.set(id, {
      ...old,
      id,
      timestamp: old?.timestamp || String(time || ""),
      source: s.evidenceSources?.[id] ? sourceName(s.evidenceSources[id]) : old?.source || source,
      title: old?.title || title,
      description: old?.description || title,
      reference: id,
      kind:
        old?.kind ||
        (raw?.event?.kind === "alert" || raw?.rule?.id
          ? "siem_alert"
          : "source_event"),
      fields: { ...old?.fields, ...fields },
      raw: old?.raw || raw,
      metadata: { ...(old?.metadata || {}), sourceReference: ref },
      entity:
        old?.entity ||
        String(fields.host || fields.src_ip || fields.agent?.name || ""),
    });
    return id;
  }
  for (const e of s.events || []) {
    const d = e.data || {};
    add(
      e._evidence || { index: e._index, id: e._id || e.id },
      e.timestamp || e["@timestamp"],
      sourceName(e),
      e.rule?.description ||
        d.CommandLine ||
        d.Image ||
        e.event?.action ||
        "Source event",
      {
        ...d,
        agent: e.agent,
        rule: e.rule,
        ingestTime: e._ingest_timestamp,
        location: e.location,
      },
      e,
    );
  }
  for (const [collection, source] of [
    ["processes", "Endpoint process"],
    ["connections", "Network"],
    ["authentication", "Authentication"],
    ["files", "File"],
  ] as const) {
    for (const item of a[collection] || []) {
      add(
        item.evidence_ref,
        item.time,
        item.source ? sourceName(item.source) : `${source} · source not recorded`,
        item.command_line ||
          item.image ||
          item.target_filename ||
          (item.src_ip
            ? `${item.src_ip} → ${item.destination_ip || item.outcome || ""}`
            : collection),
        item,
      );
    }
  }
  const findings: Finding[] = (
    a.findings?.length
      ? a.findings
      : state.correlation_results?.findings?.length
        ? state.correlation_results.findings
        : state.attack_timeline || []
  ).map((f: Json, i: number) => {
    const refs = (f.evidence_refs || [])
      .map((r: Json) =>
        add(
          r,
          f.timestamp,
          "Source not recorded",
          f.detail || f.kind || "Finding",
          { finding: f },
        ),
      )
      .filter(Boolean);
    return {
      id: `finding:${i}`,
      type:
        f.status === "hypothesis" || f.type === "hypothesis"
          ? "hypothesis"
          : f.status === "correlated" || f.type === "correlated"
            ? "correlated"
            : "observed",
      text: f.detail || f.description || f.kind || JSON.stringify(f),
      evidenceIds: refs,
      techniqueId: f.technique_id,
      confidence: f.confidence,
      metadata: f,
    };
  });
  const nodes = new Map<string, GraphNode>(),
    edges: GraphEdge[] = [];
  const nodeRefs = new Map<string, Set<string>>();
  const edgeIndex = new Map<string, GraphEdge>();
  const edgeRefs = new Map<string, Set<string>>();
  const linkedEvidence = new Set<string>();
  function node(
    id: string,
    label: string,
    kind: string,
    refs: string[],
    subtitle: string,
  ) {
    if (!id) return;
    const old = nodes.get(id);
    const seen = nodeRefs.get(id) || new Set<string>();
    const evidenceIds = old?.evidenceIds || [];
    for (const ref of refs) if (!seen.has(ref)) { seen.add(ref); evidenceIds.push(ref); }
    nodeRefs.set(id, seen);
    nodes.set(id, {
      id,
      label: label.length > 70 ? label.slice(0, 67) + "…" : label,
      subtitle,
      kind,
      status: "observed",
      evidenceIds,
      metadata: { label },
    });
  }
  function eventNode(ref: Json | undefined, kind = "event") {
    const id = reference(ref),
      ev = evidence.get(id);
    if (ev && !nodes.has(id)) node(id, ev.title, kind, [id], ev.source);
    return id;
  }
  function edge(
    source: string,
    target: string,
    relation: string,
    refs: string[],
    kind: string,
    status: "observed" | "correlated" = "observed",
  ) {
    if (source && target && source !== target) {
      const id = `${source}:${relation}:${target}`;
      const old = edgeIndex.get(id);
      for (const ref of refs) linkedEvidence.add(ref);
      if (old) {
        const seen = edgeRefs.get(id)!;
        if (old.evidenceIds.length !== seen.size) old.evidenceIds = [...seen];
        for (const ref of refs) if (!seen.has(ref)) {seen.add(ref);old.evidenceIds.push(ref);}
      } else {
        const created: GraphEdge = {
          id,
          source,
          target,
          relation,
          status,
          evidenceIds: [...refs],
          kind,
        };
        edges.push(created);
        edgeIndex.set(id, created);
        edgeRefs.set(id, new Set(refs));
      }
    }
  }
  for (const p of a.processes || []) {
    const id = reference(p.evidence_ref);
    if (evidence.has(id)) {
      const image = String(p.image || evidence.get(id)!.title);
      node(
        id,
        image.split(/[\\/]/).at(-1) || image,
        "process",
        [id],
        [p.host, p.user, p.process_guid].filter(Boolean).join(" · "),
      );
      nodes.get(id)!.metadata = { ...p, label: image };
    }
  }
  for (const l of a.lineage || []) {
    const parent = eventNode(l.parent, "process"),
      child = eventNode(l.child, "process");
    edge(
      parent,
      child,
      "ParentProcessGuid match",
      [parent, child],
      "process-lineage",
    );
  }
  for (const flow of a.connections || []) {
    const id = reference(flow.evidence_ref),
      src = flow.src_ip,
      dst = flow.destination_ip;
    if (!id || !evidence.has(id)) continue;
    if (src && dst) {
      const from = `ip:${src}`,
        to = `ip:${dst}`;
      node(from, src, "ip", [id], "Observed source");
      node(to, dst, "ip", [id], "Observed destination");
      edge(
        from,
        to,
        `${flow.destination_port ? ":" + flow.destination_port + " · " : ""}${flow.action || "connection observed"} · ${evidence.get(id)?.source || "source not recorded"}`,
        [id],
        "network-flow",
      );
      if (flow.process_evidence_ref) {
        const proc = eventNode(flow.process_evidence_ref, "process");
        edge(proc, from, "ProcessGuid / flow", [proc, id], "process-network");
      }
    }
  }
  for (const auth of a.authentication || []) {
    const id = reference(auth.evidence_ref);
    if (!id || !evidence.has(id) || !auth.src_ip || !auth.user || !auth.host)
      continue;
    const src = "ip:" + auth.src_ip,
      target = "account:" + auth.host + ":" + auth.user;
    node(src, auth.src_ip, "ip", [id], "Observed authentication source");
    node(target, auth.user, "account", [id], auth.host);
    edge(src, target, "Authentication events", [id], "authentication");
  }
  // Group identical isolated observations for readability, preserving every source ref. No causal edges.
  for (const e of evidence.values())
    if (!nodes.has(e.id) && !linkedEvidence.has(e.id))
      node(
        "observation:" + e.source + ":" + e.title,
        e.title,
        "evidence-group",
        [e.id],
        e.source,
      );
  if (!evidence.size)
    limitations.push("No source-cited evidence in this snapshot yet.");
  const sourceCoverage: Record<string, number> = {};
  const sourceLabels = s.evidenceSources && Object.keys(s.evidenceSources).length
    ? Object.values(s.evidenceSources).map(sourceName)
    : [...evidence.values()].map(e => e.source);
  for (const label of sourceLabels) sourceCoverage[label] = (sourceCoverage[label] || 0) + 1;
  const hypothesis = state.initial_hypothesis || {};
  const savedNarrative=savedInvestigationSummary(s.report || state.final_report_md || "");
  const triageAssessment=state.triage_context?.summary || state.initial_hypothesis?.triage_assessment || hypothesis.suspected_intent || "";
  return {
    id: s.id,
    runId: s.runId || "",
    mode: "live",
    sourceType: s.snapshotType,
    dataMode: state.mode || "wazuh_live",
    title: s.title || `${state.ioc || "Investigation"} · ${s.snapshotType}`,
    host: state.victim_ip || "",
    ip: state.ioc || state.attacker_ip || "",
    status: state.status || s.runStatus || "retrieved",
    runStatus: s.runStatus,
    severity: hypothesis.threat_level || "Unrated",
    summary:
      s.investigationSummary || s.answer ||
      savedNarrative ||
      (s.snapshotType === "retrieval" ? "Structured retrieval; no investigation narrative was generated. No LLM was invoked." :
       /failed|error|interrupted|cancelled/i.test(s.runStatus || state.status || "")
        ? "The saved run did not complete successfully. No dedicated investigation summary is available; inspect recorded errors and limitations before drawing a conclusion."
        : "No dedicated investigation summary is saved for this run. Review the saved report, key findings and limitations; initial triage is shown separately and does not establish the investigation outcome."),
    hypothesis: hypothesis.suspected_intent || "No hypothesis supplied.",
    missingEvidence: [...new Set(limitations)],
    evidence: [...evidence.values()].sort(
      (x, y) => (Date.parse(x.timestamp) || 0) - (Date.parse(y.timestamp) || 0),
    ),
    findings,
    nodes: [...nodes.values()],
    edges,
    execution: s.execution || [],
    queries: s.queries || [],
    runs: s.runs || [],
    techniques: a.techniques || [],
    enrichment: s.recon || state.initial_recon || {},
    metadata: {
      caseSummary:s.caseSummary,
      category:s.category,
      presentationProvenance:s.presentationProvenance,
      summarySource:s.investigationSummary?"Saved presentation for this exact Run; no model called on load":s.answer?"Saved query answer":savedNarrative?"Extract from a labeled section of the saved final report; analyst verification required":"Dedicated summary unavailable; no model called",
      initialTriageAssessment:triageAssessment,
      investigationVerdict:state.re_triage_reasoning || "No final investigation verdict supplied in this snapshot.",
      sourceCoverage,
      sourceCoverageScope: s.evidenceSources && Object.keys(s.evidenceSources).length ? "saved evidence references" : "current evidence projection",
      evidenceSources: s.evidenceSources,
      snapshot: s,
      coverage: s.coverage,
      nextCursor: s.nextCursor,
      querySpec: s.querySpec,
      answer: s.answer,
      assessment: a,
      state,
      window: s.window,
      createdAt: s.createdAt,
      durationMs: s.durationMs,
    },
    report: s.report || state.final_report_md,
  };
}
