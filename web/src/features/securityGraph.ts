import type { Investigation, GraphNode, GraphEdge } from "../data/types";
export type SecurityModel = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  sourceEdgeCount: number;
  internalEdgeIds: string[];
  unmappedEdgeIds: string[];
};
const unique = <T>(xs: T[]) => [...new Set(xs)];
const names: Record<string, string> = {
  "T1059.001": "PowerShell",
  "T1218.005": "Mshta execution",
  T1083: "File and directory discovery",
  T1005: "Data from local system",
  T1048: "Alternative protocol transfer",
  T1033: "System owner discovery",
  T1082: "System information discovery",
  T1110: "Brute force",
  "T1110.001": "Password guessing",
  T1046: "Network service discovery",
  T1087: "Account discovery",
  "T1059.003": "Windows command shell",
  T1105: "Ingress tool transfer",
  T1055: "Process injection detection",
  "T1565.001": "Stored data manipulation",
  T1112: "Registry modification",
  "T1562.001": "Security tool impairment",
  "T1562.004": "Firewall modification",
};
const human = (s: string) =>
  s.replace(/[_-]/g, " ").replace(/^./, (x) => x.toUpperCase());
export function securityModel(c: Investigation, mode: string): SecurityModel {
  const byRef = new Map<string, number>();
  for (const f of c.findings)
    for (const id of f.evidenceIds) byRef.set(id, (byRef.get(id) || 0) + 1);
  const base = c.nodes.map((n) => ({
    ...n,
    metadata: {
      ...n.metadata,
      findingCount: n.evidenceIds.reduce(
        (sum, id) => sum + (byRef.get(id) || 0),
        0,
      ),
    },
  }));
  let sourceEdges = c.edges.filter(
    (e) =>
      base.some((n) => n.id === e.source) &&
      base.some((n) => n.id === e.target),
  );
  if (mode === "network") {
    sourceEdges = sourceEdges.filter((e) =>
      ["network-flow", "process-network", "telemetry", "passive"].includes(
        e.kind || "",
      ),
    );
    const ids = new Set(sourceEdges.flatMap((e) => [e.source, e.target]));
    return {
      nodes: base.filter((n) => ids.has(n.id)),
      edges: sourceEdges,
      sourceEdgeCount: sourceEdges.length,
      internalEdgeIds: [],
      unmappedEdgeIds: [],
    };
  }
  if (mode === "entity" || !c.findings.length)
    return {
      nodes: base,
      edges: sourceEdges,
      sourceEdgeCount: sourceEdges.length,
      internalEdgeIds: [],
      unmappedEdgeIds: [],
    };
  const time = new Map(c.evidence.map((e) => [e.id, e.timestamp])),
    groups = new Map<string, GraphNode>();
  for (const f of c.findings) {
    const identity =
      mode === "notes"
        ? f.id
        : (f.techniqueId || String(f.metadata?.kind || f.text)) + "|" + f.type;
    const id = "behavior:" + identity,
      old = groups.get(id);
    const refs = unique([...(old?.evidenceIds || []), ...f.evidenceIds]);
    const times = refs
      .map((r) => time.get(r))
      .filter((x): x is string => !!x && Number.isFinite(Date.parse(x)))
      .sort((a, b) => Date.parse(a) - Date.parse(b));
    groups.set(id, {
      id,
      label:
        mode === "notes"
          ? f.text
          : names[f.techniqueId || ""] ||
            human(String(f.metadata?.kind || f.text)),
      subtitle:
        mode === "notes"
          ? times[0] || "Time not recorded"
          : `${(Number(old?.metadata?.findingCount) || 0) + 1} findings`,
      kind: mode === "notes" ? "storyboard" : "behavior",
      status: f.type,
      evidenceIds: refs,
      metadata: {
        ...f.metadata,
        label: f.text,
        techniqueId: f.techniqueId,
        findingCount: (Number(old?.metadata?.findingCount) || 0) + 1,
        first: times[0],
        last: times.at(-1),
        findingIds: [...((old?.metadata?.findingIds as string[]) || []), f.id],
        internalEdgeIds: [],
      },
    });
  }
  const nodes = [...groups.values()],
    memberships = new Map<string, Set<string>>();
  for (const n of nodes)
    for (const ref of n.evidenceIds) {
      if (!memberships.has(ref)) memberships.set(ref, new Set());
      memberships.get(ref)!.add(n.id);
    }
  const mapping = new Map(
    base.map((n) => [
      n.id,
      unique(n.evidenceIds.flatMap((ref) => [...(memberships.get(ref) || [])])),
    ]),
  );
  const edges = new Map<string, GraphEdge>(),
    internal = new Set<string>(),
    unmapped: string[] = [];
  for (const edge of sourceEdges) {
    const from = mapping.get(edge.source) || [],
      to = mapping.get(edge.target) || [];
    if (!from.length || !to.length) {
      unmapped.push(edge.id);
      continue;
    }
    for (const a of from)
      for (const b of to) {
        if (a === b) {
          internal.add(edge.id);
          const n = groups.get(a)!;
          n.metadata!.internalEdgeIds = unique([
            ...(n.metadata!.internalEdgeIds as string[]),
            edge.id,
          ]);
          continue;
        }
        const ambiguous = from.length !== 1 || to.length !== 1;
        const [source, target] = ambiguous ? [a, b].sort() : [a, b];
        const relation = ambiguous ? "Related source activity" : edge.relation;
        const kind = ambiguous ? "source-association" : edge.kind;
        const key = [source, target, kind, relation, edge.status].join("|");
        const old = edges.get(key);
        edges.set(key, {
          ...edge,
          id: key,
          source,
          target,
          relation,
          kind,
          status: ambiguous ? "correlated" : edge.status,
          evidenceIds: unique([
            ...(old?.evidenceIds || []),
            ...edge.evidenceIds,
          ]),
          metadata: {
            projected: true,
            ambiguous,
            directed: !ambiguous,
            sourceEdgeIds: unique([
              ...((old?.metadata?.sourceEdgeIds as string[]) || []),
              edge.id,
            ]),
            sourceEndpoints: [
              ...((old?.metadata?.sourceEndpoints as unknown[]) || []),
              {
                id: edge.id,
                source: edge.source,
                target: edge.target,
                relation: edge.relation,
              },
            ],
          },
        });
      }
  }
  if (mode === "notes")
    nodes.sort(
      (a, b) =>
        (Date.parse(String(a.metadata?.first)) || Infinity) -
        (Date.parse(String(b.metadata?.first)) || Infinity),
    );
  return {
    nodes,
    edges: [...edges.values()],
    sourceEdgeCount: sourceEdges.length,
    internalEdgeIds: [...internal],
    unmappedEdgeIds: unmapped,
  };
}
export function components(nodes: GraphNode[], edges: GraphEdge[]) {
  const adjacency = new Map(nodes.map((n) => [n.id, new Set<string>()]));
  for (const e of edges) {
    adjacency.get(e.source)?.add(e.target);
    adjacency.get(e.target)?.add(e.source);
  }
  const seen = new Set<string>(),
    result: string[][] = [];
  for (const node of nodes) {
    if (seen.has(node.id)) continue;
    const queue = [node.id];
    seen.add(node.id);
    for (let i = 0; i < queue.length; i++)
      for (const peer of adjacency.get(queue[i]) || [])
        if (!seen.has(peer)) {
          seen.add(peer);
          queue.push(peer);
        }
    result.push(queue);
  }
  return result.sort((a, b) => b.length - a.length);
}
/** Only structurally equivalent terminal entities can collapse; behaviors never do. */
export function groupLeaves(
  nodes: GraphNode[],
  edges: GraphEdge[],
  expanded: string[],
  enabled: boolean,
) {
  const incident = new Map(nodes.map((n) => [n.id, [] as GraphEdge[]]));
  for (const e of edges) {
    incident.get(e.source)?.push(e);
    incident.get(e.target)?.push(e);
  }
  const buckets = new Map<string, GraphNode[]>();
  if (enabled)
    for (const n of nodes) {
      const links = incident.get(n.id) || [];
      if (links.length !== 1 || ["behavior", "storyboard"].includes(n.kind))
        continue;
      const e = links[0],
        parent = e.source === n.id ? e.target : e.source,
        key = JSON.stringify([
          parent,
          e.source === n.id ? "in" : "out",
          n.kind,
          n.status,
          e.kind,
          e.relation,
          n.metadata?.host || n.subtitle,
        ]);
      if (!buckets.has(key)) buckets.set(key, []);
      buckets.get(key)!.push(n);
    }
  const mapping = new Map(nodes.map((n) => [n.id, n.id])),
    clusters: GraphNode[] = [];
  for (const [key, members] of buckets) {
    if (members.length < 5) continue;
    const id = "cluster:" + key;
    if (expanded.includes(id)) continue;
    for (const n of members) mapping.set(n.id, id);
    clusters.push({
      id,
      label: `${members.length} ${members[0].kind} entities`,
      subtitle: "Same relationship · expand members",
      kind: "cluster",
      status: members[0].status,
      evidenceIds: unique(members.flatMap((n) => n.evidenceIds)),
      metadata: {
        memberIds: members.map((n) => n.id),
        memberKind: members[0].kind,
        memberCount: members.length,
        label:
          "Equivalent terminal entities sharing the same neighbor, direction, relationship, status and host context",
      },
    });
  }
  const projected = new Map<string, GraphEdge>();
  for (const e of edges) {
    const source = mapping.get(e.source)!,
      target = mapping.get(e.target)!;
    if (source === target) continue;
    const key = [source, target, e.kind, e.relation, e.status].join("|"),
      old = projected.get(key);
    projected.set(key, {
      ...e,
      id: key,
      source,
      target,
      evidenceIds: unique([...(old?.evidenceIds || []), ...e.evidenceIds]),
      metadata: {
        ...e.metadata,
        sourceEdgeIds: unique([
          ...((old?.metadata?.sourceEdgeIds as string[]) || []),
          ...((e.metadata?.sourceEdgeIds as string[]) || [e.id]),
        ]),
      },
    });
  }
  return {
    nodes: [...nodes.filter((n) => mapping.get(n.id) === n.id), ...clusters],
    edges: [...projected.values()],
  };
}
export function neighborhood(
  nodes: GraphNode[],
  edges: GraphEdge[],
  seed: string,
  hops: number,
) {
  const ids = new Set([seed]);
  for (let step = 0; step < hops; step++) {
    const frontier = new Set(ids);
    for (const e of edges)
      if (frontier.has(e.source) || frontier.has(e.target)) {
        ids.add(e.source);
        ids.add(e.target);
      }
  }
  return nodes.filter((n) => ids.has(n.id));
}
