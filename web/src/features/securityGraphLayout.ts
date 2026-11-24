import dagre from "@dagrejs/dagre";
import type { GraphNode, GraphEdge } from "../data/types";
export function securityLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  layout: string,
) {
  const positions: Record<string, { x: number; y: number }> = {};
  if (!nodes.length) return positions;
  if (layout === "grid") {
    nodes.forEach(
      (n, i) =>
        (positions[n.id] = { x: (i % 4) * 235, y: Math.floor(i / 4) * 155 }),
    );
    return positions;
  }
  if (layout === "radial") {
    const degree = new Map(nodes.map((n) => [n.id, 0]));
    for (const e of edges) {
      degree.set(e.source, (degree.get(e.source) || 0) + 1);
      degree.set(e.target, (degree.get(e.target) || 0) + 1);
    }
    const ordered = [...nodes].sort(
      (a, b) =>
        (degree.get(b.id) || 0) - (degree.get(a.id) || 0) ||
        a.id.localeCompare(b.id),
    );
    positions[ordered[0].id] = { x: 500, y: 400 };
    let offset = 1,
      ring = 1;
    while (offset < ordered.length) {
      const count = Math.min(ring * 8, ordered.length - offset),
        radius = ring * 260;
      for (let i = 0; i < count; i++) {
        const angle = (i * 2 * Math.PI) / count - Math.PI / 2;
        positions[ordered[offset + i].id] = {
          x: 500 + Math.cos(angle) * radius,
          y: 400 + Math.sin(angle) * radius,
        };
      }
      offset += count;
      ring++;
    }
    return positions;
  }
  const graph = new dagre.graphlib.Graph()
    .setDefaultEdgeLabel(() => ({}))
    .setGraph({
      rankdir: "LR",
      ranksep: 65,
      nodesep: 48,
      marginx: 20,
      marginy: 20,
    });
  for (const n of nodes) graph.setNode(n.id, { width: 190, height: 100 });
  for (const e of edges) graph.setEdge(e.source, e.target);
  dagre.layout(graph);
  // Small association graphs have no causal ranks. Preserve Dagre's ordering,
  // but balance its often very tall first rank into a bounded reading surface.
  if (
    nodes.length <= 24 &&
    (edges.some((e) => e.kind === "source-association") ||
      nodes.filter(
        (n) =>
          Math.round(graph.node(n.id).x) ===
          Math.round(graph.node(nodes[0].id).x),
      ).length > 4)
  ) {
    const ordered = [...nodes].sort(
      (a, b) =>
        graph.node(a.id).x - graph.node(b.id).x ||
        graph.node(a.id).y - graph.node(b.id).y,
    );
    const columns = nodes.length <= 6 ? 3 : 4;
    ordered.forEach(
      (n, i) =>
        (positions[n.id] = {
          x: (i % columns) * 245,
          y: Math.floor(i / columns) * 140,
        }),
    );
    return positions;
  }
  const ranks = [
      ...new Set(nodes.map((n) => Math.round(graph.node(n.id).x))),
    ].sort((a, b) => a - b),
    byRank = ranks.map((x) =>
      nodes
        .filter((n) => Math.round(graph.node(n.id).x) === x)
        .sort((a, b) => graph.node(a.id).y - graph.node(b.id).y),
    );
  let bandY = 0;
  for (let start = 0; start < byRank.length; start += 4) {
    const band = byRank.slice(start, start + 4),
      height = Math.max(...band.map((a) => a.length)) * 150;
    band.forEach((items, col) =>
      items.forEach(
        (n, row) => (positions[n.id] = { x: col * 265, y: bandY + row * 150 }),
      ),
    );
    bandY += height + 85;
  }
  return positions;
}
