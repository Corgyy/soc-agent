import dagre from "@dagrejs/dagre";
import type { GraphNode, GraphEdge } from "../data/types";
/** Lay out connected components separately; tile isolated observations, not a 100-node column. */
export function layoutGraph(
  nodes: GraphNode[],
  edges: GraphEdge[],
  vertical: boolean,
) {
  const adjacency = new Map(nodes.map((n) => [n.id, new Set<string>()]));
  for (const e of edges) {
    adjacency.get(e.source)?.add(e.target);
    adjacency.get(e.target)?.add(e.source);
  }
  const visited = new Set<string>(),
    components: string[][] = [];
  for (const n of nodes) {
    if (visited.has(n.id)) continue;
    const pending = [n.id],
      component: string[] = [];
    visited.add(n.id);
    while (pending.length) {
      const id = pending.pop()!;
      component.push(id);
      for (const peer of adjacency.get(id) || [])
        if (!visited.has(peer)) {
          visited.add(peer);
          pending.push(peer);
        }
    }
    components.push(component);
  }
  const positions: Record<string, { x: number; y: number }> = {};
  let x = 0,
    y = 0,
    rowHeight = 0;
  const rowWidth = vertical ? 560 : 1500;
  for (const ids of components.sort((a, b) => b.length - a.length)) {
    const set = new Set(ids),
      graph = new dagre.graphlib.Graph()
        .setDefaultEdgeLabel(() => ({}))
        .setGraph({
          rankdir: vertical ? "TB" : "LR",
          ranksep: 155,
          nodesep: 45,
          marginx: 20,
          marginy: 20,
        });
    ids.forEach((id) => graph.setNode(id, { width: 220, height: 122 }));
    edges
      .filter((e) => set.has(e.source) && set.has(e.target))
      .forEach((e) => graph.setEdge(e.source, e.target));
    dagre.layout(graph);
    const width = graph.graph().width || 260,
      height = graph.graph().height || 162;
    if (x && x + width > rowWidth) {
      x = 0;
      y += rowHeight + 45;
      rowHeight = 0;
    }
    for (const id of ids) {
      const p = graph.node(id);
      positions[id] = { x: x + p.x - 110, y: y + p.y - 61 };
    }
    x += width + 45;
    rowHeight = Math.max(rowHeight, height);
  }
  return positions;
}
