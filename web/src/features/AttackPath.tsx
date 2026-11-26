import {ContentText} from "../live/ContentLanguage";
import { useEffect, useMemo, useState } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  Handle,
  Position,
  MarkerType,
  type NodeProps,
  type ReactFlowInstance,
} from "@xyflow/react";
import {
  Terminal,
  Globe,
  UserRound,
  Server,
  FileText,
  ShieldAlert,
  Layers,
  Search,
  Focus,
  Expand,
  Maximize2,
  X,
  PanelRight,
  GitBranch,
  Network,
  NotebookPen,
  ChevronRight,
} from "lucide-react";
import "@xyflow/react/dist/style.css";
import "./AttackPath.css";
import type { Investigation, GraphNode, GraphEdge } from "../data/types";
import {
  securityModel,
  components,
  groupLeaves,
  neighborhood,
} from "./securityGraph";
import { securityLayout } from "./securityGraphLayout";
const iconFor = (kind: string) =>
  kind === "process"
    ? Terminal
    : kind === "ip"
      ? Globe
      : kind === "account" || kind === "user"
        ? UserRound
        : kind === "host"
          ? Server
          : kind === "file"
            ? FileText
            : kind === "cluster"
              ? Layers
              : kind === "storyboard"
                ? NotebookPen
                : ShieldAlert;
const colorFor = (kind: string) =>
  kind === "process"
    ? "#ac9ae7"
    : kind === "ip"
      ? "#63c7d0"
      : kind === "account"
        ? "#dfb675"
        : kind === "host"
          ? "#80aee8"
          : kind === "cluster"
            ? "#9bafbf"
            : kind === "storyboard"
              ? "#a9a1d0"
              : "#dfb675";
function SecurityNode({ data, selected }: NodeProps) {
  const n = data.entity as GraphNode,
    technique = String(n.metadata?.techniqueId || ""),
    Icon =
      n.kind !== "behavior"
        ? iconFor(n.kind)
        : technique.startsWith("T1059") || technique === "T1055"
          ? Terminal
          : ["T1087", "T1033"].includes(technique)
            ? UserRound
            : technique === "T1082"
              ? Server
              : ["T1083", "T1005"].includes(technique)
                ? FileText
                : ["T1048", "T1105", "T1562.004"].includes(technique)
                  ? Network
                  : ["T1112", "T1565.001"].includes(technique)
                    ? Layers
                    : ShieldAlert,
    note = n.kind === "storyboard";
  return (
    <div
      className={`sg-node ${note ? "sg-note" : ""} ${selected ? "is-selected" : ""} ${data.dim ? "is-dimmed" : ""} ${data.related ? "is-related" : ""}`}
      style={{ "--entity-color": colorFor(n.kind) } as React.CSSProperties}
      title={String(n.metadata?.label || n.label)}
    >
      <Handle type="target" position={Position.Left} />
      <div
        className={`sg-symbol ${n.status === "hypothesis" ? "is-hypothesis" : ""}`}
      >
        <Icon size={note ? 20 : 24} />
        {n.kind === "cluster" && <b>{String(n.metadata?.memberCount)}</b>}
      </div>
      <div className="sg-node-label">
        <strong>{n.label}</strong>
        {!!n.metadata?.techniqueId && (
          <span className="sg-technique">{String(n.metadata.techniqueId)}</span>
        )}
        {n.kind !== "behavior" && (
          <small>
            {n.kind === "cluster"
              ? "Expand related entities"
              : n.subtitle?.split(" · ")[0]}
          </small>
        )}
        <span className="sg-refcount">
          {n.kind === "behavior"
            ? `${String(n.metadata?.findingCount || 0)} findings · `
            : ""}
          {n.evidenceIds.length} refs{" "}
          {n.status === "hypothesis" ? "· hypothesis" : ""}
        </span>
      </div>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}
const nodeTypes = { security: SecurityNode };
export function AttackPath({
  investigation: c,
  onSelect,
  selectedEvidenceId,
}: {
  investigation: Investigation;
  onSelect: (title: string, ids: string[], detail: string) => void;
  selectedEvidenceId?: string;
}) {
  const [mode, setMode] = useState("chain"),
    [layout, setLayout] = useState("hierarchy"),
    [full, setFull] = useState(false),
    [search, setSearch] = useState(""),
    [component, setComponent] = useState("auto"),
    [focus, setFocus] = useState<string>(),
    [hops, setHops] = useState(1),
    [selected, setSelected] = useState<string>(),
    [selectedEdge, setSelectedEdge] = useState<string>(),
    [expanded, setExpanded] = useState<string[]>([]),
    [grouping, setGrouping] = useState(true),
    [budget, setBudget] = useState(40),
    [catalog, setCatalog] = useState(false),
    [catalogPage, setCatalogPage] = useState(0),
    [relationPage, setRelationPage] = useState(0),
    [instance, setInstance] = useState<ReactFlowInstance<any, any>>(),
    [positions, setPositions] = useState<
      Record<string, { x: number; y: number }>
    >({});
  const model = useMemo(() => securityModel(c, mode), [c, mode]);
  const byId = useMemo(
    () => new Map(model.nodes.map((n) => [n.id, n])),
    [model],
  );
  const parts = useMemo(() => components(model.nodes, model.edges), [model]);
  const connected = parts.filter((p) => p.length > 1),
    unlinked = parts.filter((p) => p.length === 1).flat();
  const autoComponent = useMemo(
    () =>
      [...connected].sort(
        (a, b) =>
          b.reduce(
            (s, id) => s + Number(byId.get(id)?.metadata?.findingCount || 0),
            0,
          ) -
            a.reduce(
              (s, id) => s + Number(byId.get(id)?.metadata?.findingCount || 0),
              0,
            ) || b.length - a.length,
      )[0],
    [model],
  );
  const matches = model.nodes.filter((n) =>
    `${n.id} ${n.label} ${n.subtitle} ${n.metadata?.label || ""}`
      .toLowerCase()
      .includes(search.toLowerCase()),
  );
  const scoped = useMemo(() => {
    if (focus) return neighborhood(model.nodes, model.edges, focus, hops);
    if (search) {
      const ids = new Set(matches.map((n) => n.id));
      for (const e of model.edges)
        if (matches.some((n) => n.id === e.source || n.id === e.target)) {
          ids.add(e.source);
          ids.add(e.target);
        }
      return model.nodes.filter((n) => ids.has(n.id));
    }
    if (
      component === "all" ||
      (model.nodes.length <= 40 && component === "auto")
    )
      return model.nodes;
    if (component === "unlinked")
      return model.nodes.filter((n) => unlinked.includes(n.id));
    const ids = new Set(
      component === "auto"
        ? autoComponent || model.nodes.map((n) => n.id)
        : parts.find((p) => p[0] === component) || [],
    );
    return model.nodes.filter((n) => ids.has(n.id));
  }, [model, component, focus, hops, search]);
  const scopedIds = new Set(scoped.map((n) => n.id));
  const scopedEdges = model.edges.filter(
    (e) => scopedIds.has(e.source) && scopedIds.has(e.target),
  );
  const grouped = useMemo(
    () =>
      groupLeaves(
        scoped,
        scopedEdges,
        expanded,
        grouping && (mode === "entity" || mode === "network"),
      ),
    [scoped, model, expanded, grouping, mode],
  );
  const visible = useMemo(() => {
    if (grouped.nodes.length <= budget) return grouped.nodes;
    const degree = new Map(grouped.nodes.map((n) => [n.id, 0]));
    for (const e of grouped.edges) {
      degree.set(e.source, (degree.get(e.source) || 0) + 1);
      degree.set(e.target, (degree.get(e.target) || 0) + 1);
    }
    const sorted = [...grouped.nodes].sort(
      (a, b) =>
        Number(b.metadata?.findingCount || 0) -
          Number(a.metadata?.findingCount || 0) ||
        (degree.get(b.id) || 0) - (degree.get(a.id) || 0) ||
        a.id.localeCompare(b.id),
    );
    const seed = (focus && sorted.find((n) => n.id === focus)) || sorted[0],
      queue = [seed],
      seen = new Set([seed.id]);
    for (let i = 0; i < queue.length && queue.length < budget; i++)
      for (const e of grouped.edges) {
        const peer =
          e.source === queue[i].id
            ? e.target
            : e.target === queue[i].id
              ? e.source
              : undefined;
        const node = peer && sorted.find((n) => n.id === peer);
        if (node && !seen.has(node.id) && queue.length < budget) {
          seen.add(node.id);
          queue.push(node);
        }
      }
    for (const n of sorted)
      if (queue.length < budget && !seen.has(n.id)) {
        seen.add(n.id);
        queue.push(n);
      }
    return queue;
  }, [grouped, budget, focus]);
  const visibleIds = new Set(visible.map((n) => n.id)),
    visibleEdges = grouped.edges.filter(
      (e) => visibleIds.has(e.source) && visibleIds.has(e.target),
    );
  const shapeKey =
    visible.map((n) => n.id).join("|") +
    visibleEdges.map((e) => e.id).join("|");
  const coords = useMemo(
    () => securityLayout(visible, visibleEdges, layout),
    [shapeKey, layout],
  );
  const selection =
      grouped.nodes.find((n) => n.id === selected) || byId.get(selected || ""),
    edgeSelection = grouped.edges.find((e) => e.id === selectedEdge);
  const related = new Set<string>(selected ? [selected] : []);
  for (const e of grouped.edges)
    if (
      e.source === selected ||
      e.target === selected ||
      e.id === selectedEdge
    ) {
      related.add(e.source);
      related.add(e.target);
    }
  const neighbors = model.edges.filter(
    (e) => e.source === selected || e.target === selected,
  );
  const nodes = visible.map((n) => ({
    id: n.id,
    type: "security",
    position: positions[mode + ":" + layout + ":" + n.id] || coords[n.id],
    selected: selected === n.id,
    data: {
      entity: n,
      related: related.has(n.id),
      dim: !!(selected || selectedEdge) && !related.has(n.id),
    },
    style: {
      width: n.kind === "storyboard" ? 205 : 190,
      height: n.kind === "storyboard" ? 130 : 132,
    },
  }));
  const edges = visibleEdges.map((e) => {
    const active =
        e.source === selected || e.target === selected || e.id === selectedEdge,
      association =
        e.kind === "source-association" || e.metadata?.directed === false;
    return {
      id: e.id,
      source: e.source,
      target: e.target,
      type: "smoothstep",
      label:
        active || selectedEdge === e.id
          ? `${association ? "Source link" : e.kind === "process-lineage" ? "Process lineage" : e.relation} · ${e.evidenceIds.length} refs`
          : undefined,
      data: { entity: e },
      markerEnd: association
        ? undefined
        : {
            type: MarkerType.ArrowClosed,
            color: active ? "#b1c9d7" : "#60798c",
          },
      style: {
        stroke: active ? "#a4c6d5" : "#597181",
        strokeWidth: active ? 2 : 1.3,
        opacity: (selected || selectedEdge) && !active ? 0.28 : 0.8,
        strokeDasharray:
          association || e.status === "hypothesis" ? "5 5" : undefined,
      },
      labelStyle: { fill: "#d5e3ec", fontSize: 11 },
      labelBgStyle: { fill: "#13212d" },
      labelBgPadding: [6, 4] as [number, number],
    };
  });
  useEffect(() => {
    if (selectedEvidenceId) {
      const n = model.nodes.find((n) =>
        n.evidenceIds.includes(selectedEvidenceId),
      );
      if (n) setSelected(n.id);
    }
  }, [selectedEvidenceId, c.id, c.runId]);
  useEffect(() => setRelationPage(0), [selected]);
  useEffect(() => {
    let inner = 0;
    const frame = requestAnimationFrame(() => {
      inner = requestAnimationFrame(() =>
        instance?.fitView({
          minZoom: 0.8,
          maxZoom: 1.05,
          padding: 0.08,
          duration: 250,
        }),
      );
    });
    return () => {
      cancelAnimationFrame(frame);
      cancelAnimationFrame(inner);
    };
  }, [
    instance,
    mode,
    layout,
    component,
    focus,
    hops,
    search,
    budget,
    full,
    expanded.join("|"),
  ]);
  useEffect(() => {
    if (!selected || focus || !instance) return;
    let inner = 0;
    const frame = requestAnimationFrame(() => {
      inner = requestAnimationFrame(() => {
        const n = instance.getNode(selected);
        if (n)
          instance.setCenter(n.position.x + 95, n.position.y + 59, {
            zoom: instance.getZoom(),
            duration: 200,
          });
      });
    });
    return () => {
      cancelAnimationFrame(frame);
      cancelAnimationFrame(inner);
    };
  }, [selected, instance, focus]);
  function changeMode(value: string) {
    setMode(value);
    setLayout(
      value === "entity" ? "radial" : value === "notes" ? "grid" : "hierarchy",
    );
    setComponent("auto");
    setFocus(undefined);
    setSelected(undefined);
    setSelectedEdge(undefined);
    setSearch("");
    setExpanded([]);
    setBudget(40);
    setCatalogPage(0);
  }
  function spotlight(id: string) {
    setCatalog(false);
    setSelected(id);
    setSelectedEdge(undefined);
    setFocus(id);
    setSearch("");
    setHops(1);
    setBudget(40);
  }
  function reset() {
    setFocus(undefined);
    setSearch("");
    setComponent("auto");
    setExpanded([]);
    setSelected(undefined);
    setSelectedEdge(undefined);
    setBudget(40);
  }
  const detail = selection || edgeSelection;
  return (
    <section
      className={`panel graph-panel security-workspace ${full ? "workspace-fullscreen" : ""}`}
    >
      <div className="sg-topbar">
        <div className="sg-modes">
          {[
            ["chain", "Attack Chain", GitBranch],
            ["entity", "Entity Relationship", Globe],
            ["network", "Network Route", Network],
            ["notes", "Investigation Notes", NotebookPen],
          ].map(([id, label, Icon]: any) => (
            <button
              key={id}
              className={mode === id ? "active" : ""}
              onClick={() => changeMode(id)}
            >
              <Icon size={15} />
              {label}
            </button>
          ))}
        </div>
        <button onClick={() => setFull(!full)}>
          <Maximize2 size={15} />
          {full ? "Exit fullscreen" : "Fullscreen"}
        </button>
      </div>
      <div className="sg-commandbar">
        <label className="sg-search">
          <Search size={15} />
          <input
            aria-label="Search graph entities"
            placeholder="Find any activity, entity or source ID…"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setFocus(undefined);
              setCatalogPage(0);
              setBudget(40);
            }}
          />
        </label>
        <select
          aria-label="Graph layout"
          value={layout}
          onChange={(e) => setLayout(e.target.value)}
        >
          <option value="hierarchy">Relationship hierarchy</option>
          <option value="radial">Radial map</option>
          <option value="grid">Compact grid</option>
        </select>
        <select
          aria-label="Graph component"
          value={component}
          onChange={(e) => {
            setComponent(e.target.value);
            setFocus(undefined);
            setSearch("");
            setBudget(40);
          }}
        >
          <option value="auto">Investigation overview</option>
          <option value="all">All components · {model.nodes.length}</option>
          {connected.map((p) => (
            <option key={p[0]} value={p[0]}>
              {byId.get(p[0])?.label.slice(0, 35)} · {p.length}
            </option>
          ))}
          {unlinked.length > 0 && (
            <option value="unlinked">
              Unlinked observations · {unlinked.length}
            </option>
          )}
        </select>
        <button
          onClick={() => setCatalog(!catalog)}
          className={catalog ? "active" : ""}
        >
          <PanelRight size={15} />
          Entity index
        </button>
        <button onClick={reset}>Reset view</button>
      </div>
      <div className="sg-stats">
        <strong>
          {model.nodes.length} {mode === "chain" ? "activities" : "entities"}
        </strong>
        <span>{model.edges.length} relationship summaries</span>
        <span>{model.sourceEdgeCount} underlying source links</span>
        <span>
          {visible.length} displayed
          {grouped.nodes.length > visible.length
            ? ` / ${grouped.nodes.length} in view`
            : ""}
        </span>
        <span>
          {new Set(model.nodes.flatMap((n) => n.evidenceIds)).size} unique refs
        </span>
        {focus && (
          <span className="sg-focus-tag">
            Focus · {hops} hop{hops > 1 ? "s" : ""}
          </span>
        )}
      </div>
      <div className="sg-body">
        <div className="sg-canvas">
          <ReactFlow
            key={`${c.id}:${c.runId}:${mode}`}
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            onInit={setInstance}
            fitView
            fitViewOptions={{ minZoom: 0.8, maxZoom: 1.05, padding: 0.08 }}
            minZoom={0.15}
            maxZoom={2.2}
            nodesConnectable={false}
            colorMode="dark"
            onNodeClick={(_, n) => {
              setSelected(n.id);
              setSelectedEdge(undefined);
              setCatalog(false);
            }}
            onNodeDoubleClick={(_, n) => {
              const entity = n.data.entity;
              if (entity.kind === "cluster") {
                setExpanded([...expanded, entity.id]);
                setSelected(undefined);
              } else spotlight(entity.id);
            }}
            onEdgeClick={(_, e) => {
              setSelectedEdge(e.id);
              setSelected(undefined);
              setCatalog(false);
            }}
            onPaneClick={() => {
              setSelected(undefined);
              setSelectedEdge(undefined);
            }}
            onNodesChange={(changes) => {
              for (const change of changes)
                if (change.type === "position" && change.position)
                  setPositions((old) => ({
                    ...old,
                    [mode + ":" + layout + ":" + change.id]: change.position!,
                  }));
            }}
          >
            <Background gap={28} size={0.65} color="#2a3945" />
            <Controls showInteractive={false} />
            {visible.length > 25 && (
              <MiniMap
                pannable
                zoomable
                nodeColor={(n) =>
                  colorFor((n.data?.entity as GraphNode)?.kind || "")
                }
              />
            )}
          </ReactFlow>
          <div className="sg-canvas-tools">
            <button
              onClick={() =>
                instance?.fitView({
                  minZoom: 0.8,
                  maxZoom: 1.05,
                  padding: 0.08,
                  duration: 250,
                })
              }
            >
              Readable fit
            </button>
            <button
              onClick={() =>
                instance?.fitView({
                  minZoom: 0.15,
                  maxZoom: 1.05,
                  padding: 0.08,
                  duration: 250,
                })
              }
            >
              Fit all
            </button>
            <button
              disabled={!selection || selection.kind === "cluster"}
              onClick={() => selection && spotlight(selection.id)}
            >
              <Focus size={14} />
              Focus
            </button>
            <button disabled={!focus} onClick={() => setHops(hops + 1)}>
              <Expand size={14} />
              Expand neighbors
            </button>
          </div>
          {!visible.length && (
            <div className="sg-empty">
              No source-backed entities match this view. Reset or use the full
              entity index.
            </div>
          )}
        </div>
        {(catalog || detail) && (
          <aside className="sg-inspector">
            <div className="sg-inspector-heading">
              <span>
                {catalog
                  ? "ENTITY INDEX"
                  : edgeSelection
                    ? "RELATIONSHIP DETAILS"
                    : "ACTIVITY / ENTITY"}
              </span>
              <button
                aria-label="Close graph details"
                onClick={() => {
                  setCatalog(false);
                  setSelected(undefined);
                  setSelectedEdge(undefined);
                }}
              >
                <X size={16} />
              </button>
            </div>
            {catalog ? (
              <>
                <p>
                  {matches.length} searchable entities across all components.
                  Hidden canvas entities remain accessible here.
                </p>
                {matches
                  .slice(catalogPage * 20, (catalogPage + 1) * 20)
                  .map((n) => (
                    <button
                      className="sg-index-row"
                      key={n.id}
                      onClick={() => spotlight(n.id)}
                    >
                      <span style={{ color: colorFor(n.kind) }}>{n.kind}</span>
                      <strong>{n.label}</strong>
                      <small>
                        {n.evidenceIds.length} refs <ChevronRight size={12} />
                      </small>
                    </button>
                  ))}
                <div className="sg-paging">
                  <button
                    disabled={!catalogPage}
                    onClick={() => setCatalogPage(catalogPage - 1)}
                  >
                    Previous
                  </button>
                  <span>
                    {catalogPage + 1}/
                    {Math.max(1, Math.ceil(matches.length / 20))}
                  </span>
                  <button
                    disabled={(catalogPage + 1) * 20 >= matches.length}
                    onClick={() => setCatalogPage(catalogPage + 1)}
                  >
                    Next
                  </button>
                </div>
              </>
            ) : (
              detail && (
                <>
                  <span className="sg-detail-kind">
                    {selection?.kind || edgeSelection?.kind} · {detail.status}
                  </span>
                  <h3>{selection?.label || edgeSelection?.relation}</h3>
                  <p>{selection?.subtitle}</p>
                  {!!selection?.metadata?.techniqueId && (
                    <span className="sg-technique">
                      {String(selection.metadata.techniqueId)}
                    </span>
                  )}
                  <p>
                    <strong>{detail.evidenceIds.length}</strong> distinct
                    evidence references
                  </p>
                  {!!selection?.metadata?.first && (
                    <p className="sg-time">
                      {String(selection.metadata.first)}
                      <br />→ {String(selection.metadata.last)}
                    </p>
                  )}
                  {selection?.kind === "cluster" ? (
                    <>
                      <p><ContentText text={"These members share a neighbor, relationship, direction, type, status and host context."}/></p>
                      <button
                        onClick={() => {
                          setExpanded([...expanded, selection.id]);
                          setSelected(undefined);
                        }}
                      >
                        Expand {String(selection.metadata?.memberCount)} members
                      </button>
                    </>
                  ) : (
                    selection && (
                      <button onClick={() => spotlight(selection.id)}>
                        <Focus size={14} />
                        Focus this entity
                      </button>
                    )
                  )}
                  <button
                    className="sg-evidence-action"
                    disabled={!detail.evidenceIds.length}
                    onClick={() =>
                      onSelect(
                        selection?.label ||
                          edgeSelection?.relation ||
                          "Evidence",
                        detail.evidenceIds,
                        JSON.stringify(
                          detail.metadata || { status: detail.status },
                        ),
                      )
                    }
                  >
                    View evidence · {detail.evidenceIds.length}
                  </button>
                  {edgeSelection && (
                    <>
                      <p>
                        {edgeSelection.metadata?.ambiguous
                          ? "Shared source membership is ambiguous. This is an association, not a causal attack transition."
                          : "Direction comes from the recorded source relationship."}
                      </p>
                      <details>
                        <summary>Original relationship provenance</summary>
                        <pre>
                          {JSON.stringify(edgeSelection.metadata, null, 2)}
                        </pre>
                      </details>
                    </>
                  )}
                  {selection && (
                    <>
                      <h4>Related entities · {neighbors.length}</h4>
                      {neighbors
                        .slice(relationPage * 15, (relationPage + 1) * 15)
                        .map((e) => {
                          const peer = byId.get(
                            e.source === selection.id ? e.target : e.source,
                          );
                          return (
                            peer && (
                              <button
                                className="sg-related-row"
                                key={e.id}
                                onClick={() => spotlight(peer.id)}
                              >
                                <small>{e.relation}</small>
                                <strong>{peer.label}</strong>
                                <span>{e.evidenceIds.length} refs</span>
                              </button>
                            )
                          );
                        })}
                      {neighbors.length > 15 && (
                        <div className="sg-paging">
                          <button
                            disabled={!relationPage}
                            onClick={() => setRelationPage(relationPage - 1)}
                          >
                            Previous
                          </button>
                          <button
                            disabled={
                              (relationPage + 1) * 15 >= neighbors.length
                            }
                            onClick={() => setRelationPage(relationPage + 1)}
                          >
                            Next
                          </button>
                        </div>
                      )}
                      {((selection.metadata?.internalEdgeIds as string[]) || [])
                        .length > 0 && (
                        <p>
                          {
                            (selection.metadata!.internalEdgeIds as string[])
                              .length
                          }{" "}
                          source relationships are internal to this activity
                          group; they are not drawn as self loops.
                        </p>
                      )}
                      <details>
                        <summary>Entity metadata</summary>
                        <pre>{JSON.stringify(selection.metadata, null, 2)}</pre>
                      </details>
                    </>
                  )}
                </>
              )
            )}
          </aside>
        )}
      </div>
      <div className="sg-footer">
        <div className="sg-legend">
          {[...new Set(visible.map((n) => n.kind))].map((kind) => (
            <span key={kind}>
              <i style={{ background: colorFor(kind) }} />
              {kind}
            </span>
          ))}
          <span>━━ Recorded relationship</span>
          <span>┄┄ Association / hypothesis</span>
        </div>
        <div className="sg-footer-actions">
          {mode === "entity" || mode === "network" ? (
            <label>
              <input
                type="checkbox"
                checked={grouping}
                onChange={(e) => setGrouping(e.target.checked)}
              />
              Group equivalent leaf entities
            </label>
          ) : (
            <span>
              Activities remain individually visible; no kind-wide collapse.
            </span>
          )}
          {grouped.nodes.length > visible.length && (
            <button onClick={() => setBudget(budget + 40)}>
              Show 40 more · {grouped.nodes.length - visible.length} remaining
            </button>
          )}
        </div>
        <small>
          {mode === "network"
            ? "Connections observed by endpoint telemetry or network sensors; evidence and connection labels identify the source. DNS/HTTP/file evidence without a recorded connection remains in Evidence. Wazuh is not a packet hop."
            : mode === "notes"
              ? "Chronological reading order does not create causal edges."
              : "Layout does not imply chronology or causality. Projected associations retain original endpoints in Details."}{" "}
          Initial zoom preserves readable labels; pan or choose Fit all for a
          wider overview.{" "}
          {model.unmappedEdgeIds.length > 0
            ? `${model.unmappedEdgeIds.length} source links have no behavior mapping; inspect them in Entity Relationship.`
            : ""}
        </small>
      </div>
    </section>
  );
}
