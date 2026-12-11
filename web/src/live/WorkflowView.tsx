import {ContentText} from "./ContentLanguage";
import { useCallback, useEffect, useState } from "react";
import { ReactFlow, Background, Controls, MarkerType } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { apiRead } from "../data/live";
import { useResource } from "./useResource";
import type { Json } from "../data/normalize";
export function WorkflowView({
  execution,
  runStatus,
  threadId,
  runId,
  onExecution,
}: {
  execution: Json[];
  runStatus?: string;
  threadId?: string;
  runId?: string;
  onExecution?: (steps: Json[]) => void;
}) {
  const loadExecution = useCallback((signal: AbortSignal) => execution.length ? Promise.resolve({execution}) : threadId && runId
    ? apiRead(`web/sessions/${encodeURIComponent(threadId)}?run_id=${encodeURIComponent(runId)}&include_execution=1`, signal)
    : Promise.resolve({execution}), [threadId, runId, execution]);
  const recorded = useResource(loadExecution, 0);
  useEffect(() => {
    const steps = (recorded.data as Json | undefined)?.execution;
    if (steps?.length) onExecution?.(steps);
  }, [recorded.data, onExecution]);
  const steps = execution.length ? execution : (recorded.data as Json | undefined)?.execution || [];
  const load = useCallback(
      (signal: AbortSignal) => apiRead("web/workflow", signal),
      [],
    ),
    resource = useResource(load, 0),
    [mode, setMode] = useState("graph");
  const data = resource.data as Json | undefined,
    nodes = data?.nodes || [],
    edges = data?.edges || [];
  const tasks = new Map(
    steps.flatMap((step: Json) =>
      (step.tasks || []).map(
        (t: Json) => [t.name, t.status] as [string, string],
      ),
    ),
  );
  return (
    <>
      <div className="toolbar">
        <button onClick={() => setMode("graph")}>Workflow Graph</button>
        <button onClick={() => setMode("trace")}>Execution Trace</button>
        <span className="badge">Execution: {runStatus || "Not recorded"}</span>
      </div>
      {resource.error && <p>{resource.error}</p>}
      {recorded.error && <p className="gap">Execution checkpoints unavailable: {recorded.error}. Saved results remain available.</p>}
      {mode === "graph" ? (
        <>
          <div style={{ height: 480 }}>
            <ReactFlow
              nodes={nodes.map((n: Json, i: number) => ({
                id: String(n.id),
                position: { x: (i % 4) * 240, y: Math.floor(i / 4) * 150 },
                data: {
                  label: `${n.id} · ${tasks.get(n.id) || "No task status recorded"}`,
                },
                style: {
                  background: tasks.has(n.id) ? "#19403f" : "#192e3b",
                  color: "#d8e5ed",
                  border: "1px solid #436774",
                  width: 200,
                },
              }))}
              edges={edges.map((e: Json, i: number) => ({
                id: String(i),
                source: String(e.source),
                target: String(e.target),
                label: e.conditional ? "Conditional" : String(e.data || ""),
                animated: false,
                style: {
                  stroke: "#7e9eac",
                  strokeDasharray: e.conditional ? "5 5" : undefined,
                },
                markerEnd: { type: MarkerType.ArrowClosed },
              }))}
              fitView
              fitViewOptions={{ maxZoom: 1 }}
              colorMode="dark"
            >
              <Background />
              <Controls showInteractive={false} />
            </ReactFlow>
          </div>
          <small><ContentText text={"Graph definition from the existing LangGraph API. Recorded task metadata supplies statuses; no duration or traversal is inferred from graph topology."}/></small>
        </>
      ) : (
        steps.map((step: Json, i: number) => (
          <details key={step.checkpointId || i} open={i === 0}>
            <summary>
              {step.timestamp} · Step {step.step} ·{" "}
              {(step.tasks || [])
                .map((t: Json) => t.name + " / " + t.status)
                .join(", ") || "Checkpoint"}
            </summary>
            <pre className="raw-data">{JSON.stringify(step, null, 2)}</pre>
          </details>
        ))
      )}
    </>
  );
}
