import type { Investigation } from "./types";
export function reportSnapshot(
  c: Investigation,
  note: string,
  reviewed: boolean,
) {
  const live = c as Investigation & {
    sourceType?: string;
    dataMode?: string;
    report?: string;
    techniques?: string[];
    execution?: unknown[];
    queries?: unknown[];
  };
  return `# ${c.id} · ${c.title}\n\nMode: ${c.mode.toUpperCase()}\nSource: ${live.sourceType || "demo fixture"}\nData mode: ${live.dataMode || c.mode}\nRun: ${c.runId || "Not a LangGraph run"}\nSnapshot exported: ${new Date().toISOString()}\nReview: ${c.mode === "demo" && reviewed ? "Locally reviewed (DEMO only)" : c.mode === "live" ? "Not persisted; session-only notes" : "Pending"}\n\n## Summary\n${c.summary}\n\n## Loaded evidence references only (original timestamps / offsets)\n${c.evidence.map((e) => `- ${e.timestamp || "Timestamp unavailable"} | ${e.source} | ${e.id} | ${e.reference} | ${e.title}`).join("\n")}\n\n## Findings\n${c.findings.map((f) => `- [${f.type}] ${f.text} (${f.evidenceIds.join(", ")})`).join("\n")}\n\n## Hypothesis\n${c.hypothesis}\n\n## Limitations / missing evidence\n${c.missingEvidence.map((s) => `- ${s}`).join("\n")}\n\n## MITRE\n${live.techniques?.join(", ") || "No additional mappings"}\n\n## Analyst notes\n${note || "No note supplied."}\n\n${live.report ? "## Existing backend report\n" + live.report : ""}\n\n${c.mode === "demo" ? "DEMO fixtures; no live AI run or verified network route. Review is browser-local only." : "LIVE export of currently loaded normalized references, not all matching raw source records. Use the source JSONL export for a full query/artifact export. Retrieval, session and saved artifacts are distinct. No causal edges are inferred from chronology. No persistent Case Store review was saved."}\n`;
}
export function loadReview(key: string) {
  try {
    return JSON.parse(localStorage.getItem(key) || "{}") as {
      note?: string;
      reviewed?: boolean;
    };
  } catch {
    return {};
  }
}
