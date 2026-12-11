import type { Discovery, Snapshot, Json } from "./normalize";
import { normalizeSnapshot } from "./normalize";
export async function apiRead(path: string, signal?: AbortSignal) {
  return request(path, undefined, signal);
}
export async function request<T = any>(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
  method?: string,
): Promise<T> {
  // Saved Q&A includes catalog/retrieval before the existing model response wait.
  const modelRequest = path.endsWith("/natural") || path === "web/content-language" || (path.startsWith("web/cases/") && path.endsWith("/ask"));
  const timeout = modelRequest ? 110000 : 45000;
  const r = await fetch(`/api/${path}`, {
    method: method || (body === undefined ? "GET" : "POST"),
    headers:
      body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: signal
      ? AbortSignal.any([
          signal,
          AbortSignal.timeout(timeout),
        ])
      : AbortSignal.timeout(timeout),
  });
  const data = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
  if (!r.ok)
    throw new Error(
      `${data.error || "API unavailable"}${data.reason ? " · " + data.reason : ""} (HTTP ${r.status})`,
    );
  return data;
}
export const discover = (signal?: AbortSignal) =>
  request<Discovery>("web/capabilities", undefined, signal);
export const listSessions = (signal?: AbortSignal) =>
  request<{ items: Json[] }>("web/sessions", undefined, signal);
export const listArtifacts = (signal?: AbortSignal) =>
  request<{ items: Json[] }>("web/artifacts", undefined, signal);
export async function getSnapshot(
  kind: string,
  id: string,
  runId?: string,
  signal?: AbortSignal,
) {
  const response = await request<Snapshot>(
    `web/${kind === "session" ? "sessions" : "artifacts"}/${encodeURIComponent(id)}${runId ? "?run_id=" + encodeURIComponent(runId) : ""}`,
    undefined,
    signal,
  );
  return normalizeSnapshot(response);
}
export async function retrieve(body: Json, signal?: AbortSignal) {
  return normalizeSnapshot(await request<Snapshot>("web/query", body, signal));
}
export const startInvestigation = (body: Json) =>
  request<{ id: string; runId: string }>("web/sessions/start", body);
export const cancelRun = (id: string, runId: string) =>
  request(
    `web/sessions/${encodeURIComponent(id)}/runs/${encodeURIComponent(runId)}/cancel`,
    {},
  );

export const listCases = (signal?: AbortSignal, refresh = false) =>
  request<{ items: unknown[] }>(`web/cases${refresh ? "?refresh=1" : ""}`, undefined, signal);
export const getCase = (id: string, signal?: AbortSignal) =>
  request<unknown>(`web/cases/${encodeURIComponent(id)}?section=overview`, undefined, signal);
export const updateCase = (id: string, body: unknown) =>
  request<unknown>(`web/cases/${encodeURIComponent(id)}`, body, undefined, "PATCH");
export const askCase = (id: string, question: string) =>
  request<unknown>(`web/cases/${encodeURIComponent(id)}/ask`, { question });
export const caseQueryPlan = (id: string, body: unknown) =>
  request<unknown>(`web/cases/${encodeURIComponent(id)}/query-plan`, body);
// Kept for the original demo shell. Persistent cases are deliberately not mapped to runs.
export const liveAdapter = {
  async listCases() {
    return [];
  },
  async getCase() {
    return undefined;
  },
  async runQuery() {
    return undefined;
  },
};
export const capabilities: string[][] = [];
