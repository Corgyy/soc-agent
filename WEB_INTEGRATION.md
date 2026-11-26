# Web integration — SOC Sentinel (2026-11-24)

URL: **http://localhost:8080** (host port 3000 is inside a reserved Hyper-V range on this machine; CORS still allows both). LIVE is the default; DEMO remains an explicit separate workspace. This change reuses the existing React/Vite UI, React Flow, vis-timeline, LangGraph server, Wazuh client and evidence assessment. No Case Store, database, microservice or new runtime dependency was added.

## Verified capability map

| Capability | Existing source / entry point | API / adapter | Integration status | Web page |
|---|---|---|---|---|
| Alert retrieval | `orchestrator/wazuh_api_client.py:WazuhLiveClient.search_alerts_by_time_window` | POST `/api/web/query`, operation `alerts` | Connected, real document ID checked | Overview, AI Query |
| Raw/indexed events | `WazuhLiveClient._query_indexer`, `orchestrator/evidence.py:normalize_event` | Query operation `events` | Connected, actual Indexer response checked | AI Query, inspector |
| Original document by reference | Existing Indexer client, exact concrete index + ID | Query operation `document` | Connected; source document read verified | Evidence inspector |
| Wazuh/agent status | Existing config/client authentication; verified Manager `/agents` | GET `/api/web/capabilities` | Connected; Indexer/Manager and agent statuses checked | Overview, System Info |
| Structured query | `orchestrator/wazuh_query_generator.py`, skill `dsl_builder.py:build_wazuh_query` | Query operation `structured`, schema supplied by discovery | Connected; retrieval + schema mapping tested | AI Query |
| Natural-language query | `orchestrator/web_query_agent.py` reuses `get_deepseek_llm`, existing schema/builder/client configuration | POST `/api/web/query/natural` | Connected: real Vietnamese and English inference + Wazuh reads + verified source citations | AI Query default mode |
| Investigation execution | `orchestrator/graph.py:investigation_orchestrator`, `orchestrator/state.py:CaseState` | POST `/api/web/sessions/start` → existing `/threads` and `/threads/{id}/runs` | Connected; real run completed with report and eight checkpoints | Investigation |
| Run history / execution | Existing LangGraph threads, runs, checkpoint APIs | GET `/api/web/sessions`, `/sessions/{id}?run_id=...` | Connected, historical and newly started run checked | Cases/history, Agent Execution |
| Evidence / correlation / findings | `orchestrator/evidence.py:assess_evidence`, state `evidence_assessment`, `correlation_results` | Session/artifact snapshot → `normalizeSnapshot` | Connected, real structured output checked | Evidence, Findings, Report |
| Timeline | Actual events + assessment references/timestamps | Snapshot normalizer → existing Chronology | Connected; no synthetic live timestamps | Timeline |
| Attack relationships | Assessment `lineage`, `connections`, `process_evidence_ref`, `authentication` | Normalizer → graph models | Connected; explicit GUID, flow and account/source associations; no time-only causal links | Attack Path |
| MITRE ATT&CK | Existing SIEM/behavioral assessment `techniques`/`technique_id`, `mitre_context` | Snapshot fields, no new mapping engine | Connected; actual report mappings shown | Summary, Findings |
| Threat intelligence | Existing `recon_node`, `initial_recon`, saved `recon_result.json` | Read existing output in snapshot | Read integration; no new provider request triggered by viewing | Overview/Evidence details |
| Model/provider | Environment names used by `get_deepseek_llm`; no keys returned | Safe model metadata in discovery | Configuration status only; not a provider health claim | Overview, System Info |
| Saved reports | Existing `reports/**/html_report_context.json`, evidence JSON, Markdown | GET `/api/web/artifacts`, `/artifacts/{id}` | Connected, 42 pre-existing artifacts found at audit time (plus new test run artifact) | Cases/history, Investigation, Report |
| Persistent cases/review | `reports/*/` artifacts + `case.json` sidecar | GET `/api/web/cases`, `/cases/{id}`; PATCH `{analystStatus,note}`; POST `/ask`, `/query-plan` | Connected read-only MVP: case catalog + analyst status/notes + grounded Q&A with validated citations; no DB, no automatic SIEM query | Cases |
| Response / host commands / SIEM administration | Outside local Web scope | Not exposed | Out of scope | None |

"Connected" denotes an actual request/output verification, not merely a rendered widget. Threat-intelligence rendering reads saved results; individual external providers were not retested. Model metadata does not assert inference availability.

## Minimal integration architecture

- `orchestrator/web_api.py` is a Starlette custom app mounted by `langgraph.json.http.app` inside the existing LangGraph server. Credentials stay in that process. Filesystem and synchronous Wazuh operations run off the ASGI event loop. Existing workflows, retrieval bounds and protections are retained.
- `web/src/data/live.ts`: same-origin API client and endpoint mapping; ordinary requests timeout after 45s, NL requests after 110s. Nginx allows 120s upstream read time. Source requests retain client timeouts; NL planning/answer calls each use 35s and no retries. The legacy bounded document/preview endpoint retains its original 25s wrapper bound.
- `web/src/data/normalize.ts`: maps actual responses to shared Evidence / Finding / Graph models. Unknown metadata remains available. A reference ID identifies a source document; entity/group node IDs identify display aggregations and never masquerade as source IDs.
- `web/src/live/useResource.ts`: independent refresh, cancellation and stale-result protection per module. Capability checks: 30s cache; sessions: 15s; artifact list: 45s; Overview alert preview: 60s; selected snapshot: 10s. Errors back off up to 180s. Hidden tabs do not issue periodic requests; returning visible refreshes. Manual refresh remains available.
- Query does not depend on Case Store. Investigation can be started with IOC/host or timestamp through the existing agent. A new run gets a unique existing `reports/web_<thread-id>` output directory.
- Session checkpoints are filtered by actual `metadata.run_id`; an unknown run is rejected. Raw report files are not merged into a historical run. Original source documents are loaded explicitly by exact reference. Artifacts are current directory snapshots, not asserted historical runs or persistent cases.
- Timeline has Key Events, Forensic Timeline and Event Table. Density counts all matching loaded references, with explicit partial coverage. Forensic lanes and clustering derive from actual timestamps/sources; source offsets remain in inspectors. All table pages remain reachable.
- Graph has individual technique/activity groups, compact entity nodes, observed network routes and assessment storyboard. Only structurally equivalent terminal entity/network nodes are grouped; activity groups are never collapsed by kind. Global search/index includes every normalized entity, focus expands actual neighbors, and large views use an initial 40-node rendering budget with incremental expansion rather than canvas pagination. Original relationship IDs/endpoints survive projection; ambiguous associations have no causal arrow. See [Attack Path redesign](web/ATTACK_PATH_REDESIGN.md) for layout, provenance, limits and LIVE verification.
- Live analyst notes stay in the active view and export only. They are cleared on navigation/reload; there is no persistent save claim. DEMO reviews retain their existing separate localStorage namespace.

## Add/change a module later

1. Reuse its verified backend operation; add a thin route only if no suitable API exists. Do not expose arbitrary Python functions or raw DSL.
2. Add its capability metadata (ID, operations, source, status/reason, checked time) in `web_api.py`; probe only declared read operations. This is an explicit registry, not speculative plugin scanning.
3. Map its endpoint/schema in `live.ts` and `normalize.ts`; optional fields should remain optional. Renderers accept generic entities, relationships and event sources.
4. For Case Store, add list/get/review adapter operations against the teammate's agreed endpoints and stable IDs; then enable the existing reserved capability. Do not relabel LangGraph threads as persistent cases. A future module requires an explicit adapter mapping, not an automatic call to guessed routes.
5. Keep source/run identity and provenance; add a focused normalization/route test. No component-specific payloads are needed for graph/timeline.

## Docker operation

Existing project/network/port remain unchanged:

```powershell
# At D:\D\TLCN\soc-agent, using the existing secret environment when rebuilding backend:
docker compose -p soc-agent config --quiet
docker compose -p soc-agent up -d --build --no-deps web
# Existing bind-mounted backend: reload http.app at process startup if needed:
docker compose -p soc-agent restart soc-agent
docker compose -p soc-agent ps web soc-agent
```

Fresh backend images include the wrapper through the existing Dockerfile COPY of orchestrator and langgraph.json. This audit activated it by restarting only the existing agent container after observing zero active workers; its credentials/environment and existing sessions were retained. Wazuh and other stacks were not restarted. Recreating backend containers should use the team's existing Doppler/environment command, not an empty shell that loses configured credentials.

## Verification and limits

See `web/LIVE_TEST_RESULTS.md` for actual requests, UI checks, tests and changed files. `docker-compose.yml` now bind-mounts `./.langgraph_api:/app/.langgraph_api`, so LangGraph thread/checkpoint state survives container recreation (LIM-09). This is still the dev runtime's storage, not a production Case Store. Session discovery and run lists follow all offset pages; exact-run checkpoint history follows metadata-scoped before cursors. Artifact discovery scans all accessible context directories. UI lists page 20 items after full-list search/sort. These are metadata lists, not an eagerly loaded raw-log store. Exact source-document retrieval may fail if the Indexer retention has removed it; the saved snapshot and other modules remain usable.


## Full data and Query Agent update — 2026-11-24

New modules: `orchestrator/web_query.py` (read-only cursor engine), `orchestrator/web_query_agent.py` (two existing-provider calls), `tests/test_web_pagination.py`. No database, microservice, case implementation or provider dependency was added.

| Contract | Behavior |
|---|---|
| POST `/api/web/data/summary` | Exact retained/matching document counts, min/max stored `timestamp`, optional composite groups and group continuation |
| POST `/api/web/query/page` | 1–500 source documents per scroll batch; `nextCursor`, coverage, source index+ID, batch assessment and actual DSL trace |
| POST `/api/web/query/natural` | Vietnamese/English question → allowed slots/literals → existing query builder → real paged retrieval/aggregation → cited answer |
| GET `/api/web/query/export?scope=…` | Stream all matching JSONL with scope header and final completion/partial manifest; exports freeze the displayed time bounds |
| GET `/api/web/artifacts/{id}/events` | Offset/batch + full-file search, exact matching raw row count; no 500-event permanent cap |
| GET `/api/web/artifacts/{id}/export` | Stream every saved raw row; `?original=1` downloads the original Markdown if its source path is still available |
| GET `/api/web/workflow` | Existing LangGraph definition, conditional edges; recorded run task metadata supplies statuses |

The old `/web/query` route remains a compatibility endpoint for bounded previews and exact referenced-document lookup. Current AI Query uses the cursor engine instead. Overview defaults to all retained data; presets also include 24h/7d/14d/custom.

The 14-day retrieval protection is preserved per window. Longer retained ranges use adjacent half-open windows (final end inclusive) and Indexer scroll snapshots sorted by `_doc`; document identity is `_index + _id`, so an alert and archive copy are distinct source documents. Counts and composite aggregations run server-side over the selected scope. A cursor expires after five idle minutes; restarting a query is explicit. Each window has its own scroll snapshot: concurrent ingestion/retention can change cross-window totals. Counts are exact at their recorded aggregation time, not a transaction over a changing cluster. Source time filters use the existing Indexer `timestamp`; the forensic timeline uses normalized original security event timestamps, which can differ from ingestion time.

NL requests explicit JSON-object response mode from the existing provider and never accepts model-authored DSL or code. It validates known entity slots/common filters and scalar literals, rejects schema paths as literal values, validates source/group choices, and strips citations absent from the actual evidence sample. Group coverage is independent of record pagination. Alias aggregation coverage is explicit (e.g. `data.srcip`, with a missing bucket). Answer failure preserves real retrieval; plan/provider failure leaves Structured Query independently usable. Provider configuration in discovery is not an inference health guarantee. Model interpretation still requires analyst review.

Hash routes preserve the current framework: `#overview`, `#query`, `#history`, `#reports`, `#cases`, `#investigation` (new), `#system`, `#architecture`; exact investigation subpages are `#investigation/{session|artifact|retrieval}/{id}/{runId|latest}/{summary|evidence|attack-path|timeline|findings|execution|report}`. Session tabs use the resolved actual run ID. Unknown explicit runs return 404; they never borrow another run. Query workspace stays mounted for Back to Results. The latest retrieval snapshot is cached in browser sessionStorage for refresh and Back to Results; it is not a server-persisted case. An older retrieval ID after replacing the cache, a new browser session, or a browser quota failure requires rerunning the query. Notes remain in browser memory only. Sessions/artifacts support direct refresh. The snapshot loader depends on identity/run, not subpage, so tab navigation does not duplicate source requests.

Evidence exports distinguish selected/loaded normalized references from full source JSONL. Saved raw rows without source IDs remain inspectable by file ordinal without fabricated live references. Artifact raw loading beyond the first batch is explicit; the initial snapshot still carries all accessible structured assessment references. Historical session state never merges unrelated directory snapshots. Findings use nonempty assessment, then same-run correlation findings, then same-run attack timeline. Missing structured output stays missing, with the original report available when supplied.

Remaining resource limits: context JSON files retain the existing 30 MB guard; raw evidence uses incremental decoding and has a separate stream/paging path. Metadata catalogs/history are scanned completely, with bounded upstream batches; very large histories can still be slower and the request can time out visibly. No persistence guarantee beyond the existing LangGraph configuration is introduced.

## Current product contract — 2026-11-26 (supersedes older demo/scope statements)
One live workspace; no mode switch or Lab Architecture navigation. Existing graph/model/provider and Wazuh topology retained. Natural Language now reads the Case Store through POST /web/cases/ask; Case Ask AI uses /web/cases/{id}/ask. Structured SIEM search and its legacy NL endpoint remain available in backend for compatibility. New/Continue investigation uses existing /web/sessions/start with ioc, start/end offsets, objective, and optional canonical caseId; continuation reuses stored real thread ID and creates a new turn subdirectory.

Queries are captured at WazuhLiveClient._query_indexer as atomic query_execution_<id>.json snapshots, including actual request pages/results, error/empty/partial and runtime identity. Existing reports remain readable; missing legacy query results are unavailable. investigation.json tracks actual thread/run/trace IDs and local execution lifecycle. Case metadata is canonical over root plus explicit turns; reports/trace data is never regenerated on view.

GET /web/reports lists actual investigation Markdown/HTML files (benchmark scorecards remain evaluation artifacts); GET /web/reports/{id} reads content and ?download=1 returns original file. Existing /web/artifacts routes remain compatible. Overview uses Case metadata and existing model records; System Status shows essential capabilities only. useResource and Case polling preserve drafts/event selection during refresh.

Validation references: external SOC_AGENT_CODEX_PROMPTS/tracking contains current audit, requirement statuses and actual live run IDs. Local Web tests/build pass. LangSmith remote ingest currently returns HTTP429 monthly unique trace quota exceeded; real local IDs are preserved, but remote sync must not be claimed until quota allows upload.
