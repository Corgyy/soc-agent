# SOC Web — localhost

Open **http://localhost:8080**. Service `web` belongs to existing Compose project `soc-agent`, binds `127.0.0.1:8080` (host port 3000 is inside a reserved Hyper-V range on this machine), and uses `restart: unless-stopped`.

The product uses one workspace backed by the existing filesystem Case Store, Wazuh and LangGraph. AI Agent has Natural Language (global saved Case Q&A), Structured (SIEM search) and New Investigation (explicit event start/end). Demo fixtures remain available only to tests. History groups saved turns by actual thread identity; Cases expose executed queries/results and evidence; Reports lists actual Markdown/HTML artifacts and downloads original bytes.

## Run / update

```powershell
# Repository root, same environment as existing soc-agent stack:
docker compose -p soc-agent config --quiet
docker compose -p soc-agent up -d --build --no-deps web
# Reload the existing backend process after first enabling custom http.app:
docker compose -p soc-agent restart soc-agent
docker compose -p soc-agent ps web soc-agent
docker compose -p soc-agent logs --tail 60 web
docker compose -p soc-agent stop web
docker compose -p soc-agent start web
```

The backend wrapper is bind-mounted through the current orchestrator mount and included in future backend image builds by the unchanged Dockerfile. Do not recreate the backend from an environment missing the team's existing Doppler keys. No second Compose stack is required. The repository's existing external `docker_default` network must exist.

## Structure / mapping

- `src/main.tsx`: existing shell and explicit demo workspace.
- `src/live/LiveWorkspace.tsx`: live screens, independent availability, run start/history, current snapshot/report.
- `src/live/useResource.ts`: bounded independent polling, cancellation, error backoff and manual refresh.
- `src/data/live.ts`: API client; `normalize.ts`: source-cited live mappings; `types.ts`: shared models.
- `src/data/demo.ts`, `fixtures.json`: separate V3 fixtures; local demo reviews retain their namespace.
- `features/AttackPath.tsx`, `AttackPath.css`, `securityGraph.ts`, `securityGraphLayout.ts`: security graph renderer, pure projection/grouping and bounded layouts; `Chronology.tsx`: dynamic source/entity/type timeline.
- `components/PanelBoundary.tsx`: contains visualization errors so a failed panel cannot blank the workspace.
- Backend `orchestrator/web_api.py`: thin adapters inside existing LangGraph server, mounted in `langgraph.json`; no new backend service or domain engine.

Read [WEB_INTEGRATION.md](../WEB_INTEGRATION.md) for the audited capability table, endpoint schemas, how to add a module/Case Store mapping, polling intervals and deployment boundaries. Read [LIVE_TEST_RESULTS.md](LIVE_TEST_RESULTS.md) for this integration pass; [TEST_RESULTS.md](TEST_RESULTS.md) preserves the original demo implementation verification.

## Behavior / limits

AI Query exposes the structured retrieval that actually exists; there is no standalone natural-language Query Agent. Start investigation explicitly invokes the existing IOC/time-based agent and may call configured LLM/enrichment providers. Opening a page never invokes an LLM.

Cases is a read-only MVP over one report folder per investigation: catalog, analyst status/notes stored in `case.json`, query history per case, and grounded Q&A over saved artifacts with evidence citations. Q&A never calls SIEM and never auto-runs a query; "Generate query" only shows DSL for the analyst. Cases without saved query history or raw events show explicit empty states. Sessions and saved artifacts remain separate labels. Live notes are session-only; case notes are the only persisted analyst review. Retrieval snapshots are browser memory only and disappear on reload. A historical session uses only checkpoints belonging to its actual run ID. No live timestamp or source event is fabricated.

Timeline: Key Events, clustered Forensic Timeline with density, and paginated Event Table share filters. Graph: Attack Chain, Entity Relationship, Network Route, Investigation Notes; expand groups/focus/search/all entity pages replace the former 120-node preview. All source IDs remain unchanged.

Attack Path now keeps individual technique/activity groups visible, uses conservative equivalent-leaf grouping for entity/network views, and preserves original relationship provenance. Large graphs start with a readable connected overview, with global search/index, component selection and incremental expansion. See [Attack Path audit and verification](ATTACK_PATH_REDESIGN.md).

Optional backend failure leaves static Web and other available panels working. Requests time out and background polling backs off. No CDN is required. Docker Engine restart was not tested because unrelated workloads are running; restart policy is unchanged. The initial demo pass tested only Web container restart.

## Checks

```powershell
cd web
npm ci
npm run build
npm test
```

Host npm is restricted on this machine; build/test were run in Node 22 containers against this source. No new production dependency was required for live integration.


## Full data workspace

AI Query defaults to Natural Language (Vietnamese/English), with independent Structured mode and advanced schema/common filters. It uses the configured existing provider; an LLM outage does not disable Structured mode. Batch size is not a total-result limit: use **Load next source batch**, inspect exact matching/loaded counts, and export **all matching JSONL**. All available data is the default time scope; long ranges preserve 14-day per-search windows.

History and Reports are separate searchable/sortable/paginated catalogs. Cases remains a pending adapter. Investigation tabs have hash deep links for summary/evidence/attack-path/timeline/findings/execution/report with the same source/run. Back links, session/run switches, and browser history are supported. Structured evidence tables page all loaded references; saved artifacts additionally support full-source raw search, raw pagination and explicit loading of the remaining raw rows into every view. Source IDs absent in saved rows are shown as absent, never synthesized.

Use the Evidence source JSONL download for all raw records. Markdown workspace export is labeled **loaded normalized references**, and selected-reference export is separate. Original saved Markdown can be downloaded from Report/Evidence. Session-only analyst notes are not a persistent case review.

See [integration contracts](../WEB_INTEGRATION.md) and [LIVE verification](LIVE_TEST_RESULTS.md). Query summaries/filtering use stored Indexer timestamps; Timeline preserves normalized source security timestamps. Cursors expire after five idle minutes. Session/artifact links survive refresh; the latest retrieval snapshot survives refresh in browser sessionStorage, subject to browser quota and session lifetime. No server-side case persistence is claimed. Context JSON retains a 30 MB guard, while raw files have independent incremental read/export paths.
