# Full data, NL Query and investigation workspace — LIVE verification

Verified on **2026-11-24**, Docker project **soc-agent**, URL **http://localhost:3000**. This section supersedes the earlier implementation-pass notes retained below. The tests used actual retained Wazuh data, existing LangGraph sessions and existing saved artifacts; DEMO was not used as LIVE evidence.

## Actual data and coverage

| Check | Observed result |
|---|---|
| All retained alerts + archives | **452,189** source documents at 17:02–17:05 Asia/Saigon; live ingestion continues, so later totals can change |
| Retained stored timestamp range | **2026-10-25T16:18:45.985Z → 2026-11-24T10:02:21.116Z** |
| Overview Last 24 hours | **440** matching documents; switching back to All available remained functional |
| Complete alert cursor traversal | **8,106 unique documents**, **21 batches**, **0 duplicate index+ID identities**, final complete=true; three adjacent <=14-day windows |
| Full alert JSONL export | **8,106** data rows + scope/completion metadata; final manifest complete=true |
| Vietnamese SSH-failure NL query | Existing provider actually called for planning and answer; **1,026 matching source documents**, **17 exact source-IP buckets**, bucket sum **1,026**; raw records partial until continued |
| SSH sample evidence | Actual alerts/archive refs include `wazuh-alerts-4.x-2026.10.26/htXTeKEB77y7Zsb95OVj`, `wazuh-alerts-4.x-2026.10.28/Os74gqEB9_yFNCprPOme`, `wazuh-archives-4.x-2026.10.28/O874gqEB9_yFNCprQOmF` |
| English NL query | Actual count-all-alerts request returned **8,106**, actual cited documents, loaded/partial disclosure |
| Structured UI query | Source IP `10.10.20.1`, all retained alerts+archives: **17,810 matching**, first **100** loaded, continuation available |
| Catalogs | **34 sessions**, **44 artifact directories**; UI session page 2 and artifact page 3 verified; search finds records outside the first page |
| Historical exact run | Session `01a203d9-fbdf-723c-a87f-7044b1a0ed68`, run `01a203d9-fc00-71d8-a0ad-5cbfa9ba72b4`: **8 checkpoints**, **78 findings**, execution success / business REQUIRES_REVIEW |
| Large LIVE saved artifact | `phishing_docx_studio_02`: **1,003 raw saved rows**, **788 graph entities**, **177 explicit relationships** before extra raw loading; **1,041 timestamped normalized references** after loading all raw rows plus structured references |
| Entity outside former graph preview | Process assessment position **400**, ref `wazuh-archives-4.x-2026.10.30/4yItjqEBnSPGCoet_ZtN`, found directly through graph search; displayed `OneDriveLauncher.exe` |
| QA-LIVE-S1 | **838 raw rows**, first batch **500**, all remaining rows reachable; **585 process records**, **443 findings** in saved assessment |
| Workflow definition | Actual LangGraph API: **12 nodes**, **18 edges**, **9 conditional edges**; selected-run task metadata supplies statuses |
| Original report download | `phishing_docx_studio_02` original Markdown download HTTP **200**, **77,881 bytes** |
| Secret check | Compared **5 nonempty configured secret values** against the served HTML/main/lazy JS assets: **0 matches**; values were never printed |

Source counts are Indexer documents, not unique incidents or deduplicated behavioral events. The all-source aggregate was verified, but the entire 452k archive collection was **not** downloaded merely to test the Web. Complete traversal/export was verified against the full 8,106-alert collection. Concurrent ingestion and retention mean aggregation and each window's scroll snapshot are not a single global transaction.

## Findings audit

Read the latest checkpoint scoped to the latest actual run of every existing session: **34 checked, 16 with structured findings, 17 with an original report but no structured findings, 1 with neither structured findings nor a final report (INITIALIZED)**. The absent outputs were absent in the correct checkpoint, rather than supplied by another run. Several INCONCLUSIVE runs had empty assessment and only empty relationship/correlation structures; closed_noise runs likewise had no structured findings. The initialized run carried recon/correlation metadata rather than completed findings.

The adapter also fixed a separate schema bug: an empty `assessment.findings=[]` previously suppressed a valid same-run correlation/attack-timeline fallback. Nonempty same-snapshot fallbacks are now tested; no cross-run fallback is allowed. Per-session/run/checkpoint diagnostics are in [the audit JSON](qa/full-data-findings-audit.json).

## Browser checks and issues corrected

- Verified the four graph modes using real saved findings/relationships. Expand/collapse, full-model search, focus, neighbor expansion, paging and CSS fullscreen were exercised. Entity/network views display up to six nodes per page; behavior/storyboard views up to twelve. Source records outside the canvas remain reachable through groups, pages, search and inspectors.
- Verified Key Events, Forensic Timeline and Event Table against >1,000 timestamped references. Forensic density uses all matching loaded references, clustering shows counts, and zoom separates clusters. Selecting Windows / Sysmon retained the source filter when switching to Event Table (**495 matching events**). Labels omit long command lines; inspectors preserve full source content and offsets.
- Opened a real saved raw document, copied its exact source ID to the clipboard and followed View Evidence: the register showed **1 / 1,041** related references. Inspector pagination does not render hundreds of raw JSON blocks at once.
- Verified query continuation past the old 200 cap (**300 loaded** in the alert UI test), Back to Results, browser history, exact investigation subroutes and refresh. The latest retrieval also restored its original ID/evidence from browser sessionStorage after refresh, with no LLM auto-invocation.
- Found and corrected native fullscreen rejection in the embedded browser by using a reversible in-Web fullscreen workspace. Found and corrected the Workflow stylesheet dependency so a cold Execution deep link renders all nodes and edges without first opening Attack Path.
- Observed a malformed provider JSON answer: retrieval/counts remained accessible while answer status reported error. The provider now uses explicit JSON-object response mode with object validation and temperature zero; subsequent real planning/answers succeeded. Structured mode was exercised independently. Provider-unconfigured behavior is separately tested with a mocked unavailable provider.
- Replacing a Docker build while an old browser tab was open produced a stale lazy-asset error. The existing panel boundary displayed Reload Web; reload recovered. Final clean-start browser logs contained **zero errors**. Reload an already-open tab after rebuilding static assets.
- Desktop inspection used 1440×1000 as well as the initial narrower embedded viewport. Temporary viewport overrides were reset. Screenshots show actual retained evidence, including historical event times, rather than a synthetic scenario.

## Automated validation

- Docker production build: **PASS** (`tsc --noEmit` + Vite), Compose configuration: **PASS**, existing backend healthy, Web HTTP 200.
- Python selected regression suite: **62 passed + 19 subtests**. Includes pagination windows/cursors/identity, source export beyond 500, 121-session/131-run/205-checkpoint simulated boundaries, exact-run isolation, constrained NL/citation validation, explicit provider JSON mode, provider failure isolation, evidence/time ranges/query export and documentation drift.
- Frontend: **12 passed**, including source IDs/provenance, real relationship constraints, same-run empty-findings fallback, 1,205-reference normalization with >120 process entities, export scope and browser-session cache/quota behavior.
- The current LIVE catalogs contain fewer than the old 60/80 catalog caps; the larger catalog/run/checkpoint boundaries above are automated boundary tests, **not fabricated LIVE record counts**.
- Vite reports the existing vis-timeline lazy chunk above 500 kB. No extra visualization framework or dependency was added.

Commands used:

```powershell
docker compose -p soc-agent config --quiet
docker compose -p soc-agent up -d --build --no-deps web
docker compose -p soc-agent ps
docker run --rm -v "${pwd}/web:/app" -w /app node:22-alpine npm test
```

Python tests ran in a disposable existing application image with the repository mounted read-only; pytest was not installed into the running backend. Active investigations were checked (zero busy threads). No Wazuh service, Docker Engine, volume, rule or Lab network was restarted/reset/changed. Source changes were picked up by the existing bind-mounted development server; the running secret environment was preserved.

## Changes and limits

Core backend files: `orchestrator/web_api.py`, `orchestrator/web_query.py`, `orchestrator/web_query_agent.py`; tests: `tests/test_web_api.py`, `tests/test_web_pagination.py`, `web/tests/live.test.mjs`.

Frontend: `web/src/live/LiveWorkspace.tsx`, `QueryWorkspace.tsx`, `ArtifactRaw.tsx`, `WorkflowView.tsx`, `queryCache.ts`; `web/src/features/AttackPath.tsx`, `Chronology.tsx`; `web/src/data/live.ts`, `normalize.ts`, `report.ts`; `web/src/styles.css`, `web/nginx.conf`, `.dockerignore`, and the three Web/integration documents plus `docs/PROGRESS.md`.

Contracts and paging details are in [WEB_INTEGRATION.md](../WEB_INTEGRATION.md). Case Store and persistent review remain pending adapters. Notes stay in memory; the latest query cache lasts only for the browser session and is subject to browser quota. Old query IDs after replacing that cache are not persistent cases. Scroll cursors expire after five idle minutes. Context JSON retains a 30 MB guard; raw files have independent paging/streaming. Large metadata/history scans can visibly time out; no missing historical data is manufactured. Manager discovery remains a status probe (up to 100 agent records), not a new SIEM inventory service. Model conclusions still require analyst review; exact counters/groups and original refs remain independently inspectable.

## Screenshots

[Complete screenshot gallery](screenshots/full-integration/README.md) includes NL/results, Structured Query, Overview, History, Reports, Evidence/Inspector, all four graph modes, all three Timeline modes, Findings, Workflow and Execution Trace.

---

# Historical second-pass notes (superseded above)

# Live integration verification — 2026-11-24

This records the second implementation pass. The original demo-only results are preserved separately in TEST_RESULTS.md.

## Executed so far

- Thin wrapper mounted in the existing LangGraph server via `langgraph.json.http.app`; existing server restarted with original environment and no active workers. Existing 32 sessions remained available; no Wazuh container restart.
- Real discovery: Indexer and Manager checks succeeded; five Wazuh agent records returned with actual active/disconnected/never_connected statuses. Provider metadata reports configuration only.
- Real alerts: current last-24-hour search returned one Wazuh startup alert, index `wazuh-alerts-4.x-2026.11.24`, document `1S70C6IBpNIVJunBhwFC`. Its original document was retrieved again by exact reference through the wrapper.
- Real event retrieval: bounded historical event search returned original source references, query audit and `truncated:true` when the requested preview limit was reached; no success/empty claim hid truncation.
- Saved artifacts: 42 pre-existing report directories found before the new Web test artifact. `qa_test_TC-LIVE-S1` read returned 500 raw preview events, 585 process entries and 443 findings in its assessment, plus original Markdown.
- Real session: `01a203d9-fbdf-723c-a87f-7044b1a0ed68`, actual run `01a203d9-fc00-71d8-a0ad-5cbfa9ba72b4`: eight checkpoints and 78 findings read, status success / REQUIRES_REVIEW.
- New run started through `/web/sessions/start`: session `681bbefc-3193-4db3-aac9-07729806d796`, run `01a20c85-2042-71e0-9546-2d8acb0e1c2a`. Completed with eight checkpoints, INCONCLUSIVE result and real report. Test input was documentation-range IOC 198.51.100.254 with explicit timestamp. These are actual agent outputs, not fixture results.
- Frontend normalization/adapter tests: 9/9 passed, including preserved source IDs/timestamps, new sources/entities, no temporal-causality inference, GUID/flow/auth references, separate case/run state, demo isolation and correct exports.
- Python selected suite initially: 53 passed, 19 subtests passed (`test_web_api`, `test_doc_drift`, `test_evidence_investigation`, `test_wazuh_time_ranges`, `test_query_trace_export`). Final verification after the last fixes is recorded below.
- Capability response scanned inside the backend against five nonempty credential environment values: no value found in the response; credential contents were not printed.

## Browser checks / fixes

Edge opened LIVE by default; Overview showed actual alert, agent statuses, saved artifacts and sessions. Clicking the real alert opened its original fields/raw event and document reference. AI Query retrieved actual alerts and opened a retrieval snapshot with one node and no fabricated edges. Cases search found a real LangGraph session despite the absent Case Store; Agent Execution showed its eight timestamped checkpoints.

Initial visual graph check exposed an unreadable column of isolated event nodes. It was fixed by grouping identical isolated observations, laying out disconnected components separately, and showing explicit source/account authentication relationships by default. Unlinked observations remain available via a labeled toggle.

Browser QA caught a nested React Hook in the newly extended Timeline. It was fixed before handoff, and a small visualization error boundary was added so one renderer cannot blank the workspace. Final Timeline/browser recheck results are appended below; the earlier failure is not counted as a pass.

## Limits

- Persistent Case Store, persistent live review and a standalone natural-language Query Agent do not exist in the audited source. No mock success is used.
- External threat-intelligence providers were not independently probed; existing saved enrichment output is rendered. Provider metadata alone is not an inference health check.
- LangGraph dev history retains its existing durability limitations. No new store or persistence system was built.
- Session raw files are deliberately not merged into historical runs; source docs are loaded on explicit request by index/document reference. Artifact views represent a directory snapshot, not a guaranteed historical run.
- Previews are bounded: query 200 records, artifact raw preview 500, graph 120 entities after filters, evidence table first 200 matching records, lists 60 sessions/80 artifacts/30 runs/100 checkpoints. Limits are labeled; normalized evidence remains in exports.
- vis-timeline lazy chunk remains about 672 kB before gzip. Production build succeeds; no additional visualization library was added.
- Docker Engine was not restarted; only the existing agent process was restarted to activate the wrapper, and Web was rebuilt/recreated. Other stacks were left running.

## Files changed in this pass

Backend/config: `orchestrator/web_api.py` (new), `langgraph.json` (custom app only).

Web: `src/data/live.ts`, `normalize.ts` (new), `types.ts`, `report.ts`; `src/live/LiveWorkspace.tsx` and `useResource.ts` (new); `features/AttackPath.tsx`, `graphLayout.ts` (new), `Chronology.tsx`; `components/PanelBoundary.tsx` (new); `src/main.tsx`, `src/styles.css`, `nginx.conf`.

Tests: `tests/test_web_api.py` (new), `web/tests/live.test.mjs` (new). Existing adapter tests were retained and reformatted.

Docs: root `WEB_INTEGRATION.md` (new), `web/README.md`, this result file, `docs/PROGRESS.md`, root `README.md` Web integration entry. QA evidence is stored under `web/qa/`.

No Case Store schema, agent workflow, Wazuh rules/topology, credentials, volumes or unrelated source module was rewritten. No commit/push.

## Final verification

Production Docker build + TypeScript passed on final source. Frontend tests 9/9; selected Python suite 53 passed with 19 subtests. Compose config valid; localhost root and route fallback HTTP 200. Backend remains healthy; Web is running on 127.0.0.1:3000.

Browser start flow created session 96808476-6f7d-463d-b8d9-c1f02addeadf / run 01a20c94-658b-739b-9a84-2cc0a71e8edf, which completed with report, eight checkpoints and LLMBrain recorded as hypothesis provider. A historical live report download was verified from the generated Markdown file (85,667 bytes): LIVE label, correct run ID and session-only note were present.

Query limit 201 produced an isolated HTTP 400 error; correcting it to 1 successfully retrieved a real alert again. Other pages remained available. Responsive graph checks at 1280x800 and 390x844 measured no page-wide horizontal overflow. Unlinked-observation toggle expanded the tested graph from two connected entities to 17 visible entities. Historical original-document retrieval succeeded from Timeline inspector.

Saved-artifact Timeline discovered Windows/Sysmon, Windows eventchannel, FIM, SCA, Syscollector, json, ossec, rootcheck, endpoint process and network sources without scenario-specific UI code. Large Timeline rendering was then paged at 250 events by default to avoid rendering over 1,200 markers/buttons at once. All normalized evidence remains available by paging/filtering/export.


Final browser pass on the final image: large saved-artifact Timeline showed 250 events, then correctly advanced to records 251–500 of 1,266 timestamped matches. The historical session graph retained 71 source refs on its explicit IP/account authentication association. No JavaScript errors were captured in the final QA window after the Timeline Hook fix. Screenshot saved: qa/live-attack-path.jpg. Full-page capture of the large Timeline exceeded the browser capture timeout; Timeline paging/filter/zoom/original-document behavior was verified through the rendered controls and source values instead.


Real structured network query with src_ip=10.10.20.1 and an explicit 2026-11-13 UTC window was also submitted through same-origin proxy; see returned record count in final verification. Interrupt/cancel route is mapped to existing LangGraph interrupt operation but was not exercised against a running task. No rollback/delete operation is exposed by the wrapper.


Structured-query actual result: 10 deduplicated records, source reference wazuh-archives-4.x-2026.11.13/FlEN1qEBw0CToVfoszq0, query status completed, truncated=true at the bounded preview limit (reported explicitly). Final live inventory: 34 sessions and 44 saved artifacts.

