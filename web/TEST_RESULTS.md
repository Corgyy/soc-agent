# Verification — 2026-11-24

## Executed checks

| Check | Actual result |
|---|---|
| `npm test` in isolated Node 22 container | 4/4 passed (final source) |
| TypeScript + Vite production build | Passed, including Docker multi-stage build |
| `docker compose -p soc-agent config --quiet` | Passed |
| `docker compose -p soc-agent up -d --build --no-deps web` | Built and running `soc-agent-web-1` |
| localhost root and deep fallback | HTTP 200 |
| `/api/ok` | Real agent health `{ok:true}` |
| Restart policy / published port | `unless-stopped`, `127.0.0.1:3000:80` |
| `docker compose -p soc-agent restart web` | Web recovered, localhost HTTP 200 |
| Isolated image with `--network none` | Nginx starts; API returns 502 after bounded DNS timeout; static root still HTTP 200 |
| `python -m pytest tests/test_doc_drift.py -q -p no:cacheprovider` | 6/6 passed in disposable container using existing agent image; no packages installed in running backend |
| `git diff --check` | Passed |

## Browser smoke tests (Edge)

- Overview shows real API health and explicit DEMO data.
- SSH graph node selection opens E04 / DEMO-LNX-13. Recon edge selection opens R01 and R02. Network Route shows separately labeled packet, passive observation and telemetry links, explicitly unverified.
- Graph hypothesis filter, zoom and fit controls work. Drag positions are view-only; graph editing/connections are disabled.
- Timeline displays real adaptive time axis, source swimlanes, ISO timestamps with demo UTC+07:00 assumption. Linux filter, zoom, fit, and event inspector E03 work. Web single-event Timeline renders. AI source plus derived-events disabled produces an empty state.
- Case ID search isolates Web. Unmatched query returns no match. Recon query returns R01/R02, no SSH evidence.
- Local SSH review/note appears in SSH report. Switching to Web shows only W01, no SSH note, Pending review. QA review was cleared afterwards.
- Export Markdown button downloaded `CASE-024-demo-CASE-024.md` to Downloads; file inspected and identifies DEMO, correct case/run, and Pending review. Browser download-event helper timed out despite the successful file download; success was verified from the actual file.
- Live mode shows unavailable, no fixture substitution; explicit Choose DEMO restores demo.
- Route reload verified. Console error capture returned no JavaScript errors during the final graph/Timeline pass.
- Visual checks at 1440×900, 1280×800 and 390×844. No page-wide horizontal overflow measured at 1280 or mobile. Small screens use vertical graph layout; zoom/pan remains available. Screenshots: `qa/attack-path.jpg`, `qa/timeline.jpg`.

## Limits

- Docker Engine/Desktop restart was deliberately not attempted while other workloads are active; only Web container restart tested.
- Same-timestamp events use vis-timeline stacking; synthetic duplicate-time fixture was not separately browser-tested. No full automated E2E suite added.
- Case Store, natural-language Query API, live review and case-to-LangGraph thread/run history mapping are not configured. Wazuh/LLM are not called directly. No live AI investigation was triggered during Web QA.
- Vite warns about vis-timeline's large lazy-loaded chunk (~671 kB before gzip); build succeeds. Graph and Timeline load separately from initial shell.
- Host Python absent; running backend image lacks pytest. Documentation checks ran with pytest installed only inside a disposable container. Host npm registry access failed; dependency installation/build/test succeeded in Node containers.

## Functional status

| Function | Status |
|---|---|
| LangGraph API health through same-origin proxy | Connected |
| Overview / Cases / Query fixtures | Demo |
| Attack Chain / Network Route / Timeline / inspector | Demo |
| Review / Markdown export | Demo; browser-local review |
| Case Store / natural-language Query / live review | Not configured |
| Live run history / investigation execution mapping | Not configured |
| Missing backend or API error | Unavailable/error state; static Web remains usable |

## Files changed

New Web files:

- `web/package.json`, `web/package-lock.json`, `web/tsconfig.json`, `web/vite.config.ts`, `web/index.html`
- `web/Dockerfile`, `web/nginx.conf`, `web/.dockerignore`, `web/.gitignore`
- `web/src/main.tsx`, `web/src/styles.css`
- `web/src/data/types.ts`, `web/src/data/fixtures.json`, `web/src/data/demo.ts`, `web/src/data/live.ts`, `web/src/data/report.ts`
- `web/src/features/AttackPath.tsx`, `web/src/features/Chronology.tsx`
- `web/tests/adapters.test.mjs`, `web/README.md`, `web/TEST_RESULTS.md`
- `web/qa/attack-path.jpg`, `web/qa/timeline.jpg`

Existing files changed:

- `docker-compose.yml`: adds only independent Web service.
- `README.md`: adds local Web entry; replaces missing external workspace links with explicit unavailable text; fixes local source link.
- `docs/PROGRESS.md`: records Web implementation and checks; marks absent external workspace reference.
- `docs/README.md`, `docs/guides/03_wazuh_offline_mode.md`, `docs/evaluation/evaluation_framework.md`, `docs/evaluation/lab_scenarios_truth.md`: old machine-specific links to absent baocao workspace replaced with explicit external/unavailable text, without inventing source documents.
- `docs/architecture/SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md`: source links use valid repository-relative paths.

Pre-existing untracked document directories were preserved. No backend source, SIEM configuration, data volumes, agent workflow, Case Store, credentials or other containers were changed. No commit/push performed.
