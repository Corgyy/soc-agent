# Attack Path redesign — 2026-11-24

Scope: Attack Path renderer, graph projection/grouping/layout and related tests/documentation. Existing Compose, API architecture, normalized data adapters, LIVE integration, Query Agent, Timeline, Case Store, workflow and Wazuh integration were left unchanged. No production dependency was added. Only the existing Web container was rebuilt/deployed.

## Audit and correction

The old pipeline grouped findings by technique/kind, then grouped those nodes again by their broad `kind` above twelve nodes. All thirteen `behavior` nodes therefore became one node. Projected internal edges were discarded, and canvas pagination could hide both endpoints of a relationship. Index-based layouts and unrestricted automatic fitting compounded the problem.

The replacement separates pure model/projection (`src/features/securityGraph.ts`), pure positioning (`src/features/securityGraphLayout.ts`) and React Flow rendering/interaction (`src/features/AttackPath.tsx`, scoped `AttackPath.css`). Existing source models and IDs are inputs, not rewritten backend contracts.

- Attack Chain retains technique/activity and claim-status distinctions. It never collapses all `behavior` nodes. Technique names describe existing source technique IDs, not inferred execution stages.
- Equivalent-leaf grouping applies only to entity/network nodes with exactly one neighbor and the same neighbor, direction, kind, claim status, relationship and host context. Five or more equivalent leaves can form an expandable count node. Unlinked entities and activities are not grouped merely because their type matches.
- Projection bundles source edge IDs, original endpoints and distinct evidence references. Ambiguous many-to-many membership becomes an undirected source association, not an invented causal edge. Internal relationships remain recorded on activity details; unmapped relationships are counted and remain accessible in Entity Relationship. These categories can overlap for ambiguous source membership and should not be summed as a disjoint partition.
- Dagre hierarchy is bounded into a compact reading area when tall ranks or ambiguous association graphs would make a long column. Radial placement centers the highest-degree entity; compact grid remains available. Position does not imply time or causality.
- Small graphs retain all nodes. Large views begin with a connected overview and a 40-node rendering budget. Show more increases that budget. Global source-ID/text search and the paginated entity index cover the complete normalized model, including unlinked and collapsed entities; this is not a total-data cap.
- Automatic fitting preserves readable zoom (minimum 0.8); explicit Fit all may zoom farther out. Large graphs require pan, component selection or focus rather than shrinking every label. Source refresh does not reset the viewport. Fullscreen, zoom, draggable nodes, one-hop focus, neighbor expansion, selection highlighting and local details are available.
- Relationship labels appear on selected incident edges to limit clutter. Local details lead to the existing evidence inspector without changing source lookup/export contracts.

## Research applied

Official documentation and actual example screenshots were inspected before implementation:

| Reference | Applied principle |
| --- | --- |
| [Microsoft Defender graph icons](https://learn.microsoft.com/en-us/defender-xdr/understand-graph-icons), [incident investigation](https://learn.microsoft.com/en-us/defender-xdr/investigate-incidents) | Circular semantic entity glyphs, count badges, selection emphasis, detail inspection. The incident article describes the legacy experience; its API was not adopted. |
| [Elastic Visual Event Analyzer](https://www.elastic.co/docs/solutions/security/investigate/visual-event-analyzer) | Compact process hierarchy, contextual evidence and on-demand details. |
| [VirusTotal Graph overview](https://docs.virustotal.com/docs/graph-overview), [nodes](https://docs.virustotal.com/docs/graph-nodes) | Entity neighborhoods, expandable members and relationship exploration. |
| [Amazon Detective finding-group visualization](https://docs.aws.amazon.com/detective/latest/userguide/group-visual-finding-group.html), [official screenshot article](https://aws.amazon.com/blogs/security/improve-your-security-investigations-with-detective-finding-groups-visualizations/) | Radial focus, semantic legend and entity/finding distinction. |
| [Google SecOps documentation](https://docs.cloud.google.com/chronicle), [entity investigation](https://docs.cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/explore-entities-and-alerts-investigation), [official screenshot article](https://cloud.google.com/blog/products/identity-security/powering-security-operations-google-chronicle) | Focused entity relationships and investigation context. |

These are interaction/layout references; no vendor UI or unsupported backend capability is copied.

## LIVE verification

Actual saved LIVE artifact `qa_test_TC-LIVE-S1`:

- Before: 13 available/matching activities → one `behavior` node with 870 references, 19 projected relationship summaries.
- After: **13 displayed activities, 16 relationship summaries, 279 underlying source relationships, 870 distinct activity references**. Summary count changes because ambiguous reverse associations are bundled consistently; it is not a reduction in original source relationships.
- Automated identity accounting verifies every one of the 279 original relationship IDs remains in projected provenance, internal relationships or the unmapped set. Evidence references are not synthesized.
- Entity mode retains all **668 entities** and 279 original relationships. Browser global search located source entity index 400 (`wevtutil.exe`) outside the initial view. The index exposes 34 pages. A structurally equivalent group of 86 process entities expanded into members; rendering can continue with Show more.
- Browser checked four modes, fullscreen, selected activity highlights/details, existing 106-reference evidence inspector, entity index pagination, global ID search, group expansion, focus (5 nodes at one hop → 9 at two hops), and reset. Final browser console returned no errors or warnings.

Other real captured normalized fixtures cover 4 and 8 activity groups. The fixtures preserve graph/reference identities and reduce unrelated report/raw content. They are QA inputs, not production/demo substitution. See [fixture instructions](qa/attack-path/README.md).

Screenshots: [before](screenshots/attack-path-redesign/before-collapse.jpg), [Attack Chain](screenshots/attack-path-redesign/attack-chain.jpg), [selected activity](screenshots/attack-path-redesign/activity-inspector.jpg), [global entity search](screenshots/attack-path-redesign/entity-search.jpg), [network](screenshots/attack-path-redesign/network-route.jpg), [notes](screenshots/attack-path-redesign/investigation-notes.jpg).

Validation: production Docker/TypeScript/Vite build; frontend suite **21 passing tests**, including nine graph regression tests (actual 13-node case, complete source-edge accounting, ambiguity semantics, leaf grouping/expansion, unlinked activities, exact hop boundaries, deterministic bounded layouts and no fabricated time-only edges). Repository document drift suite: **6 passed**. Deployed localhost returned HTTP 200; existing backend remained healthy without a restart.

## Remaining limits

The renderer can only explore normalized data supplied by the existing adapters. It does not recover missing source retention or generate attack causality from timestamps. Large radial graphs intentionally extend beyond the readable viewport; use focus/component selection, pan or explicit Fit all. Node dragging is view-local. This pass does not add persistent graph edits or analyst case storage.
