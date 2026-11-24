# Attack Path regression inputs

Three actual saved LIVE artifact snapshots, normalized through the existing adapter. Graph/source/reference IDs are preserved; unrelated report/enrichment data and most raw evidence fields are omitted. Do not replace production data with these fixtures.

From `web/`, with existing Node dependencies installed:

```text
npm test
node qa/attack-path/audit-projection.mjs
```

`capture-live.mjs` refreshes the fixtures from the local running API (Docker host address `host.docker.internal:3000`). Run from `web/` inside a Node container with this directory mounted as `/app`. Capturing is optional; normal regression tests use the committed snapshots and do not contact an API.

See [redesign report](../../ATTACK_PATH_REDESIGN.md) for provenance rules and screenshot evidence.
