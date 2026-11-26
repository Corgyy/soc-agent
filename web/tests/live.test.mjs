import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import ts from "typescript";
const source = fs.readFileSync(
  new URL("../src/data/normalize.ts", import.meta.url),
  "utf8",
);
const js = ts.transpileModule(source, {
  compilerOptions: {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
  },
}).outputText;
const { normalizeSnapshot } = await import(
  "data:text/javascript;base64," + Buffer.from(js).toString("base64")
);
const ref = (id) => ({ index: "real-index", id });
const event = (id, source = "custom-app") => ({
  _evidence: ref(id),
  timestamp: "2026-11-24T09:00:00+07:00",
  event: { dataset: source },
  data: {},
  full_log: "<script>not HTML</script>",
});
test("live normalization preserves IDs, arbitrary sources, raw fields and original offset", () => {
  const c = normalizeSnapshot({
    id: "session-a",
    snapshotType: "retrieval",
    events: [event("one", "Mail")],
    assessment: {},
  });
  assert.equal(c.mode, "live");
  assert.equal(c.evidence[0].id, "real-index/one");
  assert.equal(c.evidence[0].timestamp, "2026-11-24T09:00:00+07:00");
  assert.equal(c.evidence[0].source, "Mail");
  assert.equal(c.evidence[0].raw.full_log, "<script>not HTML</script>");
  assert.equal(c.runId, "");
  assert.equal(c.edges.length, 0);
});
test("same timestamps never create a relationship; new entities and sources expand without a scenario switch", () => {
  const a = normalizeSnapshot({
    id: "a",
    snapshotType: "retrieval",
    events: [event("one")],
  });
  const b = normalizeSnapshot({
    id: "b",
    snapshotType: "retrieval",
    events: [event("one"), event("two", "Windows-Audit")],
  });
  assert.ok(b.nodes.length > a.nodes.length);
  assert.equal(b.edges.length, 0);
  assert.equal(new Set(b.evidence.map((e) => e.source)).size, 2);
});
test("only explicit GUID lineage and observed flows create sourced relationships", () => {
  const c = normalizeSnapshot({
    id: "run",
    runId: "real-run",
    snapshotType: "session",
    assessment: {
      processes: [
        {
          evidence_ref: ref("parent"),
          image: "parent.exe",
          time: "2026-11-24T00:00:00Z",
        },
        {
          evidence_ref: ref("child"),
          image: "child.exe",
          time: "2026-11-24T00:00:01Z",
        },
      ],
      lineage: [{ parent: ref("parent"), child: ref("child") }],
      connections: [
        {
          evidence_ref: ref("flow"),
          src_ip: "10.0.0.1",
          destination_ip: "10.0.0.2",
          destination_port: 443,
          action: "alert",
        },
      ],
    },
  });
  assert.ok(c.edges.some((e) => e.kind === "process-lineage"));
  assert.ok(c.edges.some((e) => e.relation.includes("alert")));
  assert.ok(!c.edges.some((e) => e.relation.includes("DROP")));
  for (const e of c.edges)
    for (const id of e.evidenceIds)
      assert.ok(c.evidence.some((x) => x.id === id));
  assert.equal(c.runId, "real-run");
});
test("switching snapshot and run never retains previous evidence", () => {
  const a = normalizeSnapshot({
    id: "a",
    runId: "run-a",
    snapshotType: "session",
    events: [event("one")],
  });
  const b = normalizeSnapshot({
    id: "b",
    runId: "run-b",
    snapshotType: "session",
    events: [event("two")],
  });
  assert.notDeepEqual(a.evidence, b.evidence);
  assert.ok(!b.evidence.some((e) => e.id.endsWith("/one")));
  assert.ok(!b.nodes.some((n) => n.id.endsWith("/one")));
});
test("authentication associations use explicit source, host, user and evidence, never infer compromise", () => {
  const c = normalizeSnapshot({
    id: "auth",
    snapshotType: "session",
    assessment: {
      authentication: [
        {
          evidence_ref: ref("fail"),
          time: "2026-11-24T00:00:00Z",
          host: "APP",
          user: "alice",
          src_ip: "10.0.0.1",
          outcome: "failure",
        },
      ],
    },
  });
  assert.ok(c.nodes.some((n) => n.kind === "account" && n.label === "alice"));
  assert.equal(c.edges.length, 1);
  assert.equal(c.edges[0].kind, "authentication");
  assert.deepEqual(c.edges[0].evidenceIds, ["real-index/fail"]);
  assert.doesNotMatch(JSON.stringify(c.edges), /compromise|success/);
});
test('empty assessment findings fall back only to the same snapshot correlation output',()=>{
 const c=normalizeSnapshot({id:'same-run',runId:'run-b',snapshotType:'session',assessment:{findings:[]},state:{correlation_results:{findings:[{detail:'Correlated observation',status:'correlated',evidence_refs:[ref('same-source')]}]}}});
 assert.equal(c.findings.length,1);assert.equal(c.findings[0].type,'correlated');assert.deepEqual(c.findings[0].evidenceIds,['real-index/same-source']);assert.equal(c.runId,'run-b');
});
test('large normalization retains all source references and process names despite generic rule descriptions',()=>{
 const events=Array.from({length:1205},(_,i)=>({...event(String(i)),rule:{description:'Generic detection'}}));
 const c=normalizeSnapshot({id:'large',snapshotType:'artifact',events,coverage:{totalRaw:1205,complete:true},assessment:{processes:Array.from({length:205},(_,i)=>({evidence_ref:ref(String(1000+i)),image:'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',host:'WIN',time:'2026-11-24T09:00:00+07:00'}))}});
 assert.equal(c.evidence.length,1205);assert.ok(c.nodes.length>120);assert.equal(c.nodes.find(n=>n.id==='real-index/1204').label,'powershell.exe');assert.equal(c.metadata.coverage.totalRaw,1205);
});
const cacheJs=ts.transpileModule(fs.readFileSync(new URL('../src/live/queryCache.ts',import.meta.url),'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const {readQueryCache,writeQueryCache}=await import('data:text/javascript;base64,'+Buffer.from(cacheJs).toString('base64'));
test('browser session query restoration preserves identity and clears stale data on quota failure',()=>{
 const original=globalThis.sessionStorage,values=new Map();
 globalThis.sessionStorage={getItem:k=>values.get(k)||null,setItem:(k,v)=>values.set(k,v),removeItem:k=>values.delete(k)};
 try {assert.equal(writeQueryCache({id:'retrieval-b',events:[event('b')]}),true);assert.equal(readQueryCache().id,'retrieval-b');globalThis.sessionStorage.setItem=()=>{throw new Error('quota')};assert.equal(writeQueryCache({id:'retrieval-c'}),false);assert.equal(readQueryCache(),undefined);} finally {globalThis.sessionStorage=original;}
});


test("source attribution survives unloaded raw records and retains sensor datasets", () => {
 const sources = {
  "real-index/z": {event:{dataset:"zeek.conn",module:"zeek"}},
  "real-index/s": {event:{dataset:"suricata.flow",module:"suricata"}},
  "real-index/f": {location:"syslog-receiver",format:"filterlog"},
  "real-index/w": {event:{dataset:"windows.windows_eventchannel"},provider:"Microsoft-Windows-Sysmon"},
 };
 const c=normalizeSnapshot({id:"saved",snapshotType:"artifact",events:[],evidenceSources:sources,assessment:{connections:Object.keys(sources).map(key=>({evidence_ref:ref(key.split("/")[1]),src_ip:"192.0.2.1",destination_ip:"192.0.2.2"}))}});
 assert.deepEqual(new Set(c.evidence.map(e=>e.source)),new Set(["Zeek / zeek.conn","Suricata / suricata.flow","Firewall / filterlog","Windows / Sysmon"]));
 assert.ok(c.edges.some(e=>e.relation.includes("Zeek / zeek.conn")));
 assert.equal(c.evidence.every(e=>!e.raw),true);
});

test("undecoded firewall prefix is recognized, incidental filterlog text is not",()=>{
 const firewall={...event("fw"),event:{},location:"syslog-receiver",full_log:"Nov 22 13:26:33 filterlog[12]: 57,,,100000,em0,match,block,in,4"};
 const incidental={...event("http","zeek.http"),full_log:'{"uri":"/filterlog/test"}'};
 const c=normalizeSnapshot({id:"x",snapshotType:"retrieval",events:[firewall,incidental]});
 assert.equal(c.evidence.find(e=>e.id.endsWith("/fw")).source,"Firewall / filterlog");
 assert.equal(c.evidence.find(e=>e.id.endsWith("/http")).source,"Zeek / zeek.http");
});

test("new assessment provenance works without raw and old unknown sources stay explicit",()=>{
 const c=normalizeSnapshot({id:"s",snapshotType:"session",assessment:{connections:[{evidence_ref:ref("new"),source:{event:{dataset:"suricata.flow"}}},{evidence_ref:ref("legacy")} ]}});
 assert.equal(c.evidence.find(e=>e.id.endsWith("/new")).source,"Suricata / suricata.flow");
 assert.equal(c.evidence.find(e=>e.id.endsWith("/legacy")).source,"Network · source not recorded");
});
