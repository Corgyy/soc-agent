import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import ts from "typescript";
async function moduleFrom(path) {
  let source = fs.readFileSync(new URL(path, import.meta.url), "utf8");
  source = source.replace(
    'import fixtures from "./fixtures.json";',
    `const fixtures=${fs.readFileSync(new URL("../src/data/fixtures.json", import.meta.url), "utf8")};`,
  );
  const js = ts.transpileModule(source, {
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ESNext,
    },
  }).outputText;
  return import(
    "data:text/javascript;base64," + Buffer.from(js).toString("base64")
  );
}
const { cases, demoAdapter, networkGraph } = await moduleFrom(
  "../src/data/demo.ts",
);
const { reportSnapshot } = await moduleFrom("../src/data/report.ts");
test("cases retain distinct evidence and all graph references resolve", () => {
  const ids = new Set();
  for (const c of cases) {
    for (const e of c.evidence) {
      assert.ok(!ids.has(e.id));
      ids.add(e.id);
      assert.ok(Number.isFinite(Date.parse(e.timestamp)));
    }
    for (const entity of [...c.nodes, ...c.edges])
      for (const id of entity.evidenceIds)
        assert.ok(c.evidence.some((e) => e.id === id));
  }
  assert.equal(cases[2].evidence.length, 1);
  assert.equal(cases[2].nodes.length, 1);
});
test("query does not default to SSH or cross datasets; honors time windows", async () => {
  for (const [caseId, question] of [
    ["CASE-024", "SSH"],
    ["CASE-023", "nmap scan"],
    ["CASE-022", "nginx web"],
  ])
    assert.equal(
      (await demoAdapter.runQuery({ caseId, question, start: "", end: "" })).id,
      caseId,
    );
  assert.equal(
    await demoAdapter.runQuery({
      caseId: "CASE-022",
      question: "SSH",
      start: "",
      end: "",
    }),
    undefined,
  );
  assert.equal(
    await demoAdapter.runQuery({
      caseId: "CASE-024",
      question: "bananas",
      start: "",
      end: "",
    }),
    undefined,
  );
  assert.equal(
    await demoAdapter.runQuery({
      caseId: "CASE-024",
      question: "SSH",
      start: "2030-01-01T00:00:00Z",
      end: "",
    }),
    undefined,
  );
  assert.equal(await demoAdapter.getCase("missing"), undefined);
});
test("topology is unverified; passive Zeek is not a packet hop", () => {
  for (const c of cases) {
    const g = networkGraph(c);
    assert.ok(g.edges.every((e) => e.status === "unknown"));
    assert.ok(
      g.edges
        .filter((e) => e.target === "zeek")
        .every((e) => e.kind === "passive"),
    );
    assert.ok(
      !g.edges.some((e) => e.source === "zeek" && e.kind === "topology"),
    );
  }
});
test("export reflects only current case/run/review snapshot", () => {
  const ssh = reportSnapshot(cases[0], "SSH note", true),
    web = reportSnapshot(cases[2], "Web note", false);
  assert.match(ssh, /SSH note/);
  assert.match(ssh, /Locally reviewed/);
  assert.match(web, /W01/);
  assert.match(web, /Pending/);
  assert.doesNotMatch(web, /E01|SSH note|DEMO-LNX/);
  assert.match(web, /DEMO/);
});
