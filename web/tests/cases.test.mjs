import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import ts from "typescript";

const source = fs.readFileSync(
  new URL("../src/data/cases.ts", import.meta.url),
  "utf8",
);
const js = ts.transpileModule(source, {
  compilerOptions: {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
  },
}).outputText;
const cases = await import(
  "data:text/javascript;base64," + Buffer.from(js).toString("base64")
);

test("mapCaseSummary keeps analyst and run status separate", () => {
  const summary = cases.mapCaseSummary({
    id: "abc",
    title: "case_one",
    analystStatus: "investigating",
    runStatus: "COMPLETED",
    queryCount: 2,
    findingCount: 7,
    window: { start: "2026-11-13T08:00:00Z", end: "2026-11-13T09:00:00Z" },
  });

  assert.equal(summary.analystStatus, "investigating");
  assert.equal(summary.runStatus, "COMPLETED");
  assert.equal(summary.queryCount, 2);
  assert.equal(summary.findingCount, 7);
  assert.deepEqual(summary.window, {
    start: "2026-11-13T08:00:00Z",
    end: "2026-11-13T09:00:00Z",
  });
});

test("mapCaseAnswer normalizes missing arrays", () => {
  const answer = cases.mapCaseAnswer({ answerable: true, answer: "ok" });

  assert.deepEqual(answer.citations, []);
  assert.deepEqual(answer.missing, []);
  assert.equal(answer.mode, "search");
  assert.equal(answer.suggestedQuery, null);
});

test("citationLabel prefers label and falls back to ref", () => {
  assert.equal(cases.citationLabel({ ref: "alerts/1", label: "whoami" }), "whoami");
  assert.equal(cases.citationLabel({ ref: "alerts/1" }), "alerts/1");
});

test("defaultTimeRange returns null without a window", () => {
  assert.equal(cases.defaultTimeRange(null), null);
  assert.equal(cases.defaultTimeRange({}), null);
  assert.deepEqual(
    cases.defaultTimeRange({ start: "a", end: "b" }),
    { start: "a", end: "b" },
  );
});
