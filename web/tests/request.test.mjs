import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import ts from "typescript";
const source = fs.readFileSync(new URL("../src/data/live.ts", import.meta.url), "utf8");
const js = ts.transpileModule(source, {compilerOptions: {target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext}}).outputText
  .replace(/import \{ normalizeSnapshot \} from "\.\/normalize";/, "const normalizeSnapshot = value => value;");
const live = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));
test("saved Q&A uses the existing model-request wait while ordinary reads stay responsive", async () => {
  const fetchBefore = globalThis.fetch, timeoutBefore = AbortSignal.timeout;
  const waits = [];
  globalThis.fetch = async () => ({ok: true, json: async () => ({answer: "saved"})});
  AbortSignal.timeout = ms => {waits.push(ms); return new AbortController().signal;};
  try {
    await live.request("web/cases/ask", {question: "Compare saved Cases"});
    await live.request("web/cases/actual-id/ask", {question: "Explain saved evidence"}, new AbortController().signal);
    await live.request("web/query/natural", {});
    await live.request("web/cases");
    assert.deepEqual(waits, [110000, 110000, 110000, 45000]);
  } finally {globalThis.fetch = fetchBefore; AbortSignal.timeout = timeoutBefore;}
});
