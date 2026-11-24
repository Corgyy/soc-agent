import { useState } from "react";
import { request } from "../data/live";
import { normalizeSnapshot, type Json } from "../data/normalize";
import type { Evidence } from "../data/types";
export function ArtifactRaw({
  id,
  select,
}: {
  id: string;
  select: (e: Evidence) => void;
}) {
  const [search, setSearch] = useState(""),
    [result, setResult] = useState<Json>(),
    [offset, setOffset] = useState(0),
    [error, setError] = useState("");
  async function load(next = 0) {
    try {
      setResult(
        await request(
          `web/artifacts/${encodeURIComponent(id)}/events?limit=250&offset=${next}&search=${encodeURIComponent(search)}`,
        ),
      );
      setOffset(next);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }
  return (
    <>
      <h3>Saved raw events · full source search</h3>
      <div className="toolbar">
        <input
          aria-label="Search all artifact raw events"
          placeholder="Search all raw records, including unloaded events"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <button onClick={() => load()}>Search raw source</button>
        <a href={`/api/web/artifacts/${id}/export`}>
          Export all raw events · JSONL
        </a>
        <a href={`/api/web/artifacts/${id}/export?original=1`}>
          Download original report
        </a>
      </div>
      <p role="status">{error}</p>
      {result && (
        <>
          <p>
            {result.totalMatching} matching raw events · displaying {offset + 1}
            –{offset + result.events.length}
          </p>
          <div className="table-scroll">
            <table>
              <tbody>
                {result.events.map((raw: Json, i: number) => {
                  const e = normalizeSnapshot({
                    id,
                    snapshotType: "artifact",
                    events: [raw],
                  }).evidence[0];
                  return (
                    <tr key={offset + i}>
                      <td>
                        {e?.timestamp || raw.timestamp || "No event timestamp"}
                      </td>
                      <td>{e?.source || "Saved raw record"}</td>
                      <td>
                        {e && (
                          <button onClick={() => select(e)}>
                            {e.title.slice(0, 100)}
                          </button>
                        )}
                        <details>
                          <summary>
                            Saved row {offset + i + 1} · raw JSON
                          </summary>
                          <pre className="raw-data">
                            {JSON.stringify(raw, null, 2)}
                          </pre>
                        </details>
                      </td>
                      <td className="doc-ref">
                        {e?.reference || "Source ID absent; file ordinal only"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="toolbar">
            <button
              disabled={!offset}
              onClick={() => load(Math.max(0, offset - 250))}
            >
              Previous raw batch
            </button>
            <button
              disabled={result.nextOffset === null}
              onClick={() => load(result.nextOffset)}
            >
              Next raw batch
            </button>
          </div>
        </>
      )}
    </>
  );
}
