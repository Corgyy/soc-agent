import { useState } from "react";
import { Play } from "lucide-react";
import { startInvestigation } from "../data/live";
export function StartPanel({
  onStarted,
  initial = "",
  caseId,
  window,
}: {
  onStarted: (id: string, run: string) => void;
  initial?: string;
  caseId?: string;
  window?: {start: string; end: string} | null;
}) {
  function local(iso?: string) {
    if (!iso) return "";
    const date = new Date(iso);
    if (!Number.isFinite(date.getTime())) return "";
    return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 23);
  }
  const [ioc, setIoc] = useState(initial),
    [start, setStart] = useState(local(window?.start)),
    [end, setEnd] = useState(local(window?.end)),
    [objective, setObjective] = useState(""),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  return (
    <section className="panel start-panel">
      <div className="section-heading">
        <h3>{caseId ? "Continue this investigation" : "Start a live investigation"}</h3>
        <span className="badge">Existing LangGraph agent</span>
      </div>
      <p className="muted">
        Investigate an IOC or hunt within an event time range.
        Timezone: {Intl.DateTimeFormat().resolvedOptions().timeZone}. The existing Agent saves queries and evidence to the Case Store.
      </p>
      <div className="toolbar">
        <input
          aria-label="Investigation IOC"
          placeholder="IP, host, domain or IOC"
          value={ioc}
          onChange={(e) => setIoc(e.target.value)}
        />
        <input
          aria-label="Investigation start"
          type="datetime-local"
          step="0.001"
          value={start}
          onChange={(e) => setStart(e.target.value)}
        />
        <input aria-label="Investigation end" type="datetime-local" step="0.001" value={end} onChange={e => setEnd(e.target.value)} />
        <input aria-label="Investigation objective" placeholder="Investigation objective / follow-up question" value={objective} onChange={e => setObjective(e.target.value)} />
        <button
          className="primary"
          disabled={busy || !start || !end}
          onClick={async () => {
            setBusy(true);
            setError("");
            try {
              if (!Number.isFinite(Date.parse(start)) || !Number.isFinite(Date.parse(end))) throw new Error("Enter valid start and end dates");
              if (new Date(end) <= new Date(start)) throw new Error("End must be after start");
              const result = await startInvestigation({
                ioc,
                caseId,
                objective,
                start: new Date(start).toISOString(),
                end: new Date(end).toISOString(),
              });
              onStarted(result.id, result.runId);
            } catch (e) {
              setError((e as Error).message);
            } finally {
              setBusy(false);
            }
          }}
        >
          <Play size={15} />
          {busy ? "Starting…" : "Start investigation"}
        </button>
      </div>
      {error && <p role="alert" className="inline-error">{error}</p>}
    </section>
  );
}

