export type StatusTone = "ok" | "warn" | "danger" | "neutral";

export function formatUtcTimestamp(value?: string | null, fallback = "Unavailable"): string {
  if (!value) return fallback;
  const normalized = value.replace(/(\.\d{3})\d+/, "$1");
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return value;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())} UTC`;
}

export function formatTimeWindow(
  window?: { start?: string; end?: string } | null,
  fallback = "Event range unavailable"
): string {
  if (!window?.start && !window?.end) return fallback;
  const start = formatUtcTimestamp(window?.start, "?");
  const end = formatUtcTimestamp(window?.end, "?");
  return `${start} → ${end}`;
}

export function statusTone(value?: string | null): StatusTone {
  const normalized = (value || "").trim().toLowerCase();
  if (["completed", "resolved", "closed", "benign"].includes(normalized)) return "ok";
  if (["failed", "error", "malicious", "true_positive"].includes(normalized)) return "danger";
  if (
    ["requires_review", "inconclusive", "running", "in_progress", "investigating", "suspicious"].includes(
      normalized
    )
  ) {
    return "warn";
  }
  return "neutral";
}
