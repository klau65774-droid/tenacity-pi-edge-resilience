export type BadgeTone = "ok" | "danger" | "warn" | "info" | "neutral";

export function statusTone(status: string): BadgeTone {
  const s = status.toUpperCase();
  if (s === "PASSED" || s === "SUCCEEDED" || s === "CLOSED" || s === "READ_ONLY_NEW") {
    return "ok";
  }
  if (s === "VULNERABLE" || s === "FAILED" || s === "EXHAUSTED_DROPPED" || s === "TAMPERED" || s.endsWith("_CONFLICT")) {
    return "danger";
  }
  if (
    s === "SHED" ||
    s === "DEGRADED" ||
    s === "OPEN" ||
    s === "HALF_OPEN" ||
    s === "STALE" ||
    s === "FALLBACK_SUCCEEDED" ||
    s.includes("OUTBOX") ||
    s.includes("DEAD_LETTER")
  ) {
    return "warn";
  }
  if (s === "BLOCKED" || s.includes("QUARANTINED") || s.includes("DUPLICATE") || s.includes("RECORDED")) {
    return "info";
  }
  return "neutral";
}

export function thermalClass(tempC: number, warnC = 75, criticalC = 80): string {
  if (tempC >= criticalC) return "thermal-critical";
  if (tempC >= warnC) return "thermal-warn";
  return "thermal-normal";
}

export function clampPct(value: number, max = 100): number {
  if (!Number.isFinite(value) || max <= 0) return 0;
  return Math.max(0, Math.min(100, (value / max) * 100));
}

export function formatMs(value: number): string {
  if (!Number.isFinite(value)) return "0.00 ms";
  return `${value.toFixed(2)} ms`;
}

export function formatPct(value: number, digits = 1): string {
  if (!Number.isFinite(value)) return "0.0%";
  return `${value.toFixed(digits)}%`;
}
