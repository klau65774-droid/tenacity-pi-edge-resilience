import type {
  BenchmarksResponse,
  CustomInspectRequest,
  InspectResponse,
  LabSimulateRequest,
  LabSimulateResponse,
  MetaResponse,
  PresetListResponse,
  SecurityAuditRequest,
  SecurityAuditResponse,
} from "../types/api";
import {
  validateBenchmarksResponse,
  validateInspectResponse,
  validateLabSimulateResponse,
  validateMetaResponse,
  validatePresetListResponse,
  validateSecurityAuditResponse,
} from "./responseChecks";

export class ApiClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApiClientError";
  }
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException
    ? err.name === "AbortError"
    : err instanceof Error && err.name === "AbortError";
}

async function requestJson<T>(
  url: string,
  options: RequestInit,
  validator: (payload: unknown) => T,
): Promise<T> {
  const res = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers ?? {}),
    },
  });

  const text = await res.text();
  if (options.signal?.aborted) {
    throw new DOMException("Request aborted", "AbortError");
  }

  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${res.statusText || "Request failed"}`);
    }
    throw new Error(`Invalid JSON returned by ${url}`);
  }

  if (!res.ok) {
    const error =
      parsed && typeof parsed === "object" && "error" in parsed
        ? parsed.error
        : undefined;
    const message = error && typeof error === "object" && "message" in error ? error.message : undefined;
    throw new ApiClientError(typeof message === "string" && message ? message : `HTTP ${res.status} from ${url}`);
  }

  return validator(parsed);
}

export function fetchMeta(signal?: AbortSignal): Promise<MetaResponse> {
  return requestJson("/api/v1/meta", { method: "GET", signal }, validateMetaResponse);
}

export function fetchPresets(signal?: AbortSignal): Promise<PresetListResponse> {
  return requestJson("/api/v1/presets", { method: "GET", signal }, validatePresetListResponse);
}

export function inspectPreset(presetId: string, signal?: AbortSignal): Promise<InspectResponse> {
  return requestJson(
    "/api/v1/inspect/preset",
    { method: "POST", body: JSON.stringify({ preset_id: presetId }), signal },
    validateInspectResponse,
  );
}

export function inspectCustom(payload: CustomInspectRequest, signal?: AbortSignal): Promise<InspectResponse> {
  return requestJson(
    "/api/v1/inspect/custom",
    { method: "POST", body: JSON.stringify(payload), signal },
    validateInspectResponse,
  );
}

export function simulateLab(payload: LabSimulateRequest, signal?: AbortSignal): Promise<LabSimulateResponse> {
  return requestJson(
    "/api/v1/lab/simulate",
    { method: "POST", body: JSON.stringify(payload), signal },
    validateLabSimulateResponse,
  );
}

export function runSecurityAudit(payload: SecurityAuditRequest, signal?: AbortSignal): Promise<SecurityAuditResponse> {
  return requestJson(
    "/api/v1/security/audit",
    { method: "POST", body: JSON.stringify(payload), signal },
    validateSecurityAuditResponse,
  );
}

export function fetchBenchmarks(signal?: AbortSignal): Promise<BenchmarksResponse> {
  return requestJson("/api/v1/benchmarks", { method: "GET", cache: "no-store", signal }, validateBenchmarksResponse);
}
