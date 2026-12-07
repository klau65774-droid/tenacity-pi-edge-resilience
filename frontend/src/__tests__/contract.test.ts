import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  validateInspectResponse,
  validateLabSimulateResponse,
  validateMetaResponse,
  validatePresetListResponse,
  validateSecurityAuditResponse,
} from "../api/responseChecks";

interface JsonSchema {
  $ref?: string;
  type?: string;
  properties?: Record<string, JsonSchema>;
  anyOf?: JsonSchema[];
  enum?: unknown[];
  items?: JsonSchema;
  default?: unknown;
  minimum?: number;
}

const openapiPath = resolve(process.cwd(), "../backend/docs/openapi.json");
const spec = JSON.parse(readFileSync(openapiPath, "utf-8")) as {
  openapi: string;
  info: { title: string; version: string };
  paths: Record<string, Record<string, unknown>>;
  components?: { schemas?: Record<string, JsonSchema> };
};

function sampleFor(schema: JsonSchema): unknown {
  if (schema.$ref) return schemaSample(schema.$ref.split("/").at(-1) ?? "");
  if ("default" in schema) return schema.default;
  if (schema.enum?.length) return schema.enum[0];
  if (schema.anyOf?.length) return sampleFor(schema.anyOf[0]);
  if (schema.properties) {
    return Object.fromEntries(Object.entries(schema.properties).map(([key, field]) => [key, sampleFor(field)]));
  }
  if (schema.items) return [sampleFor(schema.items)];

  switch (schema.type) {
    case "integer":
    case "number":
      return schema.minimum ?? 0;
    case "boolean":
      return false;
    case "null":
      return null;
    case "string":
      return "sample";
    default:
      throw new Error("Unsupported schema in response fixture");
  }
}

function schemaSample(name: string): unknown {
  const schema = spec.components?.schemas?.[name];
  if (!schema) throw new Error(`Missing schema ${name}`);
  return sampleFor(schema);
}

describe("Locked Backend OpenAPI Contract", () => {
  it("pins OpenAPI 3.1 metadata for tenacity-pi-edge-resilience", () => {
    expect(spec.openapi.startsWith("3.1")).toBe(true);
    expect(spec.info.title).toBe("tenacity-pi-edge-resilience");
  });

  it("exposes all 8 locked REST routes with expected HTTP methods", () => {
    const routes = Object.keys(spec.paths).sort();
    expect(routes).toEqual([
      "/api/v1/benchmarks",
      "/api/v1/inspect/custom",
      "/api/v1/inspect/preset",
      "/api/v1/lab/simulate",
      "/api/v1/meta",
      "/api/v1/presets",
      "/api/v1/security/audit",
      "/health",
    ]);
    expect(spec.paths["/health"]).toHaveProperty("get");
    expect(spec.paths["/api/v1/meta"]).toHaveProperty("get");
    expect(spec.paths["/api/v1/presets"]).toHaveProperty("get");
    expect(spec.paths["/api/v1/inspect/preset"]).toHaveProperty("post");
    expect(spec.paths["/api/v1/inspect/custom"]).toHaveProperty("post");
    expect(spec.paths["/api/v1/lab/simulate"]).toHaveProperty("post");
    expect(spec.paths["/api/v1/security/audit"]).toHaveProperty("post");
    expect(spec.paths["/api/v1/benchmarks"]).toHaveProperty("get");
  });

  it("declares core response DTO schemas consumed by the Apple HIG console", () => {
    const schemas = spec.components?.schemas ?? {};
    for (const name of [
      "HealthResponse",
      "MetaResponse",
      "PresetListResponse",
      "InspectResponse",
      "LabSimulateResponse",
      "SecurityAuditResponse",
      "BenchmarksResponse",
    ]) {
      expect(schemas).toHaveProperty(name);
    }
  });

  it.each([
    ["MetaResponse", validateMetaResponse],
    ["PresetListResponse", validatePresetListResponse],
    ["InspectResponse", validateInspectResponse],
    ["LabSimulateResponse", validateLabSimulateResponse],
    ["SecurityAuditResponse", validateSecurityAuditResponse],
  ] as const)("accepts the nested %s wire shape", (name, validate) => {
    const sample = schemaSample(name);
    expect(validate(sample)).toBe(sample);
  });

  it("rejects malformed nested metadata and preset policy", () => {
    const meta = validateMetaResponse(schemaSample("MetaResponse"));
    expect(() => validateMetaResponse({ ...meta, defaults: { ...meta.defaults, max_ai_ram_mb: "2560" } })).toThrow();

    const list = validatePresetListResponse(schemaSample("PresetListResponse"));
    expect(() => validatePresetListResponse({ presets: [{ ...list.presets[0], calls: [null] }] })).toThrow();
    expect(() => validatePresetListResponse({ presets: [{ ...list.presets[0], policy: null }] })).toThrow();
  });

  it("rejects numeric and string mismatches inside an inspection trace", () => {
    const result = validateInspectResponse(schemaSample("InspectResponse"));
    expect(() => validateInspectResponse({
      ...result,
      guard: { ...result.guard, trace: [{ ...result.guard.trace[0], outcome: {} }] },
    })).toThrow();
    expect(() => validateInspectResponse({
      ...result,
      comparison: { ...result.comparison, attempt_reduction_pct: Number.POSITIVE_INFINITY },
    })).toThrow();
  });

  it("rejects malformed lab WAL values and timeline rows", () => {
    const result = validateLabSimulateResponse(schemaSample("LabSimulateResponse"));
    expect(() => validateLabSimulateResponse({
      ...result,
      storm: { ...result.storm, timeline: [{ ...result.storm.timeline[0], temp_c: "75" }] },
    })).toThrow();
    expect(() => validateLabSimulateResponse({
      ...result,
      wal_outbox: { ...result.wal_outbox, guard: null },
    })).toThrow();
  });

  it("rejects truthy string gate flags and invalid redaction rows", () => {
    const result = validateSecurityAuditResponse(schemaSample("SecurityAuditResponse"));
    expect(() => validateSecurityAuditResponse({
      ...result,
      payload_gate: { ...result.payload_gate, accepted: "false" },
    })).toThrow();
    expect(() => validateSecurityAuditResponse({
      ...result,
      redaction: { ...result.redaction, spans: [null] },
    })).toThrow();
  });
});
