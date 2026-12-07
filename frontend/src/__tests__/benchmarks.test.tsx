import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { validateBenchmarksResponse } from "../api/responseChecks";
import { BenchmarkResults } from "../components/BenchmarksTab";

function evaluatedFixture() {
  // Use the historical document as a wire fixture. The API determines current-source attestation.
  const raw = JSON.parse(readFileSync(new URL("../../../docs/test_metrics.json", import.meta.url), "utf8"));
  const result = validateBenchmarksResponse({
    ...raw,
    drifted_files: [],
    provenance: { ...raw.provenance, verification_status: "evaluated", drifted_files: [] },
  });
  if (result.verification_status !== "evaluated") throw new Error("Expected an evaluated wire fixture");
  return result;
}

describe("Benchmark provenance presentation", () => {
  it("requires a complete typed attestation before showing a verified verdict", () => {
    const data = evaluatedFixture();
    const html = renderToStaticMarkup(<BenchmarkResults data={data} />);
    expect(html).toContain("All Sealed CI Gates Verified");
    expect(html).toContain("OVERALL PASS");
    expect(html).toContain("Backend CI Gates (10/10)");
  });

  it("represents completed evaluations with failed gates as failures", () => {
    const fixture = evaluatedFixture();
    const data = validateBenchmarksResponse({
      ...fixture,
      overall_pass: false,
      ci_gates: {
        ...fixture.ci_gates,
        tier1_smd_zero_oom_and_storm_cut: false,
        tier2_adversarial_zero_guard_vulns: false,
        tier3_redaction_100pct_recall_0pct_fpr: false,
      },
      tier1_resilience_conformance: { ...fixture.tier1_resilience_conformance, smd_guard_oom_breaches: 1 },
      tier2_pi4b_faults: { ...fixture.tier2_pi4b_faults, thermal_fail_safe_pct: 75, guard_vuln_count: 1 },
      tier3_wal_and_redaction: { ...fixture.tier3_wal_and_redaction, redaction_benign_fpr_pct: 5 },
    });
    const html = renderToStaticMarkup(<BenchmarkResults data={data} />);
    expect(html).toContain('class="verify-hero danger"');
    expect(html).toContain("OVERALL FAIL");
    expect(html).toContain("MIT · 1 OOM");
    expect(html).toContain("Power, thermal or RAM checks failed");
    expect(html).toContain("5.0% FPR");
    expect(html).not.toContain("OVERALL PASS");
  });

  it("renders stale reports without fabricated KPI values or passing gates", () => {
    const fixture = evaluatedFixture();
    const drifted = ["benchmarks/run_sealed_benchmarks.py"];
    const data = validateBenchmarksResponse({
      ...fixture,
      verification_status: "stale",
      overall_pass: false,
      generated_at: "",
      provenance: { verification_status: "stale", drifted_files: drifted, reason: "Source drift detected" },
      drifted_files: drifted,
      ci_gates: Object.fromEntries(Object.keys(fixture.ci_gates).map((key) => [key, false])),
      tier1_resilience_conformance: {},
      tier2_pi4b_faults: {},
      tier3_wal_and_redaction: {},
    });
    const html = renderToStaticMarkup(<BenchmarkResults data={data} />);
    expect(html).toContain("Provenance STALE");
    expect(html).toContain("1 drifted files · Source drift detected");
    expect(html).toContain("Backend CI Gates (0/10)");
    expect(html).toContain("UNVERIFIED");
    expect(html).not.toContain("kpi-grid");
    expect(html).not.toContain("OVERALL PASS");
  });

  it("rejects unknown, non-boolean and contradictory gates", () => {
    const data = evaluatedFixture();
    expect(() => validateBenchmarksResponse({
      ...data,
      ci_gates: { ...data.ci_gates, upstream_provenance_verified: "false" },
    })).toThrow();
    expect(() => validateBenchmarksResponse({
      ...data,
      ci_gates: { ...data.ci_gates, extra_gate: true },
    })).toThrow();
    expect(() => validateBenchmarksResponse({
      ...data,
      ci_gates: { ...data.ci_gates, upstream_provenance_verified: false },
    })).toThrow();
    expect(() => validateBenchmarksResponse({ ...data, verification_status: "stale" })).toThrow();
  });

  it("rejects a malformed nested tier or provenance fields before rendering", () => {
    const data = evaluatedFixture();
    expect(() => validateBenchmarksResponse({ ...data, tier1_resilience_conformance: {} })).toThrow();
    expect(() => validateBenchmarksResponse({
      ...data,
      tier2_pi4b_faults: { ...data.tier2_pi4b_faults, cases: [{ case_id: "sample", guard_safe: "true" }] },
    })).toThrow();
    expect(() => validateBenchmarksResponse({
      ...data,
      tier3_wal_and_redaction: { ...data.tier3_wal_and_redaction, redaction_benign_fpr_pct: -1 },
    })).toThrow();
    expect(() => validateBenchmarksResponse({
      ...data,
      provenance: { ...data.provenance, upstream_commit: { invalid: true } },
    })).toThrow();
  });
});
