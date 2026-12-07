import { CheckCircle2, RefreshCw, ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { fetchBenchmarks } from "../api/client";
import { useLatestRequest } from "../hooks/useLatestRequest";
import type { BenchmarksResponse } from "../types/api";
import { StatusBadge } from "./StatusBadge";

interface BenchmarksTabProps {
  active: boolean;
}

export function BenchmarksTab({ active }: BenchmarksTabProps) {
  const [data, setData] = useState<BenchmarksResponse | null>(null);
  const { run, loading, error } = useLatestRequest(active);

  const loadBenchmarks = useCallback(() => {
    setData(null);
    void run(fetchBenchmarks, setData, "Failed to load sealed benchmarks");
  }, [run]);

  useEffect(() => {
    if (active) loadBenchmarks();
    else setData(null);
  }, [active, loadBenchmarks]);

  return (
    <div className="tabpanel-inner">
      <div className="view-header">
        <div className="view-header-copy">
          <div className="view-title-row">
            <h2 className="view-title">3-Tier Sealed Benchmarks</h2>
            <span className="view-source-ref">
              {data?.generated_at ? `Evaluated ${data.generated_at}` : "Provenance Live Check"}
            </span>
          </div>
          <p className="view-subtitle">
            Check the sealed evaluation against the pinned upstream and the tracked benchmark sources.
          </p>
        </div>
        <button type="button" className="btn" disabled={loading} onClick={loadBenchmarks}>
          <RefreshCw size={14} aria-hidden="true" />
          <span>{loading ? "Refreshing..." : "Refresh Provenance"}</span>
        </button>
      </div>

      {error && (
        <div className="inline-banner" role="alert">
          <span>{error}</span>
        </div>
      )}

      {active && !loading && !error && data && <BenchmarkResults data={data} />}
    </div>
  );
}

export function BenchmarkResults({ data }: { data: BenchmarksResponse }) {
  const evaluated = data.verification_status === "evaluated" ? data : null;
  const gates = Object.entries(data.ci_gates);
  const passedGates = gates.filter(([, ok]) => ok).length;
  const passed = evaluated !== null && data.overall_pass && passedGates === gates.length;
  const heroTone = passed ? "ok" : data.verification_status === "stale" ? "warn" : "danger";
  const label = passed ? "OVERALL PASS" : evaluated ? "OVERALL FAIL" : data.verification_status.toUpperCase();
  const t1 = evaluated?.tier1_resilience_conformance;
  const t2 = evaluated?.tier2_pi4b_faults;
  const t3 = evaluated?.tier3_wal_and_redaction;

  return (
    <>
      <div className={`verify-hero ${heroTone}`}>
        <div className="verify-hero-left">
          <div className={`verify-hero-icon ${heroTone}`} aria-hidden="true">
            {passed ? <CheckCircle2 size={22} /> : <ShieldAlert size={22} />}
          </div>
          <div>
            <h3 className="verify-hero-title">
              {passed ? "All Sealed CI Gates Verified" : evaluated ? "Sealed Benchmark Gates Failed" : `Provenance ${label}`}
            </h3>
            <p className="verify-hero-meta">
              {t1 && t3
                ? `${passedGates}/${gates.length} gates · ${t1.unexpected_errors} unexpected errors · ${t3.dos_checks_blocked}/${t3.dos_checks_total} DoS blocked · ${data.provenance.sealed_dataset_count} external files`
                : `${data.drifted_files.length} drifted files${data.provenance.reason ? ` · ${data.provenance.reason}` : ""}`}
            </p>
          </div>
        </div>
        <StatusBadge label={label} tone={heroTone} />
      </div>

      {t1 && t2 && t3 && (
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Tier 1A · Policy</span>
              <StatusBadge label="Apache-2.0" tone="info" />
            </div>
            <div className={`kpi-value ${t1.guard_supported_pct === 100 ? "ok" : "danger"}`}>{t1.guard_supported_pct.toFixed(1)}%</div>
            <div className="kpi-foot">
              Upstream {t1.upstream_supported_pct.toFixed(1)}% · p95 {t1.guard_p95_ms.toFixed(3)} ms
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Tier 1B · SMD</span>
              <StatusBadge label={`MIT · ${t1.smd_guard_oom_breaches} OOM`} tone={t1.smd_guard_oom_breaches === 0 ? "ok" : "danger"} />
            </div>
            <div className={`kpi-value ${t1.smd_storm_attempt_reduction_pct >= 0 ? "ok" : "danger"}`}>
              {(-t1.smd_storm_attempt_reduction_pct).toFixed(1)}%
            </div>
            <div className="kpi-foot">
              {t1.smd_total_rows_scanned.toLocaleString()} rows · {t1.smd_guard_passed}/{t1.smd_windows_evaluated} pass
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Tier 2 · Faults</span>
              <StatusBadge label={`${t2.cases.length} Cases`} tone="info" />
            </div>
            <div className={`kpi-value ${t2.guard_vuln_count === 0 ? "ok" : "danger"}`}>
              {t2.upstream_vuln_count} → {t2.guard_vuln_count} vulns
            </div>
            <div className="kpi-foot">
              {t2.power_loss_recovery_pct === 100 && t2.thermal_fail_safe_pct === 100 && t2.ram_4gb_zero_oom_pct === 100
                ? "100% power, thermal & 4 GB pass"
                : "Power, thermal or RAM checks failed"}
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Tier 3 · WAL</span>
              <StatusBadge label={`${t3.redaction_benign_fpr_pct.toFixed(1)}% FPR`} tone={t3.redaction_benign_fpr_pct === 0 ? "ok" : "danger"} />
            </div>
            <div className={`kpi-value ${t3.wal_commit_reduction_pct >= 70 ? "ok" : "danger"}`}>{(-t3.wal_commit_reduction_pct).toFixed(1)}%</div>
            <div className="kpi-foot">
              {t3.wal_crash_recovery_pct.toFixed(1)}% WAL · {t3.redaction_secret_recall_pct.toFixed(1)}% recall
            </div>
          </div>
        </div>
      )}

      <section className="card" aria-label="Backend CI Gates">
        <div className="card-header">
          <h3 className="card-title">Backend CI Gates ({passedGates}/{gates.length})</h3>
          {evaluated && <span className="card-subtitle mono">commit {data.provenance.upstream_commit?.slice(0, 8)}</span>}
        </div>
        <div className="gate-grid">
          {gates.map(([name, ok]) => (
            <div key={name} className="gate-row">
              <span className="gate-name">{name}</span>
              <StatusBadge
                label={evaluated ? (ok ? "PASS" : "FAIL") : "UNVERIFIED"}
                tone={evaluated ? (ok ? "ok" : "danger") : "neutral"}
              />
            </div>
          ))}
        </div>
      </section>

      <details className="drawer">
        <summary>Raw Provenance & Metrics JSON</summary>
        <div className="drawer-body">
          <pre className="code-block">{JSON.stringify(data, null, 2)}</pre>
        </div>
      </details>
    </>
  );
}
