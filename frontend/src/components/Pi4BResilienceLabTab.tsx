import { Database, Flame, Play, Zap } from "lucide-react";
import { useEffect, useState } from "react";
import { simulateLab } from "../api/client";
import { useLatestRequest } from "../hooks/useLatestRequest";
import type { LabSimulateResponse } from "../types/api";
import { clampPct, formatPct, statusTone } from "../utils/resilienceUi";
import { AnimatedNumber } from "./AnimatedNumber";
import { StatusBadge } from "./StatusBadge";

interface Pi4BResilienceLabTabProps {
  active: boolean;
}

export function Pi4BResilienceLabTab({ active }: Pi4BResilienceLabTabProps) {
  const [workloadCalls, setWorkloadCalls] = useState("24");
  const [outageLen, setOutageLen] = useState("8");
  const [maxRamMb, setMaxRamMb] = useState("2560");
  const [ambientTempC, setAmbientTempC] = useState("66");
  const [batchTransitions, setBatchTransitions] = useState("120");
  const [crashRate, setCrashRate] = useState("0.20");
  const [result, setResult] = useState<LabSimulateResponse | null>(null);
  const { run, loading, error } = useLatestRequest(active);

  const runSimulation = () => {
    void run(
      (signal) =>
        simulateLab(
          {
            storm: {
              workload_calls: Number(workloadCalls),
              outage_burst_len: Number(outageLen),
              max_ai_ram_mb: Number(maxRamMb),
              ambient_temp_c: Number(ambientTempC),
              breaker_threshold: 3,
              retry_budget_ratio: 0.2,
              seed: 42,
            },
            wal_outbox: {
              batch_transitions: Number(batchTransitions),
              crash_rate: Number(crashRate),
              rounds: 3,
              wal_batch_size: 10,
              seed: 77,
            },
          },
          signal,
        ),
      (data) => setResult(data),
      "Lab simulation failed",
    );
  };

  useEffect(() => {
    if (!active || result !== null) return;
    runSimulation();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  const storm = result?.storm;
  const wal = result?.wal_outbox;

  return (
    <div className="tabpanel-inner">
      <div className="view-header">
        <div className="view-header-copy">
          <div className="view-title-row">
            <h2 className="view-title">Pi 4B Resilience & WAL Lab</h2>
            <span className="view-source-ref">2-Axis Stress Harness</span>
          </div>
          <p className="view-subtitle">
            Simulate sustained CSI/MQTT outages under 4 GB memory pressure alongside interleaved SQLite WAL (synchronous=FULL) power-loss outbox recovery.
          </p>
        </div>
        <button type="submit" form="lab-controls" className="btn btn-primary" disabled={loading}>
          <Play size={14} aria-hidden="true" />
          <span>{loading ? "Simulating..." : "Run Simulation"}</span>
        </button>
      </div>

      {error && (
        <div className="inline-banner" role="alert">
          <span>{error}</span>
        </div>
      )}

      <form
        id="lab-controls"
        className="card"
        aria-label="Simulation controls"
        onSubmit={(event) => {
          event.preventDefault();
          runSimulation();
        }}
      >
        <div className="form-grid">
          <div className="field">
            <label htmlFor="lab-calls">Workload Calls (8-64)</label>
            <input id="lab-calls" className="input" type="number" required min={8} max={64} value={workloadCalls} onChange={(e) => setWorkloadCalls(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-outage">Outage Burst Length (0-32)</label>
            <input id="lab-outage" className="input" type="number" required min={0} max={32} value={outageLen} onChange={(e) => setOutageLen(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-ram">Max AI RAM Cap (MB)</label>
            <input id="lab-ram" className="input" type="number" required min={512} max={3072} value={maxRamMb} onChange={(e) => setMaxRamMb(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-temp">Ambient SoC Temp (°C)</label>
            <input id="lab-temp" className="input" type="number" required min={40} max={85} step="any" value={ambientTempC} onChange={(e) => setAmbientTempC(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-wal-n">WAL Batch Events / Round</label>
            <input id="lab-wal-n" className="input" type="number" required min={20} max={300} value={batchTransitions} onChange={(e) => setBatchTransitions(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-crash">Crash Rate (0.00-0.50)</label>
            <input id="lab-crash" className="input" type="number" required step="any" min={0} max={0.5} value={crashRate} onChange={(e) => setCrashRate(e.target.value)} />
          </div>
        </div>
      </form>

      {storm && wal && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">Retry Storm Cut</span>
                <Zap size={15} color="var(--ok)" aria-hidden="true" />
              </div>
              <div className={`kpi-value ${storm.attempt_reduction_pct >= 0 ? "ok" : "danger"}`}>
                <AnimatedNumber value={-storm.attempt_reduction_pct} decimals={1} />%
              </div>
              <div className="kpi-foot">
                {storm.upstream_total_attempts} → {storm.guard_total_attempts} attempts
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">4 GB OOM Breaches</span>
                <Flame size={15} color="var(--accent)" aria-hidden="true" />
              </div>
              <div className={`kpi-value ${storm.guard_oom_breaches === 0 ? "info" : "danger"}`}>
                <AnimatedNumber value={storm.upstream_oom_breaches} decimals={0} /> → {storm.guard_oom_breaches}
              </div>
              <div className="kpi-foot">
                {storm.guard_fallback_calls} fallback · {storm.guard_peak_ram_mb} MB peak
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">WAL Crash Recovery</span>
                <Database size={15} color="var(--ok)" aria-hidden="true" />
              </div>
              <div className={`kpi-value ${wal.guard.lost_events === 0 ? "ok" : "danger"}`}>
                <AnimatedNumber value={wal.guard.recovery_rate_pct} decimals={1} />%
              </div>
              <div className="kpi-foot">
                Reference {formatPct(wal.upstream.recovery_rate_pct)} · {wal.clean_parity_ok ? "Parity OK" : "Drift"}
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">SD Commits</span>
                <StatusBadge label={wal.clean_parity_ok ? "PARITY OK" : "DRIFT"} tone={wal.clean_parity_ok ? "ok" : "danger"} />
              </div>
              <div className={`kpi-value ${wal.commit_reduction_pct >= 0 ? "ok" : "danger"}`}>
                <AnimatedNumber value={-wal.commit_reduction_pct} decimals={1} />%
              </div>
              <div className="kpi-foot">
                {wal.upstream.commits_per_round} → {wal.guard.commits_per_round} commits/rd
              </div>
            </div>
          </div>

          <div className="diff-grid">
            <section className="card" aria-label="Axis 1 retry storm and 4 GB fallback comparison">
              <div className="card-header">
                <h3 className="card-title">Axis 1 · Retry Storm & 4 GB Fallback</h3>
              </div>
              <div className="compare-bars">
                <div className="compare-row">
                  <div className="compare-row-head">
                    <span className="compare-row-label">Unmodified jd/tenacity Attempts</span>
                    <span className="compare-row-stat">{storm.upstream_total_attempts} ({storm.upstream_amplification.toFixed(2)}x)</span>
                  </div>
                  <div className="meter-track">
                    <div className="meter-fill coral" style={{ width: "100%" }} />
                  </div>
                  <span className="compare-row-sub">Peak RAM {storm.upstream_peak_ram_mb} MB · {storm.upstream_oom_breaches} OOM breaches</span>
                </div>

                <div className="compare-row">
                  <div className="compare-row-head">
                    <span className="compare-row-label">Pi Resilience Guard Attempts</span>
                    <span className="compare-row-stat">{storm.guard_total_attempts} ({storm.guard_amplification.toFixed(2)}x)</span>
                  </div>
                  <div className="meter-track">
                    <div
                      className="meter-fill ok"
                      style={{ width: `${clampPct(storm.guard_total_attempts, Math.max(1, storm.upstream_total_attempts))}%` }}
                    />
                  </div>
                  <span className="compare-row-sub">
                    Peak RAM {storm.guard_peak_ram_mb} MB · {storm.guard_breaker_trips} breaker trip · {storm.guard_outbox_persisted} WAL outbox
                  </span>
                </div>
              </div>
            </section>

            <section className="card" aria-label="Axis 2 SQLite WAL outbox durability">
              <div className="card-header">
                <h3 className="card-title">Axis 2 · SQLite WAL Write Load</h3>
                <span className="card-subtitle">{(-wal.commit_reduction_pct).toFixed(1)}% commits</span>
              </div>
              <div className="compare-bars">
                <div className="compare-row">
                  <div className="compare-row-head">
                    <span className="compare-row-label">Single-Commit Reference</span>
                    <span className="compare-row-stat">{wal.upstream.commits_per_round} commits/round</span>
                  </div>
                  <div className="meter-track">
                    <div className="meter-fill coral" style={{ width: "100%" }} />
                  </div>
                  <span className="compare-row-sub">{wal.upstream.lost_events} lost · {formatPct(wal.crash_rate * 100)} cut probability</span>
                </div>

                <div className="compare-row">
                  <div className="compare-row-head">
                    <span className="compare-row-label">Batched SQLite WAL (FULL)</span>
                    <span className="compare-row-stat">{wal.guard.commits_per_round} commits/round</span>
                  </div>
                  <div className="meter-track">
                    <div
                      className="meter-fill ok"
                      style={{ width: `${clampPct(wal.guard.commits_per_round, Math.max(1, wal.upstream.commits_per_round))}%` }}
                    />
                  </div>
                  <span className="compare-row-sub">
                    {wal.guard.persisted_events} persisted · {wal.guard.lost_events} lost · SHA-256 {wal.clean_parity_fingerprint.slice(0, 12)}
                  </span>
                </div>
              </div>
            </section>
          </div>

          <section className="card" aria-label="Call burst timeline">
            <div className="card-header">
              <h3 className="card-title">Paired Burst Timeline ({storm.timeline.length} Calls)</h3>
              <span className="card-subtitle">Live unmodified tenacity vs hardened breaker trace</span>
            </div>
            <div className="table-wrapper" role="region" aria-label="Paired burst timeline" tabIndex={0}>
              <table className="data-table compact">
                <thead>
                  <tr>
                    <th>Call</th>
                    <th>Upstream</th>
                    <th>Guard</th>
                    <th>Breaker</th>
                    <th>RAM</th>
                    <th>Temp</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {storm.timeline.slice(0, 12).map((row) => (
                    <tr key={`tl-${row.index}-${row.call_id}`}>
                      <td className="mono cell-nowrap">{row.call_id}</td>
                      <td className="cell-nowrap">{row.upstream_attempts}x</td>
                      <td className="cell-nowrap">{row.guard_attempts}x</td>
                      <td className="cell-nowrap">
                        <StatusBadge label={row.breaker_state} tone={statusTone(row.breaker_state)} />
                      </td>
                      <td className="cell-nowrap">{row.ram_mb} MB</td>
                      <td className="cell-nowrap">{row.temp_c.toFixed(1)}°C</td>
                      <td className="mono">{row.guard_outcome}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
