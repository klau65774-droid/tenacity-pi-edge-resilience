import { Activity, Cpu, Play, ShieldAlert, ShieldCheck, Thermometer } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { inspectCustom, inspectPreset } from "../api/client";
import { useLatestRequest } from "../hooks/useLatestRequest";
import type { InspectResponse, PresetSummary } from "../types/api";
import { clampPct, formatMs, statusTone, thermalClass } from "../utils/resilienceUi";
import { AnimatedNumber } from "./AnimatedNumber";
import { ConfirmClearControl } from "./ConfirmClearControl";
import { StatusBadge } from "./StatusBadge";

interface ResilienceInspectorTabProps {
  presets: PresetSummary[];
  active: boolean;
  defaultRamCapMb: number;
}

export function ResilienceInspectorTab({
  presets,
  active,
  defaultRamCapMb,
}: ResilienceInspectorTabProps) {
  const [selectedId, setSelectedId] = useState<string>(presets[0]?.id ?? "retry_storm_breaker");
  const [result, setResult] = useState<InspectResponse | null>(null);
  const [resultRamCapMb, setResultRamCapMb] = useState(defaultRamCapMb);
  const [localError, setLocalError] = useState<string | null>(null);
  const [canUndo, setCanUndo] = useState(false);

  // Custom editor state (dual-field undo snapshot restores BOTH policy + calls JSON)
  const [customMaxAttempts, setCustomMaxAttempts] = useState("4");
  const [customBreakerThreshold, setCustomBreakerThreshold] = useState("3");
  const [customRamCap, setCustomRamCap] = useState(String(defaultRamCapMb));
  const [customPowerCutIdx, setCustomPowerCutIdx] = useState("2");
  const [customTempC, setCustomTempC] = useState("");
  const [customCallsJson, setCustomCallsJson] = useState("");
  const undoSnapshotRef = useRef<{
    maxAttempts: string;
    breakerThreshold: string;
    ramCap: string;
    powerCutIdx: string;
    tempC: string;
    callsJson: string;
  } | null>(null);

  const { run, loading, error: reqError } = useLatestRequest(active);
  const error = localError ?? reqError;

  const currentPreset = useMemo(
    () => presets.find((p) => p.id === selectedId) ?? presets[0],
    [presets, selectedId],
  );

  // Populate custom editor whenever preset changes
  useEffect(() => {
    if (!currentPreset) return;
    undoSnapshotRef.current = null;
    setCanUndo(false);
    setCustomMaxAttempts(String(currentPreset.policy.max_attempts));
    setCustomBreakerThreshold(String(currentPreset.policy.breaker_failure_threshold));
    setCustomRamCap(String(currentPreset.policy.max_ai_ram_mb));
    setCustomPowerCutIdx(
      currentPreset.faults.inject_power_loss_at_index !== null
        ? String(currentPreset.faults.inject_power_loss_at_index)
        : "",
    );
    setCustomTempC(String(currentPreset.faults.inject_thermal_spike_c ?? ""));
    setCustomCallsJson(JSON.stringify(currentPreset.calls, null, 2));
  }, [currentPreset]);

  const runPreset = (presetId: string) => {
    setLocalError(null);
    setResult(null);
    const requestedRamCap = presets.find((preset) => preset.id === presetId)?.policy.max_ai_ram_mb;
    void run(
      (signal) => inspectPreset(presetId, signal),
      (data) => {
        setResultRamCapMb(Math.min(defaultRamCapMb, requestedRamCap ?? defaultRamCapMb));
        setResult(data);
      },
      "Preset inspection failed",
    );
  };

  useEffect(() => {
    if (!active || presets.length === 0) return;
    const id = presets.some((p) => p.id === selectedId) ? selectedId : presets[0].id;
    setSelectedId(id);
    runPreset(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, presets]);

  const handleSelectPreset = (presetId: string) => {
    setSelectedId(presetId);
    runPreset(presetId);
  };

  const handleRunCustom = (e: React.FormEvent) => {
    e.preventDefault();
    let parsedCalls: unknown;
    try {
      parsedCalls = JSON.parse(customCallsJson);
    } catch {
      setLocalError("Custom call stream must be valid JSON array");
      return;
    }
    if (!Array.isArray(parsedCalls) || parsedCalls.length === 0) {
      setLocalError("Custom call stream must contain at least one call object");
      return;
    }

    setLocalError(null);
    setResult(null);
    const requestedRamCap = Number(customRamCap);
    void run(
      (signal) =>
        inspectCustom(
          {
            title: "Custom Pi 4B Resilience Stream",
            description: "Interactive side-by-side comparison of unmodified jd/tenacity vs hardened Pi 4B guard.",
            policy: {
              max_ai_ram_mb: requestedRamCap,
              thermal_warn_c: 75.0,
              thermal_critical_c: 80.0,
              max_attempts: Number(customMaxAttempts),
              base_backoff_ms: 120,
              max_backoff_ms: 1600,
              breaker_failure_threshold: Number(customBreakerThreshold),
              breaker_reset_ms: 1500,
              retry_budget_ratio: 0.2,
              wal_batch_size: 4,
              enable_tier_fallback: true,
            },
            faults: {
              inject_power_loss_at_index: customPowerCutIdx.trim() === "" ? null : Number(customPowerCutIdx),
              inject_outage_start_index: currentPreset?.faults.inject_outage_start_index ?? null,
              inject_outage_length: currentPreset?.faults.inject_outage_length ?? 0,
              inject_ram_pressure_mb: currentPreset?.faults.inject_ram_pressure_mb ?? 0,
              inject_thermal_spike_c: customTempC.trim() === "" ? null : Number(customTempC),
              inject_duplicate_delivery_index: currentPreset?.faults.inject_duplicate_delivery_index ?? null,
            },
            calls: parsedCalls,
          },
          signal,
        ),
      (data) => {
        setResultRamCapMb(Math.min(defaultRamCapMb, requestedRamCap));
        setResult(data);
      },
      "Custom inspection failed",
    );
  };

  const handleClearCustom = () => {
    undoSnapshotRef.current = {
      maxAttempts: customMaxAttempts,
      breakerThreshold: customBreakerThreshold,
      ramCap: customRamCap,
      powerCutIdx: customPowerCutIdx,
      tempC: customTempC,
      callsJson: customCallsJson,
    };
    setCanUndo(true);
    setCustomMaxAttempts("1");
    setCustomBreakerThreshold("2");
    setCustomRamCap("1024");
    setCustomPowerCutIdx("");
    setCustomTempC("");
    setCustomCallsJson("[]");
  };

  const handleUndoClear = () => {
    const snap = undoSnapshotRef.current;
    if (!snap) return;
    setCustomMaxAttempts(snap.maxAttempts);
    setCustomBreakerThreshold(snap.breakerThreshold);
    setCustomRamCap(snap.ramCap);
    setCustomPowerCutIdx(snap.powerCutIdx);
    setCustomTempC(snap.tempC);
    setCustomCallsJson(snap.callsJson);
    undoSnapshotRef.current = null;
    setCanUndo(false);
  };

  const up = result?.upstream;
  const gd = result?.guard;

  const pipelineStages = useMemo(() => {
    if (!gd) return [];
    return [
      {
        label: "Payload Gate",
        tone: gd.pickle_blocked_count > 0 || gd.blocked_calls > 0 ? "warn" : "ok",
        tag: gd.pickle_blocked_count > 0 ? "Pickle Cut" : gd.blocked_calls > 0 ? "Fenced" : "",
      },
      {
        label: "Circuit Breaker",
        tone: gd.breaker_trips > 0 ? "warn" : "ok",
        tag: gd.breaker_trips > 0 ? `${gd.breaker_trips} Trip` : "Closed",
      },
      {
        label: "4 GB / 80°C Gov",
        tone: gd.thermal_shed_latched ? "danger" : gd.fallback_calls > 0 ? "warn" : "ok",
        tag: gd.thermal_shed_latched ? "Shed" : gd.fallback_calls > 0 ? "Fallback" : "0 OOM",
      },
      {
        label: "SQLite WAL",
        tone: "ok",
        tag: gd.recovered_from_crash ? "Reopened" : `${gd.wal_commits} WAL`,
      },
    ];
  }, [gd]);

  return (
    <div className="tabpanel-inner">
      <div className="view-header">
        <div className="view-header-copy">
          <div className="view-title-row">
            <h2 className="view-title">{result?.title ?? currentPreset?.title ?? "Resilience Inspector"}</h2>
            <span className="view-source-ref">{result?.upstream_gap ?? currentPreset?.upstream_gap ?? "tenacity/__init__.py"}</span>
          </div>
          <p className="view-subtitle">
            {result?.description ?? currentPreset?.description ?? "Side-by-side comparison of unmodified jd/tenacity vs hardened Raspberry Pi 4B resilience guard."}
          </p>
        </div>
        {loading && <StatusBadge label="Running..." tone="info" />}
      </div>

      {error && (
        <div className="inline-banner" role="alert">
          <span>{error}</span>
          {localError && (
            <button type="button" className="btn" onClick={() => setLocalError(null)}>
              Dismiss
            </button>
          )}
        </div>
      )}

      <div className="scenario-grid" role="group" aria-label="Raspberry Pi 4B resilience presets">
        {presets.map((preset) => {
          const isSelected = preset.id === selectedId;
          const isClean = preset.id === "clean_transient_parity";
          return (
            <button
              key={`preset-${preset.id}`}
              type="button"
              className="scenario-btn"
              aria-pressed={isSelected}
              onClick={() => handleSelectPreset(preset.id)}
            >
              <div className="scenario-btn-top">
                <span className="scenario-label-text">{preset.title}</span>
                <span className={`severity-dot ${isClean ? "amber" : "rose"}`} aria-hidden="true" />
              </div>
              <span className="scenario-caption">{preset.category}</span>
            </button>
          );
        })}
      </div>

      {up && gd && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">Upstream</span>
                <StatusBadge label={up.status} tone={statusTone(up.status)} />
              </div>
              <div className={`kpi-value ${up.status === "PASSED" ? "ok" : "danger"}`}>
                <AnimatedNumber value={up.total_attempts} decimals={0} />
                <span className="kpi-unit">attempts</span>
              </div>
              <div className="kpi-foot">
                {up.retry_amplification.toFixed(2)}x amp · {up.oom_breaches} OOM · {formatMs(up.elapsed_ms)}
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">Pi Guard</span>
                <StatusBadge label={gd.status} tone={statusTone(gd.status)} />
              </div>
              <div className="kpi-value ok">
                <AnimatedNumber value={gd.total_attempts} decimals={0} />
                <span className="kpi-unit">attempts</span>
              </div>
              <div className="kpi-foot">
                {gd.breaker_final_state} · {gd.wal_commits} WAL · {formatMs(gd.elapsed_ms)}
              </div>
            </div>

            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">RAM Peak</span>
                <Cpu size={15} color="var(--text-muted)" aria-hidden="true" />
              </div>
              <div className={`kpi-value ${gd.oom_breaches === 0 ? "info" : "danger"}`}>
                <AnimatedNumber value={gd.peak_ram_mb} decimals={0} />
                <span className="kpi-unit">MB</span>
              </div>
              <div className="meter-track" aria-hidden="true">
                <div className="meter-fill ram" style={{ width: `${clampPct(gd.peak_ram_mb, 3072)}%` }} />
                <div className="meter-tick" style={{ left: `${clampPct(resultRamCapMb, 3072)}%` }} />
              </div>
              <div className="kpi-foot">Cap {resultRamCapMb} MB · {gd.oom_breaches} OOM</div>
            </div>

            <div className="kpi-card">
              <div className="kpi-top">
                <span className="kpi-label">SoC Thermal</span>
                <Thermometer size={15} color="var(--text-muted)" aria-hidden="true" />
              </div>
              <div className={`kpi-value ${gd.peak_temp_c >= 80 ? "danger" : gd.peak_temp_c >= 75 ? "warn" : "ok"}`}>
                <AnimatedNumber value={gd.peak_temp_c} decimals={1} />
                <span className="kpi-unit">°C</span>
              </div>
              <div className="meter-track" aria-hidden="true">
                <div
                  className={`meter-fill ${thermalClass(gd.peak_temp_c)}`}
                  style={{ width: `${clampPct(gd.peak_temp_c, 95)}%` }}
                />
                <div className="meter-tick" style={{ left: `${clampPct(80, 95)}%` }} />
              </div>
              <div className="kpi-foot">
                Warn 75°C · Crit 80°C
              </div>
            </div>
          </div>

          <section className="card" aria-label="Resilience Pipeline Stages">
            <div className="card-header">
              <h3 className="card-title">
                <Activity size={16} color="var(--accent)" aria-hidden="true" />
                <span>Pi 4B Resilience Control Pipeline</span>
              </h3>
              <span className="card-subtitle">
                Saved {result.comparison.attempts_saved} retry attempts ({result.comparison.attempt_reduction_pct.toFixed(1)}%)
              </span>
            </div>
            <div className="dag-strip-scroll">
              <div className="dag-strip">
                {pipelineStages.map((stage, idx) => (
                  <div key={`stage-${idx}-${stage.label}`} className="dag-stage-item">
                    <div className={`dag-node ${stage.tone}`}>
                      <span>{stage.label}</span>
                      {stage.tag && <span className="dag-node-tag">{stage.tag}</span>}
                    </div>
                    {idx < pipelineStages.length - 1 && <span className="dag-connector" aria-hidden="true" />}
                  </div>
                ))}
              </div>
            </div>
          </section>

          <div className="diff-grid">
            <section className="diff-panel" aria-label="Unmodified jd/tenacity trace">
              <div className="diff-panel-head">
                <h3 className="card-title">
                  <ShieldAlert size={16} color="var(--danger)" aria-hidden="true" />
                  <span>Unmodified jd/tenacity</span>
                </h3>
                <StatusBadge label={up.status} tone={statusTone(up.status)} />
              </div>
              <div className="diff-panel-meta">
                {up.vulnerability_notes.length > 0
                  ? up.vulnerability_notes[0]
                  : `All ${up.succeeded_calls}/${up.total_calls} calls completed cleanly in RAM.`}
              </div>
              <div className="diff-log-body">
                {up.trace.map((row, idx) => (
                  <div
                    key={`up-${idx}-${row.call_id}`}
                    className={`diff-log-row ${row.outcome === "EXHAUSTED_DROPPED" ? "level-error" : "level-pass"}`}
                  >
                    <span className="log-ts">#{idx + 1}</span>
                    <span>
                      [{row.call_id}] {row.label} · {row.attempts}x · {row.outcome} — {row.detail}
                    </span>
                  </div>
                ))}
              </div>
            </section>

            <section className="diff-panel" aria-label="Hardened Pi 4B Resilience Guard trace">
              <div className="diff-panel-head">
                <h3 className="card-title">
                  <ShieldCheck size={16} color="var(--ok)" aria-hidden="true" />
                  <span>Pi Resilience Guard</span>
                </h3>
                <StatusBadge label={gd.status} tone={statusTone(gd.status)} />
              </div>
              <div className="diff-panel-meta">
                WAL commits: {gd.wal_commits} · Outbox persisted: {gd.dead_lettered_calls} · Fallback: {gd.fallback_calls} · Blocked: {gd.blocked_calls}
              </div>
              <div className="diff-log-body">
                {gd.trace.map((row, idx) => {
                  const lvl =
                    row.outcome === "SUCCEEDED"
                      ? "level-pass"
                      : row.outcome.includes("SHED") || row.outcome.includes("QUARANTINED")
                        ? "level-error"
                        : "level-warn";
                  return (
                    <div key={`gd-${idx}-${row.call_id}`} className={`diff-log-row ${lvl}`}>
                      <span className="log-ts">#{idx + 1}</span>
                      <span>
                        [{row.call_id}] {row.label} · {row.attempts}x · {row.outcome} ({row.breaker_state}) — {row.detail}
                      </span>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>
        </>
      )}

      <details className="drawer">
        <summary>Custom Call Stream & Fault Policy Editor</summary>
        <div className="drawer-body">
          <form onSubmit={handleRunCustom} className="tabpanel-inner">
            <div className="form-grid">
              <div className="field">
                <label htmlFor="cust-attempts">Max Attempts (1-8)</label>
                <input
                  id="cust-attempts"
                  className="input"
                  type="number"
                  required
                  min={1}
                  max={8}
                  value={customMaxAttempts}
                  onChange={(e) => setCustomMaxAttempts(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="cust-breaker">Breaker Threshold (2-20)</label>
                <input
                  id="cust-breaker"
                  className="input"
                  type="number"
                  required
                  min={2}
                  max={20}
                  value={customBreakerThreshold}
                  onChange={(e) => setCustomBreakerThreshold(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="cust-ram">Max AI RAM (MB)</label>
                <input
                  id="cust-ram"
                  className="input"
                  type="number"
                  required
                  min={256}
                  max={3072}
                  value={customRamCap}
                  onChange={(e) => setCustomRamCap(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="cust-power">Power-Cut Index (blank = off)</label>
                <input
                  id="cust-power"
                  className="input"
                  type="number"
                  min={0}
                  max={128}
                  value={customPowerCutIdx}
                  onChange={(e) => setCustomPowerCutIdx(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="cust-temp">Thermal Spike (°C, blank = off)</label>
                <input
                  id="cust-temp"
                  className="input"
                  type="number"
                  min={20}
                  max={105}
                  step="any"
                  value={customTempC}
                  onChange={(e) => setCustomTempC(e.target.value)}
                />
              </div>
            </div>

            <div className="field">
              <label htmlFor="cust-calls-json">Edge Call Stream JSON</label>
              <textarea
                id="cust-calls-json"
                className="textarea"
                rows={7}
                value={customCallsJson}
                onChange={(e) => setCustomCallsJson(e.target.value)}
              />
            </div>

            <div className="action-bar">
              <ConfirmClearControl
                label="Clear Form"
                confirmLabel="Confirm Clear"
                onConfirm={handleClearCustom}
                canUndo={canUndo}
                onUndo={handleUndoClear}
              />
              <button type="submit" className="btn btn-primary" disabled={loading}>
                <Play size={14} aria-hidden="true" />
                <span>Run Custom Comparison</span>
              </button>
            </div>
          </form>
        </div>
      </details>
    </div>
  );
}
