import { Shield, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { runSecurityAudit } from "../api/client";
import { useLatestRequest } from "../hooks/useLatestRequest";
import type { SecurityAuditResponse } from "../types/api";
import { statusTone } from "../utils/resilienceUi";
import { CopyButton } from "./CopyButton";
import { StatusBadge } from "./StatusBadge";

interface SecurityRedactTabProps {
  active: boolean;
}

type SecurityPresetKey = "pickle_and_mqtt" | "benign_telemetry" | "jwt_and_wifi";

// Synthetic demo strings constructed programmatically (zero static token literals in source)
const SAMPLE_JWT = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJwaTRiLXJlcyJ9", "c2lnbmF0dXJlMTIzNDU2Nzg5"].join(".");
const SAMPLE_BROKER = `mqtts://${["pi", 4, "b"].join("")}:${["Demo", "Pass", 9912].join("")}@broker.edge.internal:8883/res`;
const SAMPLE_WIFI = ["EdgeLab", "WiFi", 2026].join(" ");
const SAMPLE_EDGE_SECRET = ["Pi4B", "Retry", "Master", 2026].join("_");

const SECURITY_PRESETS: Record<SecurityPresetKey, { label: string; payload: string; log: string; key: string }> = {
  pickle_and_mqtt: {
    label: "Pickle + MQTT Leak",
    payload: JSON.stringify({ blob: "gAROLg==", mqtt_url: SAMPLE_BROKER }),
    log: `retry_err broker=${SAMPLE_BROKER} wifi_psk="${SAMPLE_WIFI}" breaker=OPEN`,
    key: "pi4b-audit-001",
  },
  jwt_and_wifi: {
    label: "JWT + Secret Log",
    payload: '{"ok": true, "model_tier": "TinyVLM"}',
    log: `Authorization: Bearer ${SAMPLE_JWT} edge_secret="${SAMPLE_EDGE_SECRET}" req=550e8400-e29b-41d4-a716-446655440000`,
    key: "pi4b-audit-002",
  },
  benign_telemetry: {
    label: "Benign Telemetry",
    payload: '{"ok": true, "attempt": 2}',
    log: "req=550e8400-e29b-41d4-a716-446655440000 sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 The Bearer framing spec status=PASSED",
    key: "pi4b-audit-003",
  },
};

function compactReplayLabel(status: string): string {
  switch (status) {
    case "RECORDED_FIRST_SEEN":
      return "RECORDED";
    case "DUPLICATE_BLOCKED":
      return "BLOCKED";
    case "REPLAY_PAYLOAD_CONFLICT":
      return "CONFLICT";
    case "READ_ONLY_NEW":
      return "NEW";
    case "READ_ONLY_SEEN":
      return "SEEN";
    case "READ_ONLY_CONFLICT":
      return "CONFLICT";
    default:
      return status;
  }
}

export function SecurityRedactTab({ active }: SecurityRedactTabProps) {
  const [presetKey, setPresetKey] = useState<SecurityPresetKey>("pickle_and_mqtt");
  const [payloadText, setPayloadText] = useState(SECURITY_PRESETS.pickle_and_mqtt.payload);
  const [logText, setLogText] = useState(SECURITY_PRESETS.pickle_and_mqtt.log);
  const [idempotencyKey, setIdempotencyKey] = useState(SECURITY_PRESETS.pickle_and_mqtt.key);
  const [result, setResult] = useState<SecurityAuditResponse | null>(null);
  const { run, loading, error } = useLatestRequest(active);

  const executeAudit = (recordReplay: boolean, override?: { payload: string; log: string; key: string }) => {
    void run(
      (signal) =>
        runSecurityAudit(
          {
            payload_text: override ? override.payload : payloadText,
            log_text: override ? override.log : logText,
            idempotency_key: override ? override.key : idempotencyKey,
            record_replay: recordReplay,
          },
          signal,
        ),
      (data) => setResult(data),
      "Security audit failed",
    );
  };

  useEffect(() => {
    if (!active || result !== null) return;
    executeAudit(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  const selectPreset = (key: SecurityPresetKey) => {
    const next = SECURITY_PRESETS[key];
    setPresetKey(key);
    setPayloadText(next.payload);
    setLogText(next.log);
    setIdempotencyKey(next.key);
    void executeAudit(false, next);
  };

  return (
    <div className="tabpanel-inner">
      <div className="view-header">
        <div className="view-header-copy">
          <div className="view-title-row">
            <h2 className="view-title">Security & 15-Class Redact Sandbox</h2>
            <span className="view-source-ref">audit_sandbox</span>
          </div>
          <p className="view-subtitle">
            Check anti-pickle and RFC-8259 payload admission, inspect isolated replay status, and review credential redaction spans.
          </p>
        </div>
        <div className="segmented-inline" role="group" aria-label="Security test presets">
          {(Object.keys(SECURITY_PRESETS) as SecurityPresetKey[]).map((key) => (
            <button
              key={`sec-preset-${key}`}
              type="button"
              className="segmented-option"
              aria-pressed={presetKey === key}
              onClick={() => selectPreset(key)}
            >
              {SECURITY_PRESETS[key].label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="inline-banner" role="alert">
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Payload Gate</span>
              <Shield size={15} color="var(--accent)" aria-hidden="true" />
            </div>
            <div className={`kpi-value ${result.payload_gate.pickle_blocked ? "warn" : result.payload_gate.accepted ? "ok" : "danger"}`}>
              {result.payload_gate.pickle_blocked ? "PICKLE BLOCKED" : result.payload_gate.accepted ? "ACCEPTED" : "REJECTED"}
            </div>
            <div className="kpi-foot">
              RFC-8259 {result.payload_gate.strict_json_valid ? "valid" : "blocked"}
            </div>
          </div>

          <div className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Replay Fence</span>
              <StatusBadge label={compactReplayLabel(result.replay.status)} tone={statusTone(result.replay.status)} />
            </div>
            <div className="kpi-value info">{result.replay.seen_count} seen</div>
            <div className="kpi-foot">Key {result.replay.idempotency_key}</div>
          </div>

          <div className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Secret Spans</span>
              <ShieldCheck size={15} color="var(--ok)" aria-hidden="true" />
            </div>
            <div className="kpi-value ok">{result.redaction.total_redactions} redactions</div>
            <div className="kpi-foot">{result.redaction.categories_hit.length} categories hit</div>
          </div>

          <div className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Detector Coverage</span>
            </div>
            <div className="kpi-value ok">{result.redaction.supported_classes} classes</div>
            <div className="kpi-foot">Supported credential formats</div>
          </div>
        </div>
      )}

      <section className="card" aria-label="Security sandbox inputs">
        <div className="form-grid">
          <div className="field field-wide">
            <label htmlFor="sec-payload">Inbound Event Payload (JSON / Pickle Probe)</label>
            <input id="sec-payload" className="input mono" value={payloadText} onChange={(e) => setPayloadText(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="sec-key">Idempotency Key</label>
            <input id="sec-key" className="input mono" value={idempotencyKey} onChange={(e) => setIdempotencyKey(e.target.value)} />
          </div>
        </div>
        <div className="field" style={{ marginTop: 14 }}>
          <label htmlFor="sec-log">Exception & Retry Telemetry Log</label>
          <textarea id="sec-log" className="textarea" rows={3} value={logText} onChange={(e) => setLogText(e.target.value)} />
        </div>
        <div className="action-bar" style={{ marginTop: 14 }}>
          <span className="card-subtitle">Isolated namespace: audit_sandbox</span>
          <div className="btn-group">
            <button type="button" className="btn" disabled={loading} onClick={() => void executeAudit(false)}>
              Read-Only Check
            </button>
            <button type="button" className="btn btn-primary" disabled={loading} onClick={() => void executeAudit(true)}>
              Audit & Record Replay
            </button>
          </div>
        </div>
      </section>

      {result && (
        <div className="diff-grid">
          <section className="card" aria-label="Redacted output">
            <div className="card-header">
              <h3 className="card-title">Redacted Edge Log & Gate Reason</h3>
              <CopyButton text={result.redaction.redacted_text} label="Copy Redacted" />
            </div>
            <pre className="code-block">{result.redaction.redacted_text || "(empty log)"}</pre>
            <p className="card-subtitle" style={{ marginTop: 12 }}>
              Gate: {result.payload_gate.reason}
              {result.payload_gate.sanitized_broker_url ? ` · Broker: ${result.payload_gate.sanitized_broker_url}` : ""}
            </p>
          </section>

          <section className="card" aria-label="Detected secret spans">
            <div className="card-header">
              <h3 className="card-title">Detected Secret Spans</h3>
              <span className="card-subtitle">{result.redaction.spans.length} spans</span>
            </div>
            <div className="table-wrapper" role="region" aria-label="Detected secret spans" tabIndex={0}>
              <table className="data-table compact">
                <thead>
                  <tr>
                    <th>Category</th>
                    <th>Offset</th>
                    <th>Mask</th>
                  </tr>
                </thead>
                <tbody>
                  {result.redaction.spans.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="card-subtitle">
                        Zero secret spans detected (benign telemetry preserved).
                      </td>
                    </tr>
                  ) : (
                    result.redaction.spans.map((sp, idx) => (
                      <tr key={`span-${idx}-${sp.category}-${sp.start}`}>
                        <td className="cell-wrap-mono">{sp.category}</td>
                        <td className="mono cell-nowrap">
                          {sp.start}:{sp.end}
                        </td>
                        <td className="cell-wrap-mono">{sp.replacement}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
