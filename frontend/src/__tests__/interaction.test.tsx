import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchBenchmarks, fetchMeta } from "../api/client";
import {
  validateBenchmarksResponse,
  validateInspectResponse,
  validateLabSimulateResponse,
  validateMetaResponse,
  validateSecurityAuditResponse,
} from "../api/responseChecks";
import { HeaderNav } from "../components/HeaderNav";
import { AnimatedNumber } from "../components/AnimatedNumber";
import { Pi4BResilienceLabTab } from "../components/Pi4BResilienceLabTab";
import { ResilienceInspectorTab } from "../components/ResilienceInspectorTab";
import { StatusBadge } from "../components/StatusBadge";
import { createLatestRequestController } from "../hooks/latestRequestController";
import { clampPct, formatMs, statusTone } from "../utils/resilienceUi";

afterEach(() => vi.unstubAllGlobals());

describe("Apple HIG UI & Request Lifecycle Guarantees", () => {
  it("renders HeaderNav with 4 single-row tabs and ZERO aria-controls attributes", () => {
    const html = renderToStaticMarkup(
      <HeaderNav
        activeTab="inspector"
        onSelectTab={() => {}}
        resolvedTheme="dark"
        onToggleTheme={() => {}}
      />,
    );
    expect(html).toContain('role="tablist"');
    expect(html).toContain("Inspector");
    expect(html).toContain("Lab");
    expect(html).toContain("Security");
    expect(html).toContain("Benchmarks");
    expect(html).not.toContain("aria-controls");
    expect(html).toContain('tabIndex="0"'.toLowerCase());
  });

  it("aborts superseded requests cleanly via LatestRequestController", () => {
    const ctrl = createLatestRequestController();
    expect(ctrl.begin()).toBeNull();
    ctrl.activate();
    const t1 = ctrl.begin();
    expect(t1).not.toBeNull();
    expect(t1!.signal.aborted).toBe(false);
    expect(ctrl.isCurrent(t1!)).toBe(true);

    const t2 = ctrl.begin();
    expect(t2).not.toBeNull();
    expect(t1!.signal.aborted).toBe(true);
    expect(ctrl.isCurrent(t1!)).toBe(false);
    expect(ctrl.isCurrent(t2!)).toBe(true);

    ctrl.deactivate();
    expect(t2!.signal.aborted).toBe(true);
    expect(ctrl.isCurrent(t2!)).toBe(false);
  });

  it("refuses a request deactivated synchronously by the previous abort listener", () => {
    const ctrl = createLatestRequestController();
    ctrl.activate();
    const previous = ctrl.begin();
    previous?.signal.addEventListener("abort", ctrl.deactivate, { once: true });

    expect(ctrl.begin()).toBeNull();
    ctrl.activate();
    const current = ctrl.begin();
    if (!previous || !current) throw new Error("Expected both requests to start");
    expect(ctrl.finish(previous)).toBe(false);
    expect(ctrl.isCurrent(current)).toBe(true);
    expect(ctrl.finish(current)).toBe(true);
    expect(ctrl.isCurrent(current)).toBe(false);
  });

  it("bypasses the HTTP cache and rejects a response that resolves after abort", async () => {
    const fetchMock = vi.fn<typeof fetch>(async () => Response.json(null));
    vi.stubGlobal("fetch", fetchMock);
    const request = new AbortController();
    const pending = fetchBenchmarks(request.signal);
    request.abort();

    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/benchmarks", expect.objectContaining({ cache: "no-store" }));
  });

  it("uses a safe fallback for non-string HTTP error messages", async () => {
    vi.stubGlobal("fetch", async () => Response.json({ error: { message: { invalid: true } } }, { status: 500 }));
    await expect(fetchMeta()).rejects.toMatchObject({ message: "HTTP 500 from /api/v1/meta" });
  });

  it("rejects malformed API JSON payloads fail-closed", () => {
    expect(() => validateMetaResponse(null)).toThrow();
    expect(() => validateInspectResponse({ upstream: {} })).toThrow();
    expect(() => validateLabSimulateResponse({ storm: {} })).toThrow();
    expect(() => validateSecurityAuditResponse({ payload_gate: {} })).toThrow();
    expect(() => validateBenchmarksResponse({ verification_status: "evaluated" })).toThrow();
  });

  it("maps resilience statuses to accurate semantic tones without false greens", () => {
    expect(statusTone("PASSED")).toBe("ok");
    expect(statusTone("VULNERABLE")).toBe("danger");
    expect(statusTone("EXHAUSTED_DROPPED")).toBe("danger");
    expect(statusTone("SHED")).toBe("warn");
    expect(statusTone("STALE")).toBe("warn");
    expect(statusTone("BLOCKED")).toBe("info");
    expect(statusTone("EVALUATED")).toBe("neutral");
    expect(statusTone("READ_ONLY_CONFLICT")).toBe("danger");
    expect(clampPct(Number.NaN, 100)).toBe(0);
    expect(formatMs(1.234)).toBe("1.23 ms");

    const badge = renderToStaticMarkup(<StatusBadge label="VULNERABLE" tone="danger" />);
    expect(badge).toContain("VULNERABLE");
    expect(badge).toContain("badge danger");
  });

  it("preserves signed animated values", () => {
    const html = renderToStaticMarkup(<AnimatedNumber value={-2.5} decimals={1} />);
    expect(html).toBe("-2.5");
  });

  it("associates Lab submission and power-cut inputs with native constraints", () => {
    const lab = renderToStaticMarkup(<Pi4BResilienceLabTab active />);
    expect(lab).toContain('type="submit" form="lab-controls"');
    expect(lab).toMatch(/<input[^>]+id="lab-outage"[^>]+type="number"[^>]+required=""[^>]+min="0"/);
    expect(lab).toMatch(/<input[^>]+id="lab-crash"[^>]+type="number"[^>]+required=""[^>]+min="0"/);

    const inspector = renderToStaticMarkup(<ResilienceInspectorTab active presets={[]} defaultRamCapMb={2560} />);
    expect(inspector).toMatch(/<input[^>]+id="cust-power"[^>]+type="number"[^>]+min="0"[^>]+max="128"/);
    expect(inspector).toMatch(/<input[^>]+id="cust-temp"[^>]+type="number"[^>]+value=""/);
    expect(inspector).toContain("<summary>Custom Call Stream &amp; Fault Policy Editor</summary>");
  });
});
