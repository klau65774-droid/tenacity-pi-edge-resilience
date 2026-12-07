import { useEffect, useState } from "react";
import { fetchMeta, fetchPresets, isAbortError } from "./api/client";
import { BenchmarksTab } from "./components/BenchmarksTab";
import { HeaderNav, type TabId } from "./components/HeaderNav";
import { Pi4BResilienceLabTab } from "./components/Pi4BResilienceLabTab";
import { ResilienceInspectorTab } from "./components/ResilienceInspectorTab";
import { SecurityRedactTab } from "./components/SecurityRedactTab";
import { useTheme } from "./hooks/useTheme";
import type { MetaResponse, PresetSummary } from "./types/api";

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("inspector");
  const [meta, setMeta] = useState<MetaResponse | null>(null);
  const [presets, setPresets] = useState<PresetSummary[]>([]);
  const [bootError, setBootError] = useState<string | null>(null);
  const { resolved: resolvedTheme, toggle: toggleTheme } = useTheme();

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([fetchMeta(controller.signal), fetchPresets(controller.signal)])
      .then(([metaRes, presetsRes]) => {
        if (controller.signal.aborted) return;
        setMeta(metaRes);
        setPresets(presetsRes.presets);
      })
      .catch((err) => {
        if (controller.signal.aborted || isAbortError(err)) return;
        controller.abort();
        setBootError(err instanceof Error ? err.message : "Failed to initialize Pi 4B resilience console");
      });
    return () => controller.abort();
  }, []);

  return (
    <div className="app-shell">
      <HeaderNav
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        resolvedTheme={resolvedTheme}
        onToggleTheme={toggleTheme}
      />

      <main className="main-content">
        {bootError && (
          <div className="inline-banner" role="alert" style={{ marginBottom: 18 }}>
            <span>{bootError}</span>
          </div>
        )}

        <div role="tabpanel" aria-labelledby={`tab-${activeTab}`} tabIndex={0}>
          {activeTab === "inspector" && (
            <ResilienceInspectorTab
              presets={presets}
              active={activeTab === "inspector"}
              defaultRamCapMb={meta?.defaults.max_ai_ram_mb ?? 2560}
            />
          )}
          {activeTab === "lab" && <Pi4BResilienceLabTab active={activeTab === "lab"} />}
          {activeTab === "security" && <SecurityRedactTab active={activeTab === "security"} />}
          {activeTab === "benchmarks" && <BenchmarksTab active={activeTab === "benchmarks"} />}
        </div>
      </main>
    </div>
  );
}

export default App;
