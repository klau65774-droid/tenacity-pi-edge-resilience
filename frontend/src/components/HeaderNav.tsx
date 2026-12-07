import { Activity, BarChart3, FlaskConical, Moon, Shield, ShieldCheck, Sun } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

export type TabId = "inspector" | "lab" | "security" | "benchmarks";

interface TabDef {
  id: TabId;
  label: string;
  icon: typeof Activity;
}

const TABS: TabDef[] = [
  { id: "inspector", label: "Inspector", icon: Activity },
  { id: "lab", label: "Lab", icon: FlaskConical },
  { id: "security", label: "Security", icon: Shield },
  { id: "benchmarks", label: "Benchmarks", icon: BarChart3 },
];

interface HeaderNavProps {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  resolvedTheme: "light" | "dark";
  onToggleTheme: () => void;
}

export function HeaderNav({
  activeTab,
  onSelectTab,
  resolvedTheme,
  onToggleTheme,
}: HeaderNavProps) {
  const listRef = useRef<HTMLDivElement | null>(null);
  const activeTabRef = useRef(activeTab);
  const btnRefs = useRef<Record<TabId, HTMLButtonElement | null>>({
    inspector: null,
    lab: null,
    security: null,
    benchmarks: null,
  });
  const [glider, setGlider] = useState({ x: 0, width: 0 });
  const gliderReady = glider.width > 0;

  const measureGlider = useCallback(() => {
    const btn = btnRefs.current[activeTabRef.current];
    if (!btn) return;
    const x = btn.offsetLeft;
    const width = btn.offsetWidth;
    setGlider((previous) => previous.x === x && previous.width === width ? previous : { x, width });
  }, []);

  useLayoutEffect(() => {
    activeTabRef.current = activeTab;
    measureGlider();
  }, [activeTab, measureGlider]);

  useEffect(() => {
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measureGlider);
    if (listRef.current) observer?.observe(listRef.current);
    for (const tab of TABS) {
      const btn = btnRefs.current[tab.id];
      if (btn) observer?.observe(btn);
    }
    window.addEventListener("resize", measureGlider);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", measureGlider);
    };
  }, [measureGlider]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    const currentIndex = TABS.findIndex((t) => t.id === activeTab);
    let nextIndex: number | null = null;
    if (e.key === "ArrowRight") nextIndex = (currentIndex + 1) % TABS.length;
    else if (e.key === "ArrowLeft") nextIndex = (currentIndex - 1 + TABS.length) % TABS.length;
    else if (e.key === "Home") nextIndex = 0;
    else if (e.key === "End") nextIndex = TABS.length - 1;

    if (nextIndex !== null) {
      e.preventDefault();
      const target = TABS[nextIndex];
      onSelectTab(target.id);
      btnRefs.current[target.id]?.focus();
    }
  };

  return (
    <header className="top-header">
      <div className="top-header-inner">
        <div className="brand-group">
          <div className="brand-emblem" aria-hidden="true">
            <ShieldCheck size={17} strokeWidth={2.2} />
          </div>
          <div className="brand-stack">
            <h1 className="brand-title">TenacityGuard</h1>
            <span className="brand-subtitle">Pi 4B · 4 GB Resilience</span>
          </div>
        </div>

        <nav className="nav-center" aria-label="Primary sections">
          <div
            ref={listRef}
            className="tablist"
            role="tablist"
            aria-label="Console views"
            data-glider={gliderReady ? "ready" : "pending"}
            onKeyDown={handleKeyDown}
          >
            {gliderReady && (
              <span
                className="tab-glider"
                aria-hidden="true"
                style={{
                  transform: `translateX(${glider.x}px)`,
                  width: `${glider.width}px`,
                }}
              />
            )}
            {TABS.map((tab) => {
              const Icon = tab.icon;
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  ref={(el) => {
                    btnRefs.current[tab.id] = el;
                  }}
                  type="button"
                  role="tab"
                  id={`tab-${tab.id}`}
                  aria-selected={selected}
                  tabIndex={selected ? 0 : -1}
                  className="tab-btn"
                  onClick={() => onSelectTab(tab.id)}
                >
                  <Icon size={14} strokeWidth={2} className="tab-icon" aria-hidden="true" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </nav>

        <div className="header-end">
          <button
            type="button"
            className="theme-toggle"
            aria-label={resolvedTheme === "dark" ? "Switch to light appearance" : "Switch to dark appearance"}
            title={resolvedTheme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
            onClick={onToggleTheme}
          >
            <span className="theme-icon-slot" aria-hidden="true">
              {resolvedTheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </span>
          </button>
        </div>
      </div>
    </header>
  );
}
