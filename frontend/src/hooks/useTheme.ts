import { useCallback, useEffect, useLayoutEffect, useState } from "react";

type ResolvedTheme = "light" | "dark";
const STORAGE_KEY = "color-scheme";

function getSystemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return "dark";
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function readStoredTheme(): ResolvedTheme | null {
  try {
    const val = window.localStorage.getItem(STORAGE_KEY);
    return val === "light" || val === "dark" ? val : null;
  } catch {
    return null;
  }
}

function syncMeta(value: "light" | "dark" | "light dark"): void {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) meta.content = value;
}

export function useTheme() {
  const [stored, setStored] = useState<ResolvedTheme | null>(() =>
    typeof window === "undefined" ? null : readStoredTheme(),
  );
  const [system, setSystem] = useState<ResolvedTheme>(() => getSystemTheme());

  const resolved: ResolvedTheme = stored ?? system;

  useLayoutEffect(() => {
    syncMeta(stored ?? "light dark");
  }, [stored]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const mql = window.matchMedia?.("(prefers-color-scheme: dark)");
    const onChange = (e: MediaQueryListEvent) => setSystem(e.matches ? "dark" : "light");
    mql?.addEventListener("change", onChange);
    setSystem(getSystemTheme());

    const onStorage = (e: StorageEvent) => {
      if (e.key === null || e.key === STORAGE_KEY) {
        setStored(readStoredTheme());
      }
    };
    window.addEventListener("storage", onStorage);
    return () => {
      mql?.removeEventListener("change", onChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const toggle = useCallback(() => {
    const next: ResolvedTheme = resolved === "dark" ? "light" : "dark";
    const sys = getSystemTheme();
    setSystem(sys);
    const preference = next === sys ? null : next;
    setStored(preference);
    try {
      // Check divergence strictly at storage time, never retroactively
      if (preference === null) {
        window.localStorage.removeItem(STORAGE_KEY);
      } else {
        window.localStorage.setItem(STORAGE_KEY, preference);
      }
    } catch {
      // The in-memory preference still works when storage is unavailable.
    }
  }, [resolved]);

  return { resolved, toggle };
}
