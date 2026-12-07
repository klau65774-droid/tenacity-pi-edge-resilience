import { useCallback, useLayoutEffect, useState } from "react";
import { ApiClientError, isAbortError } from "../api/client";
import { createLatestRequestController } from "./latestRequestController";

export function useLatestRequest(active: boolean) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [requests] = useState(createLatestRequestController);

  useLayoutEffect(() => {
    if (active) requests.activate();
    else {
      setLoading(false);
      setError(null);
    }
    return requests.deactivate;
  }, [active, requests]);

  const run = useCallback(
    async <T,>(
      fn: (signal: AbortSignal) => Promise<T>,
      onSuccess: (value: T) => void,
      fallbackError: string,
    ): Promise<void> => {
      const ctrl = requests.begin();
      if (!ctrl) return;
      setLoading(true);
      setError(null);
      try {
        const res = await fn(ctrl.signal);
        if (!requests.isCurrent(ctrl)) return;
        onSuccess(res);
      } catch (err) {
        if (!requests.isCurrent(ctrl) || isAbortError(err)) return;
        setError(err instanceof ApiClientError ? err.message : fallbackError);
      } finally {
        if (requests.finish(ctrl)) setLoading(false);
      }
    },
    [requests],
  );

  return { run, loading, error };
}
