export function createLatestRequestController() {
  let active = false;
  let current: AbortController | null = null;

  return {
    activate() {
      active = true;
    },
    deactivate() {
      active = false;
      const obsolete = current;
      current = null;
      obsolete?.abort();
    },
    begin() {
      if (!active) return null;
      const obsolete = current;
      const controller = new AbortController();
      current = controller;
      obsolete?.abort();
      // An abort listener can synchronously start another request or deactivate.
      return current === controller ? controller : null;
    },
    isCurrent(controller: AbortController) {
      return current === controller;
    },
    finish(controller: AbortController) {
      if (current !== controller) return false;
      current = null;
      return true;
    },
  };
}
