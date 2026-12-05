// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Intercepts React's createRoot().render() in ts/background.preload.ts so the
// official Signal-Desktop core runs 100% of its initialization and services
// headlessly and notifies our Aizome IPC bridge when ready.

export function createRoot(_container: unknown) {
  return {
    render(_element: unknown) {
      queueMicrotask(() => {
        globalThis.__aizomeSignalBridge?.onCoreMounted?.();
      });
    },
    unmount() {},
  };
}

export function hydrateRoot(_container: unknown, _element: unknown) {
  return createRoot(_container);
}

export default { createRoot, hydrateRoot };
