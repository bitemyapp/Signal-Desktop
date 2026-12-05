// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Linux no-op shim for macOS-only @signalapp/mute-state-change.

export function subscribe(_cb: (isMuted: boolean) => void) {
  return () => {};
}
export function setIsMuted(_muted: boolean) {}
export function start() {}
export function stop() {}
export function isMuted() {
  return false;
}

export default { subscribe, setIsMuted, start, stop, isMuted };
