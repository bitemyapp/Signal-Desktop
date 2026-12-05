// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Minimal stub for Emojify (only referenced by context.preload.ts for JSX).

export function Emojify(props: { text?: string }): string {
  return props?.text ?? '';
}

export default { Emojify };
