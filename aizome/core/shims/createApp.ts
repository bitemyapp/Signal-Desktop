// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Replaces Signal-Desktop's React UI root with a no-op so Rolldown tree-shakes
// the entire React/CSS/Radix/Storybook UI out of the headless core bundle.

export function createApp(_store: unknown): null {
  return null;
}

export default { createApp };
