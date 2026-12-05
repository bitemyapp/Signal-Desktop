// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Linux fallback for macOS-only @signalapp/clonefile using copyFile.

import * as fsp from 'node:fs/promises';

export async function clonefile(src: string, dest: string): Promise<void> {
  await fsp.copyFile(src, dest);
}

export default { clonefile };
