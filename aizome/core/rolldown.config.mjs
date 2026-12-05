// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Bundles Signal-Desktop's official backend headlessly (without Electron,
// Chromium, or React DOM) while keeping upstream Signal-Desktop files 100%
// untouched for conflict-free upstream security and protocol updates.

import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { defineConfig } from 'rolldown';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..', '..');

const shims = {
  electron: resolve(here, 'shims/electron.ts'),
  reactDomClient: resolve(here, 'shims/react-dom-client.ts'),
  createApp: resolve(here, 'shims/createApp.ts'),
  emojify: resolve(here, 'shims/emojify.ts'),
  ringrtc: resolve(here, 'shims/ringrtc.ts'),
  clonefile: resolve(here, 'shims/clonefile.ts'),
  muteStateChange: resolve(here, 'shims/mute-state-change.ts'),
  signalTypes: resolve(repoRoot, 'packages/types/src/index.std.ts'),
};

const nativeExternal = [
  '@signalapp/libsignal-client',
  /^@signalapp\/libsignal-client\/.*/,
  '@signalapp/sqlcipher',
  '@signalapp/windows-ucv',
  '@indutny/simple-windows-notifications',
  '@indutny/mac-screen-share',
  '@napi-rs/canvas',
  'fs-xattr',
  'fsevents',
  'mac-screen-capture-permissions',
  'google-libphonenumber',
  'original-fs',
  './preload-core.cjs',
];

const aizomeAliasPlugin = {
  name: 'aizome-headless-aliases',
  resolveId(source, importer) {
    if (source === 'electron') return shims.electron;
    if (source === 'react-dom/client') return shims.reactDomClient;
    if (source === '@signalapp/ringrtc') return shims.ringrtc;
    if (source === '@signalapp/clonefile') return shims.clonefile;
    if (source === '@signalapp/mute-state-change') return shims.muteStateChange;
    if (source === '@signalapp/types') return shims.signalTypes;
    if (
      source.endsWith('createApp.preload.tsx') ||
      source.endsWith('createApp.preload')
    ) {
      return shims.createApp;
    }
    if (
      source.endsWith('Emojify.dom.tsx') ||
      source.endsWith('Emojify.dom')
    ) {
      return shims.emojify;
    }
    if (importer && source.includes('preload_test.preload.ts')) {
      return { id: source, external: true };
    }
    return null;
  },
};

const shared = {
  platform: 'node',
  external: nativeExternal,
  plugins: [aizomeAliasPlugin],
  transform: {
    jsx: 'react-jsx',
    define: {
      'process.env.IS_BUNDLED': 'true',
      'process.env.NODE_ENV': '"production"',
    },
  },
};

export default defineConfig([
  // 1. Main bridge process (RPC + MainSQL + attachments)
  {
    ...shared,
    input: resolve(here, 'bridge.ts'),
    output: {
      format: 'cjs',
      file: resolve(here, 'dist/core.cjs'),
      exports: 'named',
      codeSplitting: false,
    },
  },
  // 2. Official Signal-Desktop preload core (tree-shaken without React UI)
  {
    ...shared,
    input: resolve(here, 'preload-entry.ts'),
    output: {
      format: 'cjs',
      file: resolve(here, 'dist/preload-core.cjs'),
      exports: 'named',
      codeSplitting: false,
    },
  },
  // 3. Official Signal-Desktop SQLCipher worker thread
  {
    ...shared,
    input: resolve(repoRoot, 'ts/sql/mainWorker.node.ts'),
    output: {
      format: 'cjs',
      file: resolve(here, 'dist/bundles/workers/sql.js'),
      exports: 'named',
      codeSplitting: false,
    },
  },
]);
