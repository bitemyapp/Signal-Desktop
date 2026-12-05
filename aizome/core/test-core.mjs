// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Automated integration test for the headless Signal-Desktop core daemon:
// 1. Boots fresh SQLCipher profile in pure Node 24 over private Unix socket.
// 2. Verifies init, listConversations, getMetrics, clean shutdown (exit 0).
// 3. Reopens the same DB with a WRONG key and verifies immediate SQLITE_NOTADB.
// 4. Reopens the same DB with the RIGHT key and verifies clean reopen.

import { spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as readline from 'node:readline';
import assert from 'node:assert/strict';

const repoRoot = path.resolve(import.meta.dirname, '..', '..');
const coreScript = path.join(repoRoot, 'aizome', 'core', 'dist', 'core.cjs');

async function runSession(fn) {
  const sockDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aizu-test-sock-'));
  const sockPath = path.join(sockDir, 'core.sock');
  let child;
  const server = net.createServer();

  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(sockPath, resolve);
    });

    const connPromise = new Promise(resolve => server.once('connection', resolve));
    child = spawn(
      process.execPath,
      [coreScript, '--socket', sockPath, '--assets-root', repoRoot],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    const stderr = [];
    child.stderr.on('data', chunk => stderr.push(chunk.toString()));

    const conn = await connPromise;
    const rl = readline.createInterface({ input: conn });
    let nextId = 1;
    const pending = new Map();
    const events = [];
    let helloResolve;
    const helloPromise = new Promise(r => (helloResolve = r));

    rl.on('line', line => {
      const msg = JSON.parse(line);
      if (msg.event) {
        events.push(msg);
        if (msg.event === 'hello') helloResolve(msg.data);
      } else if (pending.has(msg.id)) {
        const { resolve } = pending.get(msg.id);
        pending.delete(msg.id);
        resolve(msg);
      }
    });

    const rpc = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = nextId++;
        const t = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`RPC ${method} timed out; stderr=${stderr.join('')}`));
        }, 25_000);
        pending.set(id, {
          resolve: res => {
            clearTimeout(t);
            resolve(res);
          },
        });
        conn.write(`${JSON.stringify({ id, method, params })}\n`);
      });

    await helloPromise;
    await fn({ rpc, events, child });
    const exitCode = await new Promise(resolve => {
      if (child.exitCode !== null) return resolve(child.exitCode);
      child.once('exit', code => resolve(code));
      setTimeout(() => {
        child.kill('SIGKILL');
        resolve(-1);
      }, 5000);
    });
    return { exitCode, stderr: stderr.join('') };
  } finally {
    try {
      server.close();
    } catch {}
    try {
      if (child && child.exitCode === null) child.kill('SIGKILL');
    } catch {}
    fs.rmSync(sockDir, { recursive: true, force: true });
  }
}

const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aizu-profile-'));
const goodKey = crypto.randomBytes(32).toString('hex');
const badKey = crypto.randomBytes(32).toString('hex');

try {
  // 1. Create fresh encrypted DB
  const s1 = await runSession(async ({ rpc }) => {
    const init = await rpc('init', { profileDir, hexKey: goodKey, offlineOnly: true });
    assert.equal(init.ok, true, `init failed: ${JSON.stringify(init)}`);
    assert.equal(init.result.status, 'unlinked');
    assert.equal(init.result.signalVersion, '8.37.0');

    const list = await rpc('listConversations');
    assert.equal(list.ok, true);
    assert.deepEqual(list.result.conversations, []);

    const metrics = await rpc('getMetrics');
    assert.equal(metrics.ok, true);
    console.log(
      `[test-core] PASS step 1: fresh boot ok, RSS=${Math.round(metrics.result.rssBytes / (1024 * 1024))} MiB`
    );

    const sd = await rpc('shutdown');
    assert.equal(sd.ok, true);
  });
  assert.equal(s1.exitCode, 0, `expected clean exit 0, got ${s1.exitCode}`);

  // 2. Wrong key must fail fast with SQLITE_NOTADB without hanging
  const s2 = await runSession(async ({ rpc }) => {
    const t0 = Date.now();
    const init = await rpc('init', { profileDir, hexKey: badKey, offlineOnly: true });
    const dt = Date.now() - t0;
    assert.equal(init.ok, false, 'wrong key must fail');
    assert.equal(init.error.code, 'SQLITE_NOTADB', `unexpected error: ${JSON.stringify(init.error)}`);
    console.log(`[test-core] PASS step 2: wrong key cleanly rejected (${init.error.code}) in ${dt}ms`);
    const sd = await rpc('shutdown');
    assert.equal(sd.ok, true);
  });
  assert.equal(s2.exitCode, 0);

  // 3. Correct key reopens existing encrypted DB cleanly
  const s3 = await runSession(async ({ rpc }) => {
    const init = await rpc('init', { profileDir, hexKey: goodKey, offlineOnly: true });
    assert.equal(init.ok, true, `reopen failed: ${JSON.stringify(init)}`);
    console.log(`[test-core] PASS step 3: existing encrypted DB reopened cleanly`);
    const sd = await rpc('shutdown');
    assert.equal(sd.ok, true);
  });
  assert.equal(s3.exitCode, 0);

  console.log('[test-core] ALL HEADLESS CORE TESTS PASSED');
} finally {
  fs.rmSync(profileDir, { recursive: true, force: true });
}
