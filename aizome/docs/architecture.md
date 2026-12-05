# Aizu Architecture & Maintainer Guide

## Repository Strategy (Zero-Conflict Upstream Fork)

Aizu lives entirely under `aizome/` inside a fork of `signalapp/Signal-Desktop` (`bitemyapp/Signal-Desktop`, branch `aizome`, based on upstream tag `v8.37.0`). **Zero upstream Signal-Desktop files are modified.**

To pull upstream Signal security and protocol updates:

```bash
git fetch upstream --tags
git merge v8.38.0          # Clean merge: no upstream files are touched by Aizu
pnpm install --ignore-scripts --frozen-lockfile
pnpm run build:protobuf && pnpm run get-expire-time && pnpm run build:compact-locales && pnpm run build:emoji-data
./node_modules/.bin/rolldown -c aizome/core/rolldown.config.mjs
node aizome/core/test-core.mjs
```

## System Boundaries

```
┌─────────────────────────────────────────────────────────────────────────┐
│ aizome-aizu (Rust, native Wayland via aizome-kit + sidestep-ui)         │
│  ├─ crates/aizu-app      Elm UI, timeline, composer, inspector, QR      │
│  ├─ crates/aizu-keyring  Multi-source Secret Service / KWallet /        │
│  │                       Chromium os_crypt v10/v11 verifier & backups   │
│  └─ crates/aizu-protocol Typed JSON-RPC client & process supervisor     │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ Private 0600 Unix socket ($XDG_RUNTIME_DIR)
                                │ Unlinked immediately after accept()
┌───────────────────────────────▼─────────────────────────────────────────┐
│ aizome/core/dist/core.cjs (Node 24 headless, bundled with Rolldown)     │
│  ├─ Shims: DOM, Electron IPC/app/safeStorage, React mount boundary,     │
│  │         RingRTC stubs (tree-shakes entire React UI & Electron out)   │
│  ├─ Official Signal-Desktop v8.37.0 backend:                            │
│  │    MainSQL worker pool, ConversationController, MessageCache,        │
│  │    MessageReceiver, SendMessage, StorageService, ProfileService      │
│  └─ Unmodified N-API native addons:                                     │
│       @signalapp/libsignal-client, @signalapp/sqlcipher                 │
└─────────────────────────────────────────────────────────────────────────┘
```

### Why Headless Signal-Desktop Core?

1. **Immediate protocol parity & security updates**: Upstream Signal ships breaking protocol, group v2, sealed sender, PQXDH/SPQR, and SQLCipher schema migrations frequently. Bundling upstream's own TypeScript services and N-API addons guarantees 100% database and wire compatibility with zero protocol reimplementation drift.
2. **Zero Chromium / Electron overhead**: `aizome/core/rolldown.config.mjs` aliases `react-dom/client` and `ts/components/createApp` at the React mount boundary, eliminating Electron, Chromium GPU/compositor processes, and the entire React component tree while keeping Signal's backend services intact.
3. **Hard non-wedging guarantee**: Unlike Electron's `signal-desktop` — which feeds an empty/wrong password to SQLCipher when `safeStorageBackend` mismatches the active keyring daemon and then crashes mid-startup with an uncloseable blank window — Aizu verifies the SQLCipher key cryptographically in Rust *before* launching the core, enforces strict D-Bus timeouts (`zbus` `method_timeout`), skips inactive `kwalletd6` without activating it, and surfaces `SQLITE_NOTADB` cleanly in ~250 ms if a key fails.

## Keyring Security Model (`crates/aizu-keyring`)

- **Memory safety**: Decrypted SQLCipher hex keys are wrapped in `SecretHexKey` (`zeroize::ZeroizeOnDrop`), with redacted `Debug` and `Display` implementations. Raw keys are never logged, never passed on command-line arguments, and only transmitted over the private `0600` Unix domain socket (`init` RPC) after the listener path has been unlinked.
- **Multi-source probing**:
  1. `org.aizome.Aizu` (Aizu's own Secret Service binding, if saved by the user)
  2. All unlocked Secret Service collections for `org.qt.keychain` (`server="Chromium Keys"`, `user="Chromium Safe Storage"`) — recovers sessions migrated from KDE/KWallet into GNOME Keyring's `login` collection
  3. Secret Service `chrome_libsecret_os_crypt_password_v2` (`chromium`, `chrome`, `signal`) and generic Safe Storage labels
  4. Active `org.kde.kwalletd6` / `org.kde.kwalletd5` (checked via `org.freedesktop.DBus.NameHasOwner` first so missing daemons are never auto-activated or waited on)
  5. Chromium `v10` (`peanuts`) fallback and legacy plaintext `config.json` `key`
- **Pre-migration safety backup**: Before opening an existing `db.sqlite`, `aizu_keyring::backup::ensure_safety_backup` writes an idempotent `0600` copy of `db.sqlite` (+ WAL/SHM if present) and `config.json` into `~/.local/state/aizome/aizu/backups/`.

## Principled `aizome-kit` Extensions (`sekka` branch `feat/aizome-kit-messaging`)

Rather than hacking around toolkit gaps in app code, general-purpose messaging primitives were added cleanly to `aizome-kit`:

- **`Scroll` (`src/widgets/scroll.rs`)**: `ScrollEdges { at_bottom, near_top, overflow_y }`, `stick_to_bottom(bool)`, `scroll_to_bottom(u64)`, `preserve_top_prepend(u64)` (delta-adjusted scroll preservation when prepending older history), and edge-transition-only `on_edge_change(...)` (zero per-pixel rebuilds).
- **`TextEditor` (`src/widgets/text_editor.rs`)**: `submit_on_return(Msg)` (Enter submits, Shift+Enter inserts newline, IME preedit respected), `auto_height(min, max)`, `on_escape(Msg)`, `on_up_when_empty(Msg)`, and `on_paste_non_text(Msg)` (for clipboard image paste).
- **`Container` (`src/widgets/layout.rs`)**: `left_bar(Edge, f64)` hashed independently of `.border(..)`.
- **Icons (`icons/lucide/`)**: Added ISC Lucide SVGs `check-check`, `paperclip`, `smile`, `reply`, and `forward`.

## Verification & Benchmarks

- **`aizome-kit` unit & widget suite**: 69 tests passing, `clippy --all-targets -- -D warnings` clean.
- **`aizu-keyring` unit tests**: 5 tests passing (AES-128-CBC/PBKDF2 `v11` round-trip, `SecretHexKey` debug redaction, Qt/KWallet vs wrong libsecret disambiguation, multi-profile chooser requirement, idempotent backup).
- **`aizu-protocol` real Node core E2E (`core_e2e`)**: Spawns `core.cjs` over private Unix socket, initializes SQLCipher, verifies `list_conversations` + `get_metrics`, verifies `BadDatabaseKey` (`SQLITE_NOTADB`) rejection in ~250 ms, and confirms clean reopen + WAL-checkpointing shutdown.
- **`aizu-app` headless UI & exact damage suite (`tests/app.rs`)**: Full interactive workflow test, exact incremental damage oracle (`differing_pixels == 0`), visual audit across Night & Day themes, and conversation-switch layout benchmarks well under Aizome's 4 ms frame budget.
