# Aizu Architecture & Maintainer Guide

## Repository Strategy (Pure-Rust Single-Binary Client)

Aizu lives entirely under `aizome/` inside a fork of `signalapp/Signal-Desktop` (`bitemyapp/Signal-Desktop`, branch `aizome`, based on upstream tag `v8.37.0`), consuming upstream's `.proto` schemas (`protos/*.proto`) directly via `prost-build` without modifying any upstream Signal-Desktop files.

There is **zero Node.js, zero V8, zero Electron, and zero JavaScript** at build time or runtime. The entire client compiles to a single native Rust binary (`aizome-aizu`).

## System Boundaries

```
┌─────────────────────────────────────────────────────────────────────────┐
│ aizome-aizu (Single-process pure Rust, native Wayland via aizome-kit)   │
│  ├─ crates/aizu-app      Elm UI, timeline, composer, inspector, QR      │
│  ├─ crates/aizu-keyring  Multi-source Secret Service / KWallet /        │
│  │                       Chromium os_crypt v10/v11 verifier & backups   │
│  ├─ crates/aizu-protocol Shared typed UI models, events, and errors     │
│  └─ crates/aizu-core     In-process pure-Rust Signal engine:            │
│      ├─ signalapp/libsignal (v0.108.0): libsignal-protocol,             │
│      │  libsignal-net, libsignal-net-chat, libsignal-bridge-types,      │
│      │  libsignal-provisioning, zkgroup                                 │
│      ├─ rusqlite (system libsqlcipher) + native FTS5 `signal_tokenizer` │
│      │  reading & writing Signal-Desktop's `sql/db.sqlite` directly     │
│      ├─ Attachment V2 AES-256-CBC + HMAC-SHA256 local & CDN2/CDN3 I/O   │
│      ├─ Pure-Rust 1:1 RingRTC V4 voice & video calls (X25519/HKDF,      │
│      │  RFC 7714 SRTP/SRTCP PLI/FIR, ICE/TURN, Opus+PipeWire, VP8+V4L2) │
│      └─ Compact 2-thread Tokio runtime for live WebSocket & send fanout │
└─────────────────────────────────────────────────────────────────────────┘
```

### Why Pure-Rust In-Process `aizu-core`?

1. **Tiny memory footprint (~25–45 MiB RSS vs ~500+ MiB with Node/V8)**: Eliminating the Node 24 child process and V8 heap cuts steady-state memory usage by more than an order of magnitude.
2. **Instant startup & crisp shutdown (< 150 ms)**: No child process spawning, no Unix-socket RPC handshake, and no multi-second shutdown timeouts — closing the window sends a bounded WebSocket close, checkpoints the SQLCipher WAL, and exits immediately.
3. **Official Signal cryptography & transport**: All Signal Protocol sessions (PQXDH / Double Ratchet / Sender Keys / Sealed Sender v1 & v2), Group v2 credentials (`zkgroup`), and authenticated WebSocket connections (`libsignal-net` + `libsignal-net-chat`) come directly from official upstream `signalapp/libsignal`.
4. **Full Signal-Desktop profile compatibility & non-wedging guarantee**: `aizu-core` opens existing `~/.config/Signal/sql/db.sqlite` SQLCipher databases and `attachments.noindex/` V2 encrypted blobs directly, registers a compatible `signal_tokenizer` FTS5 tokenizer for `messages_fts` triggers, verifies the SQLCipher key cryptographically in Rust *before* opening, enforces strict D-Bus timeouts (`zbus` `method_timeout`), and skips inactive `kwalletd6` without activating it.

## Keyring Security Model (`crates/aizu-keyring`)

- **Memory safety**: Decrypted SQLCipher hex keys are wrapped in `SecretHexKey` (`zeroize::ZeroizeOnDrop`), with redacted `Debug` and `Display` implementations. Raw keys are never logged, never passed on command-line arguments, and stay strictly in-process.
- **Multi-source probing**:
  1. `org.aizome.Aizu` (Aizu's own Secret Service binding, if saved by the user)
  2. All unlocked Secret Service collections for `org.qt.keychain` (`server="Chromium Keys"`, `user="Chromium Safe Storage"`) — recovers sessions migrated from KDE/KWallet into GNOME Keyring's `login` collection
  3. Secret Service `chrome_libsecret_os_crypt_password_v2` (`chromium`, `chrome`, `signal`) and generic Safe Storage labels
  4. Active `org.kde.kwalletd6` / `org.kde.kwalletd5` (checked via `org.freedesktop.DBus.NameHasOwner` first so missing daemons are never auto-activated or waited on)
  5. Chromium `v10` (`peanuts`) fallback and legacy plaintext `config.json` `key`
- **Pre-migration safety backup**: Before opening an existing `db.sqlite`, `aizu_keyring::backup::ensure_safety_backup` writes an idempotent `0600` copy of `db.sqlite` (+ WAL/SHM if present) and `config.json` into `~/.local/state/aizome/aizu/backups/`.

## Principled `aizome-kit` Extensions (`sekka` branch `feat/aizome-kit-messaging`)

Rather than hacking around toolkit gaps in app code, general-purpose messaging primitives were added cleanly to `aizome-kit`:

- **`Scroll` (`src/widgets/scroll.rs`)**: `ScrollEdges { at_bottom, near_top, overflow_y }`, `stick_to_bottom(bool)`, `scroll_to_bottom(u64)`, `preserve_top_prepend(u64)` (delta-adjusted scroll preservation when prepending older history), edge-transition-only `on_edge_change(...)`, and hit-testing priority for the scrollbar track/thumb over full-width clickable rows.
- **`TextEditor` (`src/widgets/text_editor.rs`)**: `submit_on_return(Msg)` (Enter submits, Shift+Enter inserts newline, IME preedit respected), `auto_height(min, max)`, `on_escape(Msg)`, `on_up_when_empty(Msg)`, and `on_paste_non_text(Msg)` (for clipboard image paste).
- **`RichText` (`src/text.rs`)**: `Span::link(target)` and `on_link(Msg)`: links that take clicks on any of their wrapped lines, while presses beside them, right clicks and `⌃`-clicks go to what's around the text.
- **`Container` (`src/widgets/layout.rs`)**: `left_bar(Edge, f64)` hashed independently of `.border(..)`.
- **Icons (`icons/lucide/`)**: Added ISC Lucide SVGs `check-check`, `paperclip`, `smile`, `reply`, and `forward`.

## Verification

- **`aizu-keyring` unit tests**: AES-128-CBC/PBKDF2 `v11` round-trip, `SecretHexKey` debug redaction, Qt/KWallet vs wrong libsecret disambiguation, multi-profile chooser requirement, and idempotent backup.
- **`aizu-core` unit & E2E tests (`native_core_e2e`)**: Padding and Attachment V2 AES-256-CBC + HMAC-SHA256 round-trip/tamper detection, SQLCipher DB bootstrap, `BadDatabaseKey` rejection, FTS5 `signal_tokenizer` search, `mark_read` persistence across restart, RSS metrics, and fast shutdown.
- **`aizu-app` headless UI & exact damage suite (`tests/app.rs`)**: Full interactive workflow test, exact incremental damage oracle (`differing_pixels == 0`), visual audit across Night & Day themes, and conversation-switch layout benchmarks well under Aizome's 4 ms frame budget.
