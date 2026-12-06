# Aizu 合図 — Native Signal Client for Aizome & Sekka

**Aizu** (`aizome-aizu`) is a pure-Rust native Wayland Signal client built for Aizome and Sekka on `aizome-kit`, backed directly in-process by official `signalapp/libsignal` (`libsignal-protocol`, `libsignal-net`, `libsignal-net-chat`, `zkgroup`) and `rusqlite` (system `libsqlcipher`) — with zero Electron, zero Chromium, zero Node.js, and zero React DOM.

## Experience

- **Instant startup, native feel**: Native Wayland window with Aizome's Night, Day, and High Contrast themes, global menu bar, crisp monospace metadata, and sub-millisecond layout updates.
- **Reuses your existing Signal Desktop session**: Aizu automatically inspects `~/.config/Signal` (and Signal Beta / Flatpak / custom profiles) and checks all available desktop keyrings (GNOME Keyring / Secret Service, Qt Keychain / KWallet-bridged entries, Chromium libsecret, and active KWallet6/5) with strict D-Bus timeouts so it never wedges on startup.
  - When exactly one profile and one cryptographically verified key match, Aizu opens straight into your chats without re-linking a new device.
  - When multiple profiles or multiple distinct keyring sources are detected — or when a collection is locked — Aizu opens an interactive **Keyring & Profile Chooser** showing verification status and letting you unlock or decide.
  - You can open the chooser anytime with `aizome-aizu --choose-keyring` or **Settings → Keyring**.
- **Non-destructive safety**: Aizu never rewrites Signal Desktop's `config.json` keyring metadata and automatically saves a `0600` pre-migration snapshot of `db.sqlite` to `~/.local/state/aizome/aizu/backups/` before first opening an existing profile.
- **Keyboard-first messaging**:
  - `❖K` — Quick Switcher across all conversations
  - `❖F` — Search inside the active conversation
  - `⇧❖F` — Full-text search across all messages
  - `❖I` — Toggle Details & Safety Number inspector
  - `❖1`–`❖4` — Filter All / Unread / Groups / Archived chats
  - `❖↑` / `❖↓` — Previous / Next conversation
  - `Enter` sends, `⇧Enter` inserts a newline, `↑` in an empty composer edits your last sent message, `⎋` cancels reply/edit or closes overlays, and `❖V` pastes clipboard images directly as attachments.
- **Built-in offline preview**: Run `aizome-aizu --demo` to explore the full interface with synthetic data without touching any profile or keyring.

## Usage

```bash
aizome-aizu                  # Start normally (auto-unlocks unambiguous existing profile)
aizome-aizu --choose-keyring # Always show the multi-source keyring & profile chooser
aizome-aizu --profile DIR    # Open a specific Signal profile directory
aizome-aizu --offline        # Open local encrypted database without connecting to Signal
aizome-aizu --demo           # Launch offline UI demo with synthetic conversations
```

## Current Limits

- **1:1 Signal voice and video calls** are implemented natively in pure Rust (RingRTC V4 signaling, X25519 + HKDF-SHA256 key exchange, RFC 7714 `AEAD_AES_256_GCM` SRTP/SRTCP with PLI/FIR, ICE/STUN/TURN, Opus 48 kHz mono VOIP + PipeWire full-duplex audio, and `libvpx` VP8 + V4L2 camera capture). **Group calls** and **screen sharing** are not yet supported; those should be answered on a phone or secondary device.
- **View-once media** shows a safe tombstone prompting you to open it on your phone.
- **Stories** are not surfaced in the main chat workspace.
- **First-time standalone QR device linking** is not yet completed; Aizu currently requires an existing linked Signal Desktop profile (`~/.config/Signal`), which it unlocks and reuses directly without re-linking.
