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
  - `❖N` — New Chat (Signal `@username.01` / ACI lookup or New Group v2)
  - `❖K` — Quick Switcher across all conversations
  - `❖F` — Search inside the active conversation
  - `⇧❖F` — Full-text search across all messages
  - `❖I` — Toggle Details, Disappearing Messages, Group Actions & Safety Number inspector
  - `❖1`–`❖4` — Filter All / Unread / Groups / Archived chats
  - `❖↑` / `❖↓` — Previous / Next conversation
  - `Enter` sends, `⇧Enter` inserts a newline, `↑` in an empty composer edits your last sent message, `⎋` cancels reply/edit or closes overlays, and `❖V` pastes clipboard images directly as attachments.
  - Supports rich text (`**bold**`, `*italic*`, `~~strike~~`, `` `code` ``, `||spoiler||`), `@mention` autocomplete in groups, message forwarding, message-request Accept/Delete/Block, disappearing-message auto-expiry, and native Ogg Opus voice-note recording & inline playback.
  - Web addresses in messages are links that open in your browser: the same ones Signal Desktop makes, leaving out those made to look like another site.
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

- **Voice and video calls** (1:1 RingRTC V4 and Group v2 SFU calls) are implemented natively in pure Rust (X25519 + HKDF-SHA256 key exchange, RFC 7714 `AEAD_AES_256_GCM` / `AEAD_AES_128_GCM` SRTP/SRTCP with PLI/FIR, RingRTC ratcheting E2EE group media frames, dual-stack IPv4/IPv6 ICE + UDP/TCP/TLS TURN relay fallback, Opus 48 kHz mono VOIP + PipeWire audio mixing, `libvpx` VP8 + V4L2 camera capture, Wayland `xdg-desktop-portal` ScreenCast screen sharing, and in-call PipeWire/V4L2 device selection). **Call links** are not yet supported.
- **Standalone first-time QR device linking** is supported directly in-process via `libsignal-provisioning` (`PUT /v1/devices/link`, Signal + Kyber-1024 prekey generation, automatic low-prekey replenishment over gRPC, encrypted SQLCipher profile bootstrap, and primary-device sync for Contacts/Blocked/Configuration/Verified/MessageRequestResponse). Existing Signal Desktop profiles (`~/.config/Signal`) can still be unlocked and reused directly without re-linking.
- **View-once media** shows a safe tombstone prompting you to open it on your phone.
- **Stories**, **Storage Service sync**, **polls**, and **sticker-pack browsing** are not yet surfaced in the main chat workspace.
