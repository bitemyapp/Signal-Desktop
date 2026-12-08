//! Pure-Rust Signal Voice Notes:
//! - RFC 7845 Ogg Opus muxer & demuxer using `libopus` (`OpusVoiceEncoder` / `OpusVoiceDecoder`)
//! - Live PipeWire microphone voice-note recorder with real-time duration & waveform levels
//! - Live PipeWire voice-note playback with play/pause/stop & position events

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use aizu_protocol::{CoreError, CoreEvent, VoicePlaybackState, VoiceRecordingState};
use pipewire as pw;
use pw::spa;

use crate::call::audio::{OPUS_FRAME_SAMPLES, OpusVoiceDecoder, OpusVoiceEncoder, SAMPLE_RATE};
use crate::db::core_err;

type EventCb = Arc<dyn Fn(CoreEvent) + Send + Sync>;

// ---------------------------------------------------------------------------
// RFC 3533 Ogg CRC-32 (polynomial 0x04C11DB7, non-reflected, init 0, no final xor)
// ---------------------------------------------------------------------------

fn ogg_crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn ogg_crc32(data: &[u8]) -> u32 {
    ogg_crc32_update(0, data)
}

fn verify_ogg_page_crc(page: &[u8]) -> bool {
    if page.len() < 27 {
        return false;
    }
    let expected = u32::from_le_bytes([page[22], page[23], page[24], page[25]]);
    let crc = ogg_crc32_update(0, &page[..22]);
    let crc = ogg_crc32_update(crc, &[0, 0, 0, 0]);
    let crc = ogg_crc32_update(crc, &page[26..]);
    crc == expected
}

fn write_ogg_page(
    out: &mut Vec<u8>,
    header_type: u8,
    granule_pos: u64,
    serial: u32,
    seq: u32,
    packets: &[&[u8]],
) {
    let mut lace = Vec::new();
    let mut body_len = 0usize;
    for pkt in packets {
        body_len += pkt.len();
        let mut rem = pkt.len();
        while rem >= 255 {
            lace.push(255u8);
            rem -= 255;
        }
        lace.push(rem as u8);
    }

    let page_start = out.len();
    out.extend_from_slice(b"OggS");
    out.push(0); // stream_structure_version
    out.push(header_type);
    out.extend_from_slice(&granule_pos.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder at page_start + 22
    out.push(lace.len() as u8);
    out.extend_from_slice(&lace);
    out.reserve(body_len);
    for pkt in packets {
        out.extend_from_slice(pkt);
    }
    let crc = ogg_crc32(&out[page_start..]);
    out[page_start + 22..page_start + 26].copy_from_slice(&crc.to_le_bytes());
}

/// Encode 48 kHz mono `f32` PCM samples into a valid RFC 7845 Ogg Opus stream.
pub fn encode_ogg_opus(pcm_48k_mono: &[f32]) -> Result<Vec<u8>, String> {
    let mut enc = OpusVoiceEncoder::new()?;
    let serial: u32 = rand::random();
    let pre_skip: u16 = 312;

    // 1. OpusHead identification header (19 bytes)
    let mut opus_head = Vec::with_capacity(19);
    opus_head.extend_from_slice(b"OpusHead");
    opus_head.push(1); // version
    opus_head.push(1); // channels = mono
    opus_head.extend_from_slice(&pre_skip.to_le_bytes());
    opus_head.extend_from_slice(&(SAMPLE_RATE as u32).to_le_bytes());
    opus_head.extend_from_slice(&0i16.to_le_bytes()); // output gain
    opus_head.push(0); // channel mapping family 0

    // 2. OpusTags comment header
    let vendor = b"aizu-opus";
    let mut opus_tags = Vec::with_capacity(16 + vendor.len());
    opus_tags.extend_from_slice(b"OpusTags");
    opus_tags.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    opus_tags.extend_from_slice(vendor);
    opus_tags.extend_from_slice(&0u32.to_le_bytes()); // 0 user comments

    let mut out = Vec::with_capacity((pcm_48k_mono.len() / 10).max(512));
    write_ogg_page(&mut out, 0x02, 0, serial, 0, &[&opus_head]); // BOS
    write_ogg_page(&mut out, 0x00, 0, serial, 1, &[&opus_tags]);

    let mut seq = 2u32;
    let mut granule: u64 = 0;
    let total_samples = pcm_48k_mono.len();
    // RFC 7845 §4.4: append `pre_skip` trailing silent samples so encoder lookahead
    // flushes the tail cleanly, and set the EOS granule position to `total_samples + pre_skip`.
    let padded_total = total_samples + usize::from(pre_skip);
    let eos_granule = padded_total as u64;
    let mut offset = 0usize;
    let mut frame_buf = vec![0.0f32; OPUS_FRAME_SAMPLES];

    // Emit at least one frame even for very short recordings.
    let total_frames = padded_total.div_ceil(OPUS_FRAME_SAMPLES).max(1);
    for frame_idx in 0..total_frames {
        frame_buf.fill(0.0);
        let avail = total_samples.saturating_sub(offset).min(OPUS_FRAME_SAMPLES);
        if avail > 0 {
            frame_buf[..avail].copy_from_slice(&pcm_48k_mono[offset..offset + avail]);
        }
        offset += OPUS_FRAME_SAMPLES;
        let pkt = enc.encode(&frame_buf)?;
        granule += OPUS_FRAME_SAMPLES as u64;
        let is_last = frame_idx + 1 == total_frames;
        let hdr_type = if is_last { 0x04 } else { 0x00 }; // EOS on last page
        let page_granule = if is_last { eos_granule.min(granule) } else { granule };
        write_ogg_page(&mut out, hdr_type, page_granule, serial, seq, &[&pkt]);
        seq += 1;
    }

    Ok(out)
}

/// Decode an RFC 7845 Ogg Opus byte stream into 48 kHz mono `f32` PCM samples and duration in ms.
pub fn decode_ogg_opus(bytes: &[u8]) -> Result<(Vec<f32>, u64), String> {
    const MAX_OPUS_PACKET_BYTES: usize = 16_384;
    if bytes.len() < 27 || &bytes[..4] != b"OggS" {
        return Err("Not an Ogg Opus container".into());
    }
    let mut dec = OpusVoiceDecoder::new()?;
    let mut pcm_out = Vec::new();
    let mut pos = 0usize;
    let mut pre_skip = 0usize;
    let mut eos_granule: Option<u64> = None;
    let mut cur_pkt = Vec::new();

    while pos + 27 <= bytes.len() {
        if &bytes[pos..pos + 4] != b"OggS" {
            break;
        }
        let header_type = bytes[pos + 5];
        let granule_pos = u64::from_le_bytes([
            bytes[pos + 6],
            bytes[pos + 7],
            bytes[pos + 8],
            bytes[pos + 9],
            bytes[pos + 10],
            bytes[pos + 11],
            bytes[pos + 12],
            bytes[pos + 13],
        ]);
        let n_segs = bytes[pos + 26] as usize;
        let seg_start = pos + 27;
        let data_start = seg_start + n_segs;
        if data_start > bytes.len() {
            return Err("Truncated Ogg page header".into());
        }
        let seg_table = &bytes[seg_start..data_start];
        let body_len: usize = seg_table.iter().map(|&b| usize::from(b)).sum();
        let page_end = data_start
            .checked_add(body_len)
            .ok_or_else(|| "Ogg page size overflow".to_owned())?;
        if page_end > bytes.len() {
            return Err("Truncated Ogg page body".into());
        }
        if !verify_ogg_page_crc(&bytes[pos..page_end]) {
            return Err("Invalid Ogg page CRC-32".into());
        }
        if (header_type & 0x04) != 0 && granule_pos != u64::MAX {
            eos_granule = Some(granule_pos);
        }

        let mut cursor = data_start;
        for &seg_len in seg_table {
            let sl = seg_len as usize;
            if cur_pkt.len().saturating_add(sl) > MAX_OPUS_PACKET_BYTES {
                return Err("Ogg Opus packet exceeds 16 KiB limit".into());
            }
            cur_pkt.extend_from_slice(&bytes[cursor..cursor + sl]);
            cursor += sl;

            if seg_len < 255 {
                // Packet complete!
                if cur_pkt.starts_with(b"OpusHead") && cur_pkt.len() >= 12 {
                    pre_skip = u16::from_le_bytes([cur_pkt[10], cur_pkt[11]]) as usize;
                } else if cur_pkt.starts_with(b"OpusTags") {
                    // Metadata header; skip.
                } else if !cur_pkt.is_empty() {
                    if let Ok(samples) = dec.decode(&cur_pkt) {
                        pcm_out.extend_from_slice(&samples);
                    }
                }
                cur_pkt.clear();
            }
        }
        pos = page_end;
    }

    // Apply RFC 7845 §4.4 EOS granule end-trimming before removing `pre_skip`.
    if let Some(end_g) = eos_granule
        && let Ok(end_samples) = usize::try_from(end_g)
        && end_samples < pcm_out.len()
    {
        pcm_out.truncate(end_samples);
    }
    if pre_skip > 0 {
        let trim = pre_skip.min(pcm_out.len());
        pcm_out.drain(..trim);
    }
    let duration_ms = ((pcm_out.len() as u64) * 1000) / (SAMPLE_RATE as u64);
    Ok((pcm_out, duration_ms))
}

// ---------------------------------------------------------------------------
// Fixed-capacity RT-safe PCM ring buffer (zero allocation on PipeWire RT thread)
// ---------------------------------------------------------------------------

struct FixedPcmRing {
    buf: Vec<f32>,
    read: usize,
    write: usize,
    len: usize,
}

impl FixedPcmRing {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: vec![0.0; cap.max(1)],
            read: 0,
            write: 0,
            len: 0,
        }
    }

    fn push_sample(&mut self, s: f32) {
        let cap = self.buf.len();
        if self.len == cap {
            self.read = (self.read + 1) % cap;
            self.len -= 1;
        }
        self.buf[self.write] = s;
        self.write = (self.write + 1) % cap;
        self.len += 1;
    }

    fn drain_into(&mut self, out: &mut Vec<f32>) -> usize {
        let cap = self.buf.len();
        let count = self.len;
        out.reserve(count);
        for _ in 0..count {
            out.push(self.buf[self.read]);
            self.read = (self.read + 1) % cap;
        }
        self.len = 0;
        count
    }
}

// ---------------------------------------------------------------------------
// PipeWire Voice Note Recorder & Player
// ---------------------------------------------------------------------------

/// RAII token tracking an in-flight submitted voice-note encode + SQLCipher draft persist so
/// `NativeCore::shutdown()` waits for the recording to be durably persisted BEFORE `net.stop()`
/// invalidates the account epoch or closes SQLCipher!
pub struct VoiceFinishGuard {
    tracker: Arc<(Mutex<usize>, Condvar)>,
}

impl Drop for VoiceFinishGuard {
    fn drop(&mut self) {
        if let Ok(mut n) = self.tracker.0.lock() {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.tracker.1.notify_all();
            }
        }
    }
}

/// RAII guard tracking an active QR device-linking flow so `start_recording` and `start_linking`
/// are mutually exclusive even across PipeWire startup windows (Round 21 H8).
pub struct VoiceLinkingGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for VoiceLinkingGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct StartingRecordingGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for StartingRecordingGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ActiveRecorder {
    recording_id: u64,
    conversation_id: String,
    /// Normalized ACI captured under `db_arc.lock()` when `start_recording` began, so a finish
    /// worker waking after an account switch NEVER attributes Account A's audio to Account B!
    owner_aci: Option<String>,
    quit_tx: pw::channel::Sender<()>,
    capture_closed: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    discard_on_stop: Arc<AtomicBool>,
    capture_dead: Arc<AtomicBool>,
    capture_error: Arc<Mutex<Option<String>>>,
    recovered_once: Arc<AtomicBool>,
    pw_thread: Option<std::thread::JoinHandle<()>>,
    drain_thread: Option<std::thread::JoinHandle<()>>,
    samples: Arc<Mutex<Vec<f32>>>,
    account_epoch: u64,
}

/// Owned active recording handle detached synchronously from `VoiceNoteManager` on Finish, so a
/// subsequent `start_recording` for a second voice note can NEVER cancel or destroy the submitted one!
pub struct TakenVoiceRecording {
    rec: ActiveRecorder,
    finish_guard: Option<VoiceFinishGuard>,
}

impl TakenVoiceRecording {
    pub fn conversation_id(&self) -> &str {
        &self.rec.conversation_id
    }

    pub fn owner_aci(&self) -> Option<&str> {
        self.rec.owner_aci.as_deref()
    }

    pub fn account_epoch(&self) -> u64 {
        self.rec.account_epoch
    }

    pub fn recording_id(&self) -> u64 {
        self.rec.recording_id
    }

    pub fn take_finish_guard(&mut self) -> Option<VoiceFinishGuard> {
        self.finish_guard.take()
    }
}

pub enum EncodedVoiceNote {
    Complete {
        ogg_bytes: Vec<u8>,
        duration_ms: u64,
        account_epoch: u64,
    },
    Interrupted {
        ogg_bytes: Vec<u8>,
        duration_ms: u64,
        account_epoch: u64,
        error: String,
    },
    AlreadyRecovered,
}

impl ActiveRecorder {
    fn shutdown(&mut self) {
        self.capture_closed.store(true, Ordering::Release);
        let _ = self.quit_tx.send(());
        if let Some(t) = self.pw_thread.take() {
            let _ = t.join();
        }
        self.stop_flag.store(true, Ordering::Release);
        if let Some(t) = self.drain_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for ActiveRecorder {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ActivePlayback {
    message_id: String,
    attachment_index: usize,
    quit_tx: pw::channel::Sender<()>,
    stop_flag: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    pw_thread: Option<std::thread::JoinHandle<()>>,
    watch_thread: Option<std::thread::JoinHandle<()>>,
    paused: Arc<AtomicBool>,
    position_ms: Arc<AtomicU64>,
    duration_ms: u64,
}

impl ActivePlayback {
    fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = self.quit_tx.send(());
        if let Some(t) = self.pw_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.watch_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for ActivePlayback {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Encoded voice note retained in memory when SQLCipher draft persistence fails during clean
/// shutdown (e.g. full disk), so closing is vetoed until disk space is freed and the next close
/// attempt commits it durably into `aizu_draft_voice_notes`!
pub struct UnsavedVoiceRecording {
    pub id: u64,
    pub op_epoch: u64,
    /// Normalized ACI of the account that recorded this voice note. Used by
    /// `flush_unsaved_recordings` so closing during a same-account relink (after `prep_epoch`
    /// advances but before rebind completes) still flushes/vetoes instead of discarding the note,
    /// while a confirmed switch to a DIFFERENT account cleanly drops it!
    pub owner_aci: String,
    pub conversation_id: String,
    pub duration_ms: u64,
    pub ogg_bytes: Vec<u8>,
    pub last_error: String,
}

/// Manages voice-note recording and inline playback over PipeWire.
pub struct VoiceNoteManager {
    on_event: EventCb,
    /// Serializes concurrent `start_recording` / `toggle_playback` calls so two overlapping
    /// worker starts can never displace and leak each other's PipeWire threads.
    record_op: Mutex<()>,
    playback_op: Mutex<()>,
    recorder: Mutex<Option<ActiveRecorder>>,
    playback: Mutex<Option<ActivePlayback>>,
    /// Monotonic generation counters + account-epoch floor + live epoch reference fenced under
    /// `recorder`/`playback` locks so relink / shutdown teardown can NEVER race with an in-flight
    /// Account A audio decode, PipeWire startup, or Ogg file write!
    rec_gen: AtomicU64,
    next_rec_id: Arc<AtomicU64>,
    min_rec_id: AtomicU64,
    play_gen: AtomicU64,
    min_account_epoch: Arc<AtomicU64>,
    live_epoch: Mutex<Option<Arc<AtomicU64>>>,
    shutting_down: Arc<AtomicBool>,
    in_flight_finishes: Arc<(Mutex<usize>, Condvar)>,
    unsaved_recordings: Arc<Mutex<Vec<UnsavedVoiceRecording>>>,
    /// Number of `start_recording` calls currently opening PipeWire capture (fenced under
    /// `self.recorder.lock()` against `linking_active` so relinking cannot race PipeWire startup!).
    starting_recordings: AtomicUsize,
    /// Number of active QR device-linking flows (fenced under `self.recorder.lock()`).
    linking_active: Arc<AtomicUsize>,
}

impl VoiceNoteManager {
    pub fn new(on_event: EventCb) -> Self {
        Self {
            on_event,
            record_op: Mutex::new(()),
            playback_op: Mutex::new(()),
            recorder: Mutex::new(None),
            playback: Mutex::new(None),
            rec_gen: AtomicU64::new(0),
            next_rec_id: Arc::new(AtomicU64::new(1)),
            min_rec_id: AtomicU64::new(0),
            play_gen: AtomicU64::new(0),
            min_account_epoch: Arc::new(AtomicU64::new(0)),
            live_epoch: Mutex::new(None),
            shutting_down: Arc::new(AtomicBool::new(false)),
            in_flight_finishes: Arc::new((Mutex::new(0), Condvar::new())),
            unsaved_recordings: Arc::new(Mutex::new(Vec::new())),
            starting_recordings: AtomicUsize::new(0),
            linking_active: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn is_recording_active(&self) -> bool {
        if self.starting_recordings.load(Ordering::Acquire) > 0 {
            return true;
        }
        self.recorder
            .lock()
            .ok()
            .is_some_and(|g| g.as_ref().is_some_and(|r| !r.recovered_once.load(Ordering::Acquire)))
    }

    /// Returns true ONLY when a live, healthy voice recording is currently starting or capturing
    /// (excluding already-dead PipeWire streams that need shutdown interruption recovery, R22 C3).
    pub fn has_live_healthy_recording(&self) -> bool {
        if self.starting_recordings.load(Ordering::Acquire) > 0 {
            return true;
        }
        self.recorder.lock().ok().is_some_and(|g| {
            g.as_ref().is_some_and(|r| {
                !r.capture_dead.load(Ordering::Acquire) && !r.recovered_once.load(Ordering::Acquire)
            })
        })
    }

    /// Atomically fence against in-progress/starting voice recordings and acquire an RAII
    /// `VoiceLinkingGuard` for QR device linking. Cleans up any already-recovered dead recorder
    /// slot so a recovered microphone interruption never blocks linking (Round 21 H8 + M2).
    pub fn try_begin_linking(&self) -> Result<VoiceLinkingGuard, CoreError> {
        let mut stale_recovered = None;
        {
            let mut g = self
                .recorder
                .lock()
                .map_err(|_| core_err("recorder mutex poisoned".into()))?;
            if self.starting_recordings.load(Ordering::Acquire) > 0 {
                return Err(core_err(
                    "Finish or cancel the active voice recording before linking a device.".into(),
                ));
            }
            if let Some(ref rec) = *g {
                if !rec.recovered_once.load(Ordering::Acquire) {
                    return Err(core_err(
                        "Finish or cancel the active voice recording before linking a device.".into(),
                    ));
                }
                stale_recovered = g.take();
            }
            self.linking_active.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(mut dead) = stale_recovered {
            dead.discard_on_stop.store(true, Ordering::Release);
            dead.shutdown();
        }
        Ok(VoiceLinkingGuard {
            counter: Arc::clone(&self.linking_active),
        })
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub fn cancel_shutdown(&self) {
        self.shutting_down.store(false, Ordering::Release);
    }

    /// Retain an encoded voice note in memory if SQLCipher draft persistence failed (e.g. full
    /// disk) BEFORE dropping `VoiceFinishGuard`, so `prepare_clean_shutdown` vetoes closing and
    /// retries saving it once disk space is freed!
    pub fn retain_unsaved_recording(&self, rec: UnsavedVoiceRecording) {
        if let Ok(mut list) = self.unsaved_recordings.lock() {
            list.push(rec);
        }
    }

    /// Attempt to flush all retained unsaved recordings into `aizu_draft_voice_notes` for the
    /// active account. Matches recordings by `owner_aci` against `db.our_aci()` (rather than raw
    /// `op_epoch`) so closing during a same-account relink window (after `prep_epoch` advances
    /// before rebind runs) NEVER silently drops a retained voice note, while a switch to a
    /// different account cleanly discards recordings owned by the prior account.
    pub fn flush_unsaved_recordings(
        &self,
        db: &crate::db::SignalDb,
        _current_epoch: u64,
    ) -> Result<Vec<aizu_protocol::WireDraftVoiceNote>, String> {
        let mut pending = match self.unsaved_recordings.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(_) => return Err("unsaved voice-note queue poisoned".into()),
        };
        if pending.is_empty() {
            return Ok(Vec::new());
        }
        let owner = db.our_aci();
        let mut saved = Vec::new();
        let mut still_failed = Vec::new();
        let mut first_err: Option<String> = None;
        for mut item in pending.drain(..) {
            if let Some(ref cur_aci) = owner
                && !item.owner_aci.is_empty()
                && !cur_aci.eq_ignore_ascii_case(&item.owner_aci)
            {
                // Profile has switched to a different Signal account; discard prior account's note.
                continue;
            }
            let res = match owner.as_deref() {
                Some(aci) => db
                    .save_draft_voice_note(aci, &item.conversation_id, item.duration_ms, &item.ogg_bytes)
                    .map_err(|e| e.to_string()),
                None => Err("Not linked or unable to verify local ACI".into()),
            };
            match res {
                Ok(w) => saved.push(w),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e.clone());
                    }
                    item.last_error = e;
                    still_failed.push(item);
                }
            }
        }
        if !still_failed.is_empty() {
            if let Ok(mut g) = self.unsaved_recordings.lock() {
                still_failed.append(&mut *g);
                *g = still_failed;
            }
            return Err(first_err.unwrap_or_else(|| "Failed to save voice note draft".into()));
        }
        Ok(saved)
    }

    /// Begin clean application shutdown: reject new recordings, stop any active un-submitted
    /// capture/playback, and wait for every already-submitted voice note to finish local Opus
    /// encoding and commit its durable `aizu_draft_voice_notes` row BEFORE `net.stop()` tears
    /// down the account epoch and closes SQLCipher! (`VoiceFinishGuard` spans ONLY local CPU
    /// Opus encode + local SQLite INSERT — never network I/O — so waiting until `*n == 0` is
    /// bounded and guarantees a clean exit never discards a submitted voice note.)
    pub fn begin_shutdown_and_wait(&self) {
        self.shutting_down.store(true, Ordering::Release);
        // Do NOT set `discard_on_stop`: if PipeWire died right before shutdown (Round 21 C3),
        // `drain_thread` MUST still recover captured audio into SQLCipher / `unsaved_recordings`!
        self.stop_recording_inner(false);
        self.stop_playback();
        if let Ok(mut n) = self.in_flight_finishes.0.lock() {
            while *n > 0 {
                match self.in_flight_finishes.1.wait(n) {
                    Ok(guard) => n = guard,
                    Err(_) => break,
                }
            }
        }
    }

    fn acquire_finish_guard(&self) -> VoiceFinishGuard {
        if let Ok(mut n) = self.in_flight_finishes.0.lock() {
            *n = n.saturating_add(1);
        }
        VoiceFinishGuard {
            tracker: Arc::clone(&self.in_flight_finishes),
        }
    }

    /// Synchronously allocate a monotonic recording token on the UI thread BEFORE spawning
    /// `start_recording`, so `finish_recording` / `cancel_recording_id` ALWAYS verify the exact
    /// recording ID even under arbitrary threadpool reordering!
    pub fn allocate_recording_id(&self) -> u64 {
        self.next_rec_id.fetch_add(1, Ordering::AcqRel)
    }

    /// Attach `SignalNet`'s authoritative live account epoch atomic so `VoiceNoteManager` verifies
    /// EXACT epoch equality (not only `>= min_account_epoch`) before installing or persisting!
    pub fn attach_live_epoch(&self, live_epoch: Arc<AtomicU64>) {
        if let Ok(mut g) = self.live_epoch.lock() {
            *g = Some(live_epoch);
        }
    }

    fn is_epoch_valid(&self, account_epoch: u64) -> bool {
        if account_epoch < self.min_account_epoch.load(Ordering::Acquire) {
            return false;
        }
        if let Ok(g) = self.live_epoch.lock()
            && let Some(ref live) = *g
            && live.load(Ordering::Acquire) != account_epoch
        {
            return false;
        }
        true
    }

    /// Advance the account-epoch floor to `min_epoch` (fencing out any in-flight starts or Ogg
    /// writes from older accounts or relink prep windows) and cancel/stop any active recording and playback.
    /// Does NOT purge `unsaved_recordings`: callers explicitly call `rebind_unsaved_recordings_epoch`
    /// on same-account relink/rollback or `clear_unsaved_recordings` ONLY after a different-account wipe!
    pub fn invalidate_epoch_and_stop(&self, min_epoch: u64) {
        self.min_account_epoch.fetch_max(min_epoch, Ordering::AcqRel);
        self.stop_recording_inner(false);
        self.stop_playback();
    }

    /// Rebind retained unsaved recordings to `new_epoch` after a same-account relink or failed
    /// relink rollback so encoded audio captured before relinking is NEVER lost!
    pub fn rebind_unsaved_recordings_epoch(&self, new_epoch: u64) {
        if let Ok(mut list) = self.unsaved_recordings.lock() {
            for r in list.iter_mut() {
                r.op_epoch = new_epoch;
            }
        }
    }

    /// Purge all retained unsaved recordings ONLY after switching to a DIFFERENT Signal account!
    pub fn clear_unsaved_recordings(&self) {
        if let Ok(mut list) = self.unsaved_recordings.lock() {
            list.clear();
        }
    }

    /// Start capturing mono 48 kHz audio from the selected (or default) PipeWire input device,
    /// bound to `(recording_id, conversation_id, account_epoch)` so a delayed finish from a prior
    /// chat can NEVER steal a newer recording for a different chat!
    pub fn start_recording(
        &self,
        input_device: Option<&str>,
        account_epoch: u64,
        recording_id: u64,
        conversation_id: &str,
        db_arc: Arc<Mutex<crate::db::SignalDb>>,
    ) -> Result<VoiceRecordingState, CoreError> {
        let _starting_guard = {
            let _rec_guard = self
                .recorder
                .lock()
                .map_err(|_| core_err("recorder mutex poisoned".into()))?;
            if self.linking_active.load(Ordering::Acquire) > 0 {
                return Err(core_err(
                    "Finish or cancel device linking before recording a voice note.".into(),
                ));
            }
            self.starting_recordings.fetch_add(1, Ordering::AcqRel);
            StartingRecordingGuard {
                counter: &self.starting_recordings,
            }
        };
        let _op_guard = self
            .record_op
            .lock()
            .map_err(|_| core_err("voice recorder op lock poisoned".into()))?;
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(core_err("Shutting down".into()));
        }
        if self.linking_active.load(Ordering::Acquire) > 0 {
            return Err(core_err(
                "Finish or cancel device linking before recording a voice note.".into(),
            ));
        }
        if !self.is_epoch_valid(account_epoch) {
            return Err(core_err("Account switched before starting voice recording".into()));
        }
        if recording_id < self.min_rec_id.load(Ordering::Acquire) {
            return Err(core_err("Voice recording cancelled".into()));
        }
        self.min_rec_id.fetch_max(recording_id, Ordering::AcqRel);
        self.cancel_recording();
        if self.shutting_down.load(Ordering::Acquire)
            || self.linking_active.load(Ordering::Acquire) > 0
            || !self.is_epoch_valid(account_epoch)
            || recording_id < self.min_rec_id.load(Ordering::Acquire)
        {
            return Err(core_err("Voice recording cancelled".into()));
        }
        // Capture `owner_aci` atomically under `db_arc.lock()` fenced on `account_epoch` BEFORE
        // starting PipeWire (Round 21 C1), so finish/recovery workers NEVER read Account B's ACI!
        let owner_aci = {
            let db = db_arc
                .lock()
                .map_err(|_| core_err("database mutex poisoned".into()))?;
            if !self.is_epoch_valid(account_epoch) {
                return Err(core_err("Account switched before starting voice recording".into()));
            }
            db.our_aci().map(|s| s.to_lowercase())
        };
        let my_gen = self.rec_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let ring: Arc<Mutex<FixedPcmRing>> = Arc::new(Mutex::new(FixedPcmRing::with_capacity(48_000)));
        let samples: Arc<Mutex<Vec<f32>>> = Arc::new(Mutex::new(Vec::with_capacity(48_000 * 10)));
        let capture_closed = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let discard_on_stop = Arc::new(AtomicBool::new(false));
        let capture_dead = Arc::new(AtomicBool::new(false));
        let capture_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let ring_pw = Arc::clone(&ring);
        let closed_pw = Arc::clone(&capture_closed);
        let dead_pw = Arc::clone(&capture_dead);
        let err_pw = Arc::clone(&capture_error);
        let dev = input_device.map(ToOwned::to_owned);

        let pw_thread = std::thread::Builder::new()
            .name("aizu-vn-rec".into())
            .spawn(move || {
                if let Err(e) = run_pw_record(
                    quit_rx,
                    ready_tx.clone(),
                    ring_pw,
                    closed_pw,
                    Arc::clone(&dead_pw),
                    Arc::clone(&err_pw),
                    dev.as_deref(),
                ) {
                    if let Ok(mut g) = err_pw.lock()
                        && g.is_none()
                    {
                        *g = Some(format!("Microphone capture failed: {e}"));
                    }
                    dead_pw.store(true, Ordering::Release);
                    let _ = ready_tx.try_send(Err(e.clone()));
                    log::warn!("PipeWire voice note capture unavailable ({e})");
                }
            })
            .map_err(|e| core_err(format!("spawn voice recorder: {e}")))?;

        // Wait up to 2s for PipeWire capture to actually connect & stream (polling cancel/epoch
        // every 50ms) so failed microphone initialization errors immediately instead of pretending
        // to record an empty silent voice note!
        let ready_deadline = Instant::now() + Duration::from_secs(2);
        let startup_res = loop {
            if self.rec_gen.load(Ordering::Acquire) != my_gen
                || recording_id < self.min_rec_id.load(Ordering::Acquire)
                || !self.is_epoch_valid(account_epoch)
            {
                break Err("Voice recording cancelled".to_owned());
            }
            let rem = ready_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break Err("Timed out starting PipeWire microphone capture".to_owned());
            }
            match ready_rx.recv_timeout(rem.min(Duration::from_millis(50))) {
                Ok(Ok(())) => break Ok(()),
                Ok(Err(e)) => break Err(format!("Microphone capture failed: {e}")),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    break Err("PipeWire microphone capture exited unexpectedly".to_owned());
                }
            }
        };
        if let Err(err_msg) = startup_res {
            let _ = quit_tx.send(());
            let _ = pw_thread.join();
            return Err(core_err(err_msg));
        }

        // Companion non-RT thread drains the preallocated ring into `samples` and emits UI meter events.
        let ring_drain = Arc::clone(&ring);
        let samples_drain = Arc::clone(&samples);
        let closed_drain = Arc::clone(&capture_closed);
        let stop_drain = Arc::clone(&stop_flag);
        let discard_drain = Arc::clone(&discard_on_stop);
        let dead_drain = Arc::clone(&capture_dead);
        let err_drain = Arc::clone(&capture_error);
        let recovered_once = Arc::new(AtomicBool::new(false));
        let recovered_drain = Arc::clone(&recovered_once);
        let cid_drain = conversation_id.to_owned();
        let owner_aci_drain = owner_aci.clone();
        let min_epoch_drain = Arc::clone(&self.min_account_epoch);
        let live_epoch_drain = self.live_epoch.lock().ok().and_then(|g| g.clone());
        let finishes_drain = Arc::clone(&self.in_flight_finishes);
        let unsaved_drain = Arc::clone(&self.unsaved_recordings);
        let next_id_drain = Arc::clone(&self.next_rec_id);
        let quit_cap = quit_tx.clone();
        let on_ev = Arc::clone(&self.on_event);
        let drain_thread = std::thread::Builder::new()
            .name("aizu-vn-drain".into())
            .spawn(move || {
                const MAX_SAMPLES: usize = 48_000 * 300; // 5 minutes at 48 kHz
                let mut scratch = Vec::with_capacity(4096);
                let mut levels: Vec<u8> = Vec::with_capacity(32);
                let mut last_emit = Instant::now();
                let mut accum_sq = 0.0f32;
                let mut accum_count = 0usize;
                let mut captured_samples: usize = 0;
                loop {
                    let stopping = stop_drain.load(Ordering::Acquire);
                    let closed = closed_drain.load(Ordering::Acquire);
                    scratch.clear();
                    if let Ok(mut rg) = ring_drain.lock() {
                        rg.drain_into(&mut scratch);
                    }
                    if !scratch.is_empty() {
                        let mut accepted = 0usize;
                        if let Ok(mut sg) = samples_drain.lock() {
                            let room = MAX_SAMPLES.saturating_sub(sg.len());
                            accepted = scratch.len().min(room);
                            if accepted > 0 {
                                sg.extend_from_slice(&scratch[..accepted]);
                            }
                            captured_samples = sg.len();
                        }
                        for &s in &scratch[..accepted] {
                            accum_sq += s * s;
                        }
                        accum_count += accepted;
                    }
                    // Recover on PipeWire stream failure even if clean shutdown already set
                    // `stopping`/`closed` before our next drain poll (Round 21 C3); skip ONLY on
                    // explicit user Cancel or Finish handoff (`discard_on_stop == true`)!
                    if dead_drain.load(Ordering::Acquire) && !discard_drain.load(Ordering::Acquire) {
                        // PipeWire stream failed mid-recording: NEVER throw away already-captured
                        // audio! Acquire a `VoiceFinishGuard` so clean shutdown waits for Opus
                        // encoding + SQLCipher persistence (or in-memory retention on disk-full,
                        // Round 20 C2) before tearing down the DB!
                        if let Ok(mut n) = finishes_drain.0.lock() {
                            *n = n.saturating_add(1);
                        }
                        let _drain_finish_guard = VoiceFinishGuard {
                            tracker: Arc::clone(&finishes_drain),
                        };
                        let err_msg = err_drain
                            .lock()
                            .ok()
                            .and_then(|g| g.clone())
                            .unwrap_or_else(|| "Microphone capture interrupted".into());
                        let pcm = if !recovered_drain.swap(true, Ordering::AcqRel) {
                            samples_drain
                                .lock()
                                .map(|mut g| std::mem::take(&mut *g))
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        (on_ev)(CoreEvent::VoiceRecordingState(VoiceRecordingState {
                            recording_id,
                            ..VoiceRecordingState::default()
                        }));
                        let epoch_still_valid = || {
                            account_epoch >= min_epoch_drain.load(Ordering::Acquire)
                                && live_epoch_drain
                                    .as_ref()
                                    .is_none_or(|le| le.load(Ordering::Acquire) == account_epoch)
                        };
                        let same_owner_still_active = || {
                            let Some(ref expected) = owner_aci_drain else {
                                return false;
                            };
                            db_arc
                                .lock()
                                .ok()
                                .and_then(|db| db.our_aci())
                                .is_some_and(|cur| cur.eq_ignore_ascii_case(expected))
                        };
                        if !pcm.is_empty()
                            && (epoch_still_valid() || same_owner_still_active())
                            && let Ok(ogg_bytes) = encode_ogg_opus(&pcm)
                        {
                            let dur_ms = (((pcm.len() as u64) * 1000) / (SAMPLE_RATE as u64))
                                .clamp(100, 300_000);
                            let save_res: Result<aizu_protocol::WireDraftVoiceNote, String> =
                                match db_arc.lock() {
                                    Ok(db) => {
                                        if !epoch_still_valid() {
                                            Err("Account relink in progress".into())
                                        } else if let Some(owner) = db.our_aci() {
                                            if let Some(ref expected) = owner_aci_drain
                                                && !owner.eq_ignore_ascii_case(expected)
                                            {
                                                Err("Account switched before saving interrupted voice note".into())
                                            } else {
                                                db.save_draft_voice_note(
                                                    &owner,
                                                    &cid_drain,
                                                    dur_ms,
                                                    &ogg_bytes,
                                                )
                                                .map_err(|e| e.to_string())
                                            }
                                        } else {
                                            Err("Not linked (missing local ACI)".into())
                                        }
                                    }
                                    Err(_) => Err("database mutex poisoned".into()),
                                };
                            match save_res {
                                Ok(draft) => {
                                    if epoch_still_valid() {
                                        (on_ev)(CoreEvent::VoiceRecordingRecovered {
                                            recording_id,
                                            draft,
                                            error: format!(
                                                "{err_msg} — captured audio saved as draft voice note"
                                            ),
                                        });
                                    }
                                    break;
                                }
                                Err(db_err) => {
                                    if (epoch_still_valid() || same_owner_still_active())
                                        && let Some(owner_aci) = owner_aci_drain.clone()
                                    {
                                        let uid = next_id_drain.fetch_add(1, Ordering::AcqRel);
                                        if let Ok(mut list) = unsaved_drain.lock() {
                                            list.push(UnsavedVoiceRecording {
                                                id: uid,
                                                op_epoch: account_epoch,
                                                owner_aci,
                                                conversation_id: cid_drain.clone(),
                                                duration_ms: dur_ms,
                                                ogg_bytes,
                                                last_error: db_err.clone(),
                                            });
                                        }
                                    }
                                    if epoch_still_valid() {
                                        (on_ev)(CoreEvent::CoreError(format!(
                                            "{err_msg} (failed to save draft voice note: {db_err}) — recording retained in memory; free disk space before closing."
                                        )));
                                    }
                                    break;
                                }
                            }
                        }
                        if epoch_still_valid() {
                            (on_ev)(CoreEvent::CoreError(err_msg));
                        }
                        break;
                    }
                    // When the 5-minute buffer fills, stop PipeWire capture immediately and freeze
                    // the displayed duration at 5:00 with flat levels so audio is NEVER silently
                    // discarded while the UI claims to keep recording!
                    if captured_samples >= MAX_SAMPLES {
                        closed_drain.store(true, Ordering::Release);
                        let _ = quit_cap.send(());
                        if !stopping && !closed {
                            let flat_levels = vec![0u8; levels.len().max(1)];
                            (on_ev)(CoreEvent::VoiceRecordingState(VoiceRecordingState {
                                recording_id,
                                active: true,
                                duration_ms: 300_000,
                                levels: flat_levels,
                            }));
                        }
                        break;
                    }
                    if stopping {
                        break;
                    }
                    if !closed && last_emit.elapsed() >= Duration::from_millis(120) {
                        last_emit = Instant::now();
                        let lvl = if accum_count > 0 {
                            let rms = (accum_sq / accum_count as f32).sqrt();
                            ((rms * 400.0).min(100.0)) as u8
                        } else {
                            0
                        };
                        accum_sq = 0.0;
                        accum_count = 0;
                        if levels.len() >= 32 {
                            levels.remove(0);
                        }
                        levels.push(lvl);
                        // Derive duration strictly from captured PCM samples (capped at 5:00)
                        // rather than unbounded wall-clock elapsed time.
                        let dur_ms = ((captured_samples as u64) * 1000) / (SAMPLE_RATE as u64);
                        (on_ev)(CoreEvent::VoiceRecordingState(VoiceRecordingState {
                            recording_id,
                            active: true,
                            duration_ms: dur_ms.min(300_000),
                            levels: levels.clone(),
                        }));
                    }
                    std::thread::sleep(Duration::from_millis(35));
                }
            })
            .map_err(|e| core_err(format!("spawn voice drain thread: {e}")))?;

        let state = VoiceRecordingState {
            recording_id,
            active: true,
            duration_ms: 0,
            levels: Vec::new(),
        };
        let mut active = ActiveRecorder {
            recording_id,
            conversation_id: conversation_id.to_owned(),
            owner_aci,
            quit_tx,
            capture_closed,
            stop_flag,
            discard_on_stop,
            capture_dead,
            capture_error,
            recovered_once,
            pw_thread: Some(pw_thread),
            drain_thread: Some(drain_thread),
            samples,
            account_epoch,
        };
        let installed = {
            if let Ok(mut g) = self.recorder.lock() {
                if self.shutting_down.load(Ordering::Acquire)
                    || self.linking_active.load(Ordering::Acquire) > 0
                    || self.rec_gen.load(Ordering::Acquire) != my_gen
                    || recording_id < self.min_rec_id.load(Ordering::Acquire)
                    || !self.is_epoch_valid(account_epoch)
                {
                    false
                } else {
                    let mut displaced = g.replace(active);
                    drop(g);
                    if let Some(mut old) = displaced.take() {
                        old.discard_on_stop.store(true, Ordering::Release);
                        old.shutdown();
                    }
                    (self.on_event)(CoreEvent::VoiceRecordingState(state.clone()));
                    return Ok(state);
                }
            } else {
                false
            }
        };
        if !installed {
            active.discard_on_stop.store(true, Ordering::Release);
            active.shutdown();
        }
        Err(core_err("Voice recording cancelled".into()))
    }

    /// Synchronously detach the matching `ActiveRecorder` from `VoiceNoteManager` (microsecond
    /// mutex `take()`, never joins threads!) and immediately halt new PipeWire sample capture so
    /// speech after clicking "Send Voice" is NEVER appended and a second `start_recording` can
    /// NEVER cancel or destroy the submitted recording!
    pub fn take_recording(
        &self,
        expected_recording_id: Option<u64>,
        expected_conversation_id: &str,
    ) -> Result<TakenVoiceRecording, CoreError> {
        if let Some(eid) = expected_recording_id {
            self.min_rec_id
                .fetch_max(eid.saturating_add(1), Ordering::AcqRel);
        }
        let rec = {
            let mut g = self
                .recorder
                .lock()
                .map_err(|_| core_err("recorder mutex poisoned".into()))?;
            let matches = g.as_ref().is_some_and(|r| {
                r.conversation_id == expected_conversation_id
                    && expected_recording_id.is_none_or(|id| r.recording_id == id)
            });
            if !matches {
                return Err(core_err("No active voice recording for this chat".into()));
            }
            g.take()
                .ok_or_else(|| core_err("No active voice recording".into()))?
        };
        // Immediately stop PipeWire sample ingestion & hand recovery ownership to
        // `encode_taken_recording` (unless `drain_thread` already claimed `recovered_once`), while
        // keeping `drain_thread` alive to flush already-buffered audio!
        rec.discard_on_stop.store(true, Ordering::Release);
        rec.capture_closed.store(true, Ordering::Release);
        let _ = rec.quit_tx.send(());
        let finish_guard = self.acquire_finish_guard();
        Ok(TakenVoiceRecording {
            rec,
            finish_guard: Some(finish_guard),
        })
    }

    /// Shut down a previously taken recording handle and encode captured PCM to Ogg Opus in memory.
    /// If PipeWire died mid-recording after capturing audio, returns `EncodedVoiceNote::Interrupted`
    /// (or `AlreadyRecovered` if `drain_thread` already saved it) instead of discarding the audio!
    pub fn encode_taken_recording(
        &self,
        mut taken: TakenVoiceRecording,
    ) -> Result<EncodedVoiceNote, CoreError> {
        let rec_id = taken.rec.recording_id;
        let rec_epoch = taken.rec.account_epoch;
        taken.rec.shutdown();
        (self.on_event)(CoreEvent::VoiceRecordingState(VoiceRecordingState {
            recording_id: rec_id,
            ..VoiceRecordingState::default()
        }));

        // Do NOT drop captured audio here just because a same-account relink advanced `prep_epoch`
        // while encoding (Round 20 C1): return the encoded Ogg Opus bytes so the caller can retain
        // them by `owner_aci` on same-account relink or discard them on a different-account switch!
        let was_dead = taken.rec.capture_dead.load(Ordering::Acquire);
        let pcm = if !taken.rec.recovered_once.swap(true, Ordering::AcqRel) {
            taken
                .rec
                .samples
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default()
        } else {
            return Ok(EncodedVoiceNote::AlreadyRecovered);
        };
        if pcm.is_empty() {
            if was_dead {
                let msg = taken
                    .rec
                    .capture_error
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| "Microphone capture interrupted".into());
                return Err(core_err(msg));
            }
            return Err(core_err("No microphone audio was captured".into()));
        }
        let duration_ms = (((pcm.len() as u64) * 1000) / (SAMPLE_RATE as u64)).clamp(100, 300_000);
        let ogg_bytes = encode_ogg_opus(&pcm).map_err(core_err)?;
        if was_dead {
            let msg = taken
                .rec
                .capture_error
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "Microphone capture interrupted".into());
            Ok(EncodedVoiceNote::Interrupted {
                ogg_bytes,
                duration_ms,
                account_epoch: rec_epoch,
                error: msg,
            })
        } else {
            Ok(EncodedVoiceNote::Complete {
                ogg_bytes,
                duration_ms,
                account_epoch: rec_epoch,
            })
        }
    }

    /// Stop recording, encode captured audio in memory, then re-verify the account epoch under
    /// `db_arc.lock()` BEFORE writing the temporary Ogg Opus file into `out_dir`.
    pub fn finish_recording(
        &self,
        expected_recording_id: Option<u64>,
        expected_conversation_id: &str,
        out_dir: &Path,
        db_arc: &Mutex<crate::db::SignalDb>,
    ) -> Result<(PathBuf, u64), CoreError> {
        let taken = self.take_recording(expected_recording_id, expected_conversation_id)?;
        let (ogg_bytes, duration_ms, rec_epoch) = match self.encode_taken_recording(taken)? {
            EncodedVoiceNote::Complete { ogg_bytes, duration_ms, account_epoch } => {
                (ogg_bytes, duration_ms, account_epoch)
            }
            EncodedVoiceNote::Interrupted { error, .. } => return Err(core_err(error)),
            EncodedVoiceNote::AlreadyRecovered => {
                return Err(core_err("Microphone capture interrupted; audio saved as draft".into()));
            }
        };
        let _db_guard = db_arc
            .lock()
            .map_err(|_| core_err("db poisoned during voice note write".into()))?;
        if !self.is_epoch_valid(rec_epoch) {
            return Err(core_err("Account switched during voice note encoding".into()));
        }
        let _ = std::fs::create_dir_all(out_dir);
        let file_name = format!("voice-note-{}-{}.ogg", crate::db::now_ms(), uuid::Uuid::new_v4());
        let path = out_dir.join(file_name);
        if let Err(e) = std::fs::write(&path, &ogg_bytes) {
            let _ = std::fs::remove_file(&path);
            return Err(core_err(format!("write voice note: {e}")));
        }
        Ok((path, duration_ms))
    }

    /// Cancel a specific recording ID (or older) without disturbing any newer recording already started.
    pub fn cancel_recording_for_id(&self, expected_recording_id: u64) {
        self.min_rec_id
            .fetch_max(expected_recording_id.saturating_add(1), Ordering::AcqRel);
        let rec = self.recorder.lock().ok().and_then(|mut g| {
            if g.as_ref().is_some_and(|r| r.recording_id <= expected_recording_id) {
                self.rec_gen.fetch_add(1, Ordering::AcqRel);
                g.take()
            } else {
                None
            }
        });
        if let Some(mut rec) = rec {
            let rid = rec.recording_id;
            rec.discard_on_stop.store(true, Ordering::Release);
            rec.shutdown();
            (self.on_event)(CoreEvent::VoiceRecordingState(VoiceRecordingState {
                recording_id: rid,
                ..VoiceRecordingState::default()
            }));
        }
    }

    fn stop_recording_inner(&self, discard: bool) {
        let rec = self.recorder.lock().ok().and_then(|mut g| {
            self.rec_gen.fetch_add(1, Ordering::AcqRel);
            g.take()
        });
        if let Some(mut rec) = rec {
            let rid = rec.recording_id;
            if discard {
                rec.discard_on_stop.store(true, Ordering::Release);
            }
            rec.shutdown();
            (self.on_event)(CoreEvent::VoiceRecordingState(VoiceRecordingState {
                recording_id: rid,
                ..VoiceRecordingState::default()
            }));
        }
    }

    /// Cancel an active recording without producing a file (and invalidate any in-flight `start_recording`).
    pub fn cancel_recording(&self) {
        self.stop_recording_inner(true);
    }

    /// Play or toggle pause/resume on a local voice-note audio file.
    pub fn toggle_playback(
        &self,
        message_id: &str,
        attachment_index: usize,
        path: &Path,
        output_device: Option<&str>,
        account_epoch: u64,
    ) -> Result<VoicePlaybackState, CoreError> {
        let _op_guard = self
            .playback_op
            .lock()
            .map_err(|_| core_err("voice playback op lock poisoned".into()))?;
        if !self.is_epoch_valid(account_epoch) {
            return Err(core_err("Account switched before voice playback".into()));
        }
        // Toggle pause if the exact same voice note is still actively playing/paused (not EOF!).
        let toggled_state = {
            if let Ok(g) = self.playback.lock()
                && self.is_epoch_valid(account_epoch)
                && let Some(active) = g.as_ref()
                && active.message_id == message_id
                && active.attachment_index == attachment_index
                && !active.finished.load(Ordering::Acquire)
            {
                let was_paused = active.paused.load(Ordering::Relaxed);
                active.paused.store(!was_paused, Ordering::Relaxed);
                Some(VoicePlaybackState {
                    message_id: message_id.to_owned(),
                    attachment_index,
                    playing: was_paused,
                    position_ms: active.position_ms.load(Ordering::Relaxed),
                    duration_ms: active.duration_ms,
                })
            } else {
                None
            }
        };
        if let Some(st) = toggled_state {
            (self.on_event)(CoreEvent::VoicePlaybackState(Some(st.clone())));
            return Ok(st);
        }

        self.stop_playback();
        if !self.is_epoch_valid(account_epoch) {
            return Err(core_err("Account switched before voice playback".into()));
        }
        let my_gen = self.play_gen.fetch_add(1, Ordering::AcqRel) + 1;

        let raw_bytes = std::fs::read(path).map_err(|e| core_err(format!("read voice note: {e}")))?;
        let (pcm, duration_ms) = if raw_bytes.starts_with(b"OggS") {
            decode_ogg_opus(&raw_bytes).map_err(core_err)?
        } else {
            // Try decoding non-Ogg formats (e.g. AAC/M4A from Signal iOS/Android) via ffmpeg if present.
            decode_via_ffmpeg_f32_mono(path)?
        };
        if pcm.is_empty() {
            return Err(core_err("Voice note contained no decodable audio".into()));
        }
        // Check cancellation & account epoch BEFORE spawning PipeWire threads!
        if self.play_gen.load(Ordering::Acquire) != my_gen || !self.is_epoch_valid(account_epoch) {
            return Err(core_err("Voice playback cancelled".into()));
        }

        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let position_ms = Arc::new(AtomicU64::new(0));

        let paused_pw = Arc::clone(&paused);
        let pos_pw = Arc::clone(&position_ms);
        let fin_pw = Arc::clone(&finished);
        let on_ev_pw = Arc::clone(&self.on_event);
        let dev = output_device.map(ToOwned::to_owned);

        let pw_thread = std::thread::Builder::new()
            .name("aizu-vn-play".into())
            .spawn(move || {
                if let Err(e) = run_pw_playback(quit_rx, pcm, paused_pw, pos_pw, Arc::clone(&fin_pw), dev.as_deref()) {
                    log::warn!("PipeWire voice note playback failed ({e})");
                    (on_ev_pw)(CoreEvent::CoreError(format!("Voice note playback failed: {e}")));
                }
                // Always mark finished on exit so `watch_thread` never stays stuck at position 0!
                fin_pw.store(true, Ordering::Release);
            })
            .map_err(|e| core_err(format!("spawn voice player: {e}")))?;

        // Companion non-RT watcher emits progress events and tears down the PipeWire loop on EOF.
        let quit_watch = quit_tx.clone();
        let stop_watch = Arc::clone(&stop_flag);
        let fin_watch = Arc::clone(&finished);
        let paused_watch = Arc::clone(&paused);
        let pos_watch = Arc::clone(&position_ms);
        let on_ev = Arc::clone(&self.on_event);
        let mid = message_id.to_owned();
        let watch_thread = std::thread::Builder::new()
            .name("aizu-vn-watch".into())
            .spawn(move || {
                let mut last_emit = Instant::now();
                loop {
                    if stop_watch.load(Ordering::Acquire) {
                        break;
                    }
                    if fin_watch.load(Ordering::Acquire) {
                        let _ = quit_watch.send(());
                        (on_ev)(CoreEvent::VoicePlaybackState(None));
                        break;
                    }
                    if !paused_watch.load(Ordering::Relaxed)
                        && last_emit.elapsed() >= Duration::from_millis(150)
                    {
                        last_emit = Instant::now();
                        (on_ev)(CoreEvent::VoicePlaybackState(Some(VoicePlaybackState {
                            message_id: mid.clone(),
                            attachment_index,
                            playing: true,
                            position_ms: pos_watch.load(Ordering::Relaxed),
                            duration_ms,
                        })));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            })
            .map_err(|e| core_err(format!("spawn voice playback watcher: {e}")))?;

        let st = VoicePlaybackState {
            message_id: message_id.to_owned(),
            attachment_index,
            playing: true,
            position_ms: 0,
            duration_ms,
        };
        let mut active = ActivePlayback {
            message_id: message_id.to_owned(),
            attachment_index,
            quit_tx,
            stop_flag,
            finished,
            pw_thread: Some(pw_thread),
            watch_thread: Some(watch_thread),
            paused,
            position_ms,
            duration_ms,
        };
        let installed = {
            if let Ok(mut g) = self.playback.lock() {
                if self.play_gen.load(Ordering::Acquire) != my_gen || !self.is_epoch_valid(account_epoch) {
                    false
                } else {
                    let mut displaced = g.replace(active);
                    drop(g);
                    if let Some(mut old) = displaced.take() {
                        old.shutdown();
                    }
                    (self.on_event)(CoreEvent::VoicePlaybackState(Some(st.clone())));
                    return Ok(st);
                }
            } else {
                false
            }
        };
        if !installed {
            active.shutdown();
        }
        Err(core_err("Voice playback cancelled".into()))
    }

    pub fn stop_playback(&self) {
        let active = self.playback.lock().ok().and_then(|mut g| {
            self.play_gen.fetch_add(1, Ordering::AcqRel);
            g.take()
        });
        if let Some(mut active) = active {
            active.shutdown();
            (self.on_event)(CoreEvent::VoicePlaybackState(None));
        }
    }
}

fn decode_via_ffmpeg_f32_mono(path: &Path) -> Result<(Vec<f32>, u64), CoreError> {
    let safe_path = std::fs::canonicalize(path).unwrap_or_else(|_| {
        let s = path.to_string_lossy();
        if s.starts_with('-') {
            PathBuf::from(format!("./{s}"))
        } else {
            path.to_path_buf()
        }
    });
    let out = std::process::Command::new("ffmpeg")
        .arg("-nostdin")
        .arg("-v")
        .arg("error")
        .arg("-i")
        .arg(&safe_path)
        .args(["-ac", "1", "-ar", "48000", "-f", "f32le", "pipe:1"])
        .output()
        .map_err(|e| core_err(format!("Non-Ogg voice note requires ffmpeg for inline playback ({e})")))?;
    if !out.status.success() {
        return Err(core_err(format!(
            "ffmpeg audio decode failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let samples: Vec<f32> = out
        .stdout
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let duration_ms = ((samples.len() as u64) * 1000) / (SAMPLE_RATE as u64);
    Ok((samples, duration_ms))
}

fn build_mono_48k_pod() -> Result<Vec<u8>, String> {
    let mut info = spa::param::audio::AudioInfoRaw::new();
    info.set_format(spa::param::audio::AudioFormat::F32LE);
    info.set_rate(SAMPLE_RATE as u32);
    info.set_channels(1);
    let mut pos = [0u32; 64];
    pos[0] = spa::sys::SPA_AUDIO_CHANNEL_MONO;
    info.set_position(pos);
    spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(spa::pod::Object {
            type_: spa::sys::SPA_TYPE_OBJECT_Format,
            id: spa::sys::SPA_PARAM_EnumFormat,
            properties: info.into(),
        }),
    )
    .map(|(cur, _)| cur.into_inner())
    .map_err(|e| format!("SPA pod serialize: {e:?}"))
}

fn run_pw_record(
    quit_rx: pw::channel::Receiver<()>,
    ready_tx: std::sync::mpsc::SyncSender<Result<(), String>>,
    ring: Arc<Mutex<FixedPcmRing>>,
    capture_closed: Arc<AtomicBool>,
    capture_dead: Arc<AtomicBool>,
    capture_error: Arc<Mutex<Option<String>>>,
    input_device: Option<&str>,
) -> Result<(), String> {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).map_err(|e| e.to_string())?;
    let context = pw::context::ContextRc::new(&mainloop, None).map_err(|e| e.to_string())?;
    let core = context.connect_rc(None).map_err(|e| e.to_string())?;

    let loop_weak = mainloop.downgrade();
    let _quit = quit_rx.attach(mainloop.loop_(), move |_| {
        if let Some(ml) = loop_weak.upgrade() {
            ml.quit();
        }
    });

    let mut props = pw::properties::properties! {
        "media.type" => "Audio",
        "media.category" => "Capture",
        "media.role" => "Communication",
        "media.name" => "Aizu Voice Note",
        "application.name" => "Aizu",
        "node.name" => "aizu-voice-note-capture",
    };
    if let Some(dev) = input_device.filter(|s| !s.is_empty()) {
        props.insert("target.object", dev);
    }

    let stream = pw::stream::StreamRc::new(core, "aizu-voice-note-capture", props)
        .map_err(|e| e.to_string())?;

    let mut ready_state_tx = Some(ready_tx);
    let loop_err_weak = mainloop.downgrade();
    let _listener = stream
        .add_local_listener::<()>()
        .state_changed(move |_stream, _ud, _old, new| match new {
            pw::stream::StreamState::Streaming => {
                if let Some(tx) = ready_state_tx.take() {
                    let _ = tx.try_send(Ok(()));
                }
            }
            pw::stream::StreamState::Error(err) => {
                let msg = format!("PipeWire audio stream error: {err}");
                if let Ok(mut g) = capture_error.lock()
                    && g.is_none()
                {
                    *g = Some(msg.clone());
                }
                capture_dead.store(true, Ordering::Release);
                if let Some(tx) = ready_state_tx.take() {
                    let _ = tx.try_send(Err(msg));
                }
                if let Some(ml) = loop_err_weak.upgrade() {
                    ml.quit();
                }
            }
            _ => {}
        })
        .process(move |stream, _| unsafe {
            let b = stream.dequeue_raw_buffer();
            if b.is_null() {
                return;
            }
            let buf = (*b).buffer;
            if !capture_closed.load(Ordering::Acquire)
                && !buf.is_null()
                && (*buf).n_datas > 0
                && !(*buf).datas.is_null()
            {
                let d = &*(*buf).datas;
                if !d.data.is_null() && !d.chunk.is_null() {
                    let chunk = &*d.chunk;
                    let off = chunk.offset as usize;
                    let sz = chunk.size as usize;
                    if off.checked_add(sz).is_some_and(|end| end <= d.maxsize as usize) && sz >= 4 {
                        let ptr = (d.data as *const u8).add(off);
                        let raw = std::slice::from_raw_parts(ptr, sz);
                        if let Ok(mut rg) = ring.try_lock() {
                            for c in raw.chunks_exact(4) {
                                let s = f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                                rg.push_sample(s);
                            }
                        }
                    }
                }
            }
            stream.queue_raw_buffer(b);
        })
        .register()
        .map_err(|e| e.to_string())?;

    let pod_bytes = build_mono_48k_pod()?;
    let mut params = [spa::pod::Pod::from_bytes(&pod_bytes).ok_or("invalid audio pod")?];
    stream
        .connect(
            spa::utils::Direction::Input,
            None,
            pw::stream::StreamFlags::AUTOCONNECT
                | pw::stream::StreamFlags::MAP_BUFFERS
                | pw::stream::StreamFlags::RT_PROCESS,
            &mut params,
        )
        .map_err(|e| e.to_string())?;

    mainloop.run();
    Ok(())
}

fn run_pw_playback(
    quit_rx: pw::channel::Receiver<()>,
    pcm: Vec<f32>,
    paused: Arc<AtomicBool>,
    position_ms: Arc<AtomicU64>,
    finished: Arc<AtomicBool>,
    output_device: Option<&str>,
) -> Result<(), String> {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).map_err(|e| e.to_string())?;
    let context = pw::context::ContextRc::new(&mainloop, None).map_err(|e| e.to_string())?;
    let core = context.connect_rc(None).map_err(|e| e.to_string())?;

    let loop_weak = mainloop.downgrade();
    let _quit = quit_rx.attach(mainloop.loop_(), move |_| {
        if let Some(ml) = loop_weak.upgrade() {
            ml.quit();
        }
    });

    let mut props = pw::properties::properties! {
        "media.type" => "Audio",
        "media.category" => "Playback",
        "media.role" => "Communication",
        "media.name" => "Aizu Voice Note Playback",
        "application.name" => "Aizu",
        "node.name" => "aizu-voice-note-playback",
    };
    if let Some(dev) = output_device.filter(|s| !s.is_empty()) {
        props.insert("target.object", dev);
    }

    let stream = pw::stream::StreamRc::new(core, "aizu-voice-note-playback", props)
        .map_err(|e| e.to_string())?;

    let cursor = Arc::new(AtomicU64::new(0));
    let total = pcm.len() as u64;

    let fin_err = Arc::clone(&finished);
    let loop_err_weak = mainloop.downgrade();
    let _listener = stream
        .add_local_listener::<()>()
        .state_changed(move |_stream, _ud, _old, new| {
            if let pw::stream::StreamState::Error(err) = new {
                log::warn!("PipeWire voice note playback stream error: {err}");
                fin_err.store(true, Ordering::Release);
                if let Some(ml) = loop_err_weak.upgrade() {
                    ml.quit();
                }
            }
        })
        .process(move |stream, _| unsafe {
            let b = stream.dequeue_raw_buffer();
            if b.is_null() {
                return;
            }
            let buf = (*b).buffer;
            if !buf.is_null() && (*buf).n_datas > 0 && !(*buf).datas.is_null() {
                let d = &mut *(*buf).datas;
                if !d.data.is_null() && !d.chunk.is_null() {
                    let stride = std::mem::size_of::<f32>();
                    let room = (d.maxsize as usize) / stride;
                    let want = if (*b).requested > 0 {
                        ((*b).requested as usize).min(room)
                    } else {
                        960.min(room)
                    };
                    let raw = std::slice::from_raw_parts_mut(d.data as *mut u8, want * stride);
                    if paused.load(Ordering::Relaxed) || finished.load(Ordering::Relaxed) {
                        raw.fill(0);
                    } else {
                        let cur = cursor.load(Ordering::Relaxed) as usize;
                        let avail = pcm.len().saturating_sub(cur).min(want);
                        for i in 0..avail {
                            raw[i * 4..i * 4 + 4].copy_from_slice(&pcm[cur + i].to_ne_bytes());
                        }
                        if avail < want {
                            raw[avail * 4..].fill(0);
                        }
                        let next = (cur + avail) as u64;
                        cursor.store(next, Ordering::Relaxed);
                        let pos_ms = (next * 1000) / (SAMPLE_RATE as u64);
                        position_ms.store(pos_ms, Ordering::Relaxed);
                        if next >= total {
                            finished.store(true, Ordering::Release);
                        }
                    }
                    let chunk = &mut *d.chunk;
                    chunk.offset = 0;
                    chunk.stride = stride as i32;
                    chunk.size = (want * stride) as u32;
                    (*b).size = want as u64;
                }
            }
            stream.queue_raw_buffer(b);
        })
        .register()
        .map_err(|e| e.to_string())?;

    let pod_bytes = build_mono_48k_pod()?;
    let mut params = [spa::pod::Pod::from_bytes(&pod_bytes).ok_or("invalid audio pod")?];
    stream
        .connect(
            spa::utils::Direction::Output,
            None,
            pw::stream::StreamFlags::AUTOCONNECT
                | pw::stream::StreamFlags::MAP_BUFFERS
                | pw::stream::StreamFlags::RT_PROCESS,
            &mut params,
        )
        .map_err(|e| e.to_string())?;

    mainloop.run();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ogg_opus_encode_decode_roundtrip_preserves_audio_and_duration() {
        // Generate 250 ms (non-multiple of 20 ms frame) of 440 Hz sine wave at 48 kHz
        // to test RFC 7845 pre_skip + EOS granule end-trimming accuracy.
        let n = SAMPLE_RATE as usize * 250 / 1000;
        let pcm: Vec<f32> = (0..n)
            .map(|i| 0.3 * (2.0 * std::f32::consts::PI * 440.0 * (i as f32) / 48_000.0).sin())
            .collect();
        let ogg = encode_ogg_opus(&pcm).expect("encode ogg opus");
        assert!(ogg.starts_with(b"OggS"));
        assert!(ogg.windows(8).any(|w| w == b"OpusHead"));
        assert!(ogg.windows(8).any(|w| w == b"OpusTags"));

        let (decoded, dur_ms) = decode_ogg_opus(&ogg).expect("decode ogg opus");
        assert_eq!(decoded.len(), n, "EOS granule + pre_skip should restore exact sample count");
        assert_eq!(dur_ms, 250);
        let peak = decoded.iter().fold(0.0f32, |m, s| m.max(s.abs()));
        assert!(peak > 0.05, "decoded sine peak too low: {peak}");

        // Corrupted Ogg page CRC must be rejected.
        let mut corrupted = ogg.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        assert!(decode_ogg_opus(&corrupted).is_err());
    }

    #[test]
    fn shutdown_waits_for_in_flight_voice_finish_guard() {
        let mgr = Arc::new(VoiceNoteManager::new(Arc::new(|_| {})));
        let guard = mgr.acquire_finish_guard();
        let finished = Arc::new(AtomicBool::new(false));
        let fin_bg = Arc::clone(&finished);
        let mgr_bg = Arc::clone(&mgr);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            assert!(mgr_bg.is_shutting_down());
            fin_bg.store(true, Ordering::Release);
            drop(guard);
        });
        mgr.begin_shutdown_and_wait();
        assert!(
            finished.load(Ordering::Acquire),
            "begin_shutdown_and_wait must wait for active voice finish guard before returning"
        );
        t.join().unwrap();
    }
}
