//! Pure-Rust Signal Voice Notes:
//! - RFC 7845 Ogg Opus muxer & demuxer using `libopus` (`OpusVoiceEncoder` / `OpusVoiceDecoder`)
//! - Live PipeWire microphone voice-note recorder with real-time duration & waveform levels
//! - Live PipeWire voice-note playback with play/pause/stop & position events

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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

fn ogg_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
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
    let mut granule = u64::from(pre_skip);
    let total_samples = pcm_48k_mono.len();
    let mut offset = 0usize;
    let mut frame_buf = vec![0.0f32; OPUS_FRAME_SAMPLES];

    // Emit at least one frame even for very short recordings.
    let total_frames = total_samples.div_ceil(OPUS_FRAME_SAMPLES).max(1);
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
        write_ogg_page(&mut out, hdr_type, granule, serial, seq, &[&pkt]);
        seq += 1;
    }

    Ok(out)
}

/// Decode an RFC 7845 Ogg Opus byte stream into 48 kHz mono `f32` PCM samples and duration in ms.
pub fn decode_ogg_opus(bytes: &[u8]) -> Result<(Vec<f32>, u64), String> {
    if bytes.len() < 27 || &bytes[..4] != b"OggS" {
        return Err("Not an Ogg Opus container".into());
    }
    let mut dec = OpusVoiceDecoder::new()?;
    let mut pcm_out = Vec::new();
    let mut pos = 0usize;
    let mut pre_skip = 0usize;
    let mut cur_pkt = Vec::new();

    while pos + 27 <= bytes.len() {
        if &bytes[pos..pos + 4] != b"OggS" {
            break;
        }
        let n_segs = bytes[pos + 26] as usize;
        let seg_start = pos + 27;
        let data_start = seg_start + n_segs;
        if data_start > bytes.len() {
            break;
        }
        let seg_table = &bytes[seg_start..data_start];
        let mut cursor = data_start;

        for &seg_len in seg_table {
            let sl = seg_len as usize;
            if cursor + sl > bytes.len() {
                break;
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
        pos = cursor;
    }

    if pre_skip > 0 && pre_skip < pcm_out.len() {
        pcm_out.drain(..pre_skip);
    }
    let duration_ms = ((pcm_out.len() as u64) * 1000) / (SAMPLE_RATE as u64);
    Ok((pcm_out, duration_ms))
}

// ---------------------------------------------------------------------------
// PipeWire Voice Note Recorder & Player
// ---------------------------------------------------------------------------

struct ActiveRecorder {
    quit_tx: pw::channel::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
    samples: Arc<Mutex<Vec<f32>>>,
    started_at: Instant,
}

struct ActivePlayback {
    message_id: String,
    attachment_index: usize,
    quit_tx: pw::channel::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
    paused: Arc<AtomicBool>,
    position_ms: Arc<AtomicU64>,
    duration_ms: u64,
}

/// Manages voice-note recording and inline playback over PipeWire.
pub struct VoiceNoteManager {
    on_event: EventCb,
    recorder: Mutex<Option<ActiveRecorder>>,
    playback: Mutex<Option<ActivePlayback>>,
}

impl VoiceNoteManager {
    pub fn new(on_event: EventCb) -> Self {
        Self {
            on_event,
            recorder: Mutex::new(None),
            playback: Mutex::new(None),
        }
    }

    /// Start capturing mono 48 kHz audio from the selected (or default) PipeWire input device.
    pub fn start_recording(&self, input_device: Option<&str>) -> Result<VoiceRecordingState, CoreError> {
        self.cancel_recording();
        let samples: Arc<Mutex<Vec<f32>>> = Arc::new(Mutex::new(Vec::with_capacity(48_000 * 10)));
        let levels: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();

        let s_t = Arc::clone(&samples);
        let l_t = Arc::clone(&levels);
        let on_ev = Arc::clone(&self.on_event);
        let dev = input_device.map(ToOwned::to_owned);
        let started_at = Instant::now();

        let thread = std::thread::Builder::new()
            .name("aizu-vn-rec".into())
            .spawn(move || {
                if let Err(e) = run_pw_record(quit_rx, s_t, l_t, on_ev, dev.as_deref(), started_at) {
                    log::warn!("PipeWire voice note capture unavailable ({e})");
                }
            })
            .map_err(|e| core_err(format!("spawn voice recorder: {e}")))?;

        let state = VoiceRecordingState {
            active: true,
            duration_ms: 0,
            levels: Vec::new(),
        };
        if let Ok(mut g) = self.recorder.lock() {
            *g = Some(ActiveRecorder {
                quit_tx,
                thread: Some(thread),
                samples,
                started_at,
            });
        }
        (self.on_event)(CoreEvent::VoiceRecordingState(state.clone()));
        Ok(state)
    }

    /// Stop recording, encode captured audio into a temporary Ogg Opus file, and return `(path, duration_ms)`.
    pub fn finish_recording(&self, out_dir: &Path) -> Result<(PathBuf, u64), CoreError> {
        let mut rec = self
            .recorder
            .lock()
            .map_err(|_| core_err("recorder mutex poisoned".into()))?
            .take()
            .ok_or_else(|| core_err("No active voice recording".into()))?;
        let _ = rec.quit_tx.send(());
        if let Some(t) = rec.thread.take() {
            let _ = t.join();
        }
        (self.on_event)(CoreEvent::VoiceRecordingState(VoiceRecordingState::default()));

        let pcm = rec
            .samples
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let duration_ms = if pcm.is_empty() {
            rec.started_at.elapsed().as_millis() as u64
        } else {
            ((pcm.len() as u64) * 1000) / (SAMPLE_RATE as u64)
        };
        let ogg_bytes = encode_ogg_opus(&pcm).map_err(core_err)?;
        let _ = std::fs::create_dir_all(out_dir);
        let file_name = format!("voice-note-{}.ogg", crate::db::now_ms());
        let path = out_dir.join(file_name);
        std::fs::write(&path, &ogg_bytes).map_err(|e| core_err(format!("write voice note: {e}")))?;
        Ok((path, duration_ms.max(100)))
    }

    /// Cancel an active recording without producing a file.
    pub fn cancel_recording(&self) {
        if let Ok(mut g) = self.recorder.lock()
            && let Some(mut rec) = g.take()
        {
            let _ = rec.quit_tx.send(());
            if let Some(t) = rec.thread.take() {
                let _ = t.join();
            }
            (self.on_event)(CoreEvent::VoiceRecordingState(VoiceRecordingState::default()));
        }
    }

    /// Play or toggle pause/resume on a local voice-note audio file.
    pub fn toggle_playback(
        &self,
        message_id: &str,
        attachment_index: usize,
        path: &Path,
        output_device: Option<&str>,
    ) -> Result<VoicePlaybackState, CoreError> {
        // Toggle pause if the exact same voice note is already loaded.
        if let Ok(g) = self.playback.lock()
            && let Some(active) = g.as_ref()
            && active.message_id == message_id
            && active.attachment_index == attachment_index
        {
            let was_paused = active.paused.load(Ordering::Relaxed);
            active.paused.store(!was_paused, Ordering::Relaxed);
            let st = VoicePlaybackState {
                message_id: message_id.to_owned(),
                attachment_index,
                playing: was_paused,
                position_ms: active.position_ms.load(Ordering::Relaxed),
                duration_ms: active.duration_ms,
            };
            (self.on_event)(CoreEvent::VoicePlaybackState(Some(st.clone())));
            return Ok(st);
        }

        self.stop_playback();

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

        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let paused = Arc::new(AtomicBool::new(false));
        let position_ms = Arc::new(AtomicU64::new(0));
        let paused_t = Arc::clone(&paused);
        let pos_t = Arc::clone(&position_ms);
        let on_ev = Arc::clone(&self.on_event);
        let mid = message_id.to_owned();
        let dev = output_device.map(ToOwned::to_owned);

        let thread = std::thread::Builder::new()
            .name("aizu-vn-play".into())
            .spawn(move || {
                if let Err(e) = run_pw_playback(
                    quit_rx,
                    pcm,
                    paused_t,
                    pos_t,
                    duration_ms,
                    mid,
                    attachment_index,
                    on_ev,
                    dev.as_deref(),
                ) {
                    log::warn!("PipeWire voice note playback failed ({e})");
                }
            })
            .map_err(|e| core_err(format!("spawn voice player: {e}")))?;

        let st = VoicePlaybackState {
            message_id: message_id.to_owned(),
            attachment_index,
            playing: true,
            position_ms: 0,
            duration_ms,
        };
        if let Ok(mut g) = self.playback.lock() {
            *g = Some(ActivePlayback {
                message_id: message_id.to_owned(),
                attachment_index,
                quit_tx,
                thread: Some(thread),
                paused,
                position_ms,
                duration_ms,
            });
        }
        (self.on_event)(CoreEvent::VoicePlaybackState(Some(st.clone())));
        Ok(st)
    }

    pub fn stop_playback(&self) {
        if let Ok(mut g) = self.playback.lock()
            && let Some(mut active) = g.take()
        {
            let _ = active.quit_tx.send(());
            if let Some(t) = active.thread.take() {
                let _ = t.join();
            }
            (self.on_event)(CoreEvent::VoicePlaybackState(None));
        }
    }
}

fn decode_via_ffmpeg_f32_mono(path: &Path) -> Result<(Vec<f32>, u64), CoreError> {
    let out = std::process::Command::new("ffmpeg")
        .args([
            "-v",
            "error",
            "-i",
            &path.to_string_lossy(),
            "-ac",
            "1",
            "-ar",
            "48000",
            "-f",
            "f32le",
            "pipe:1",
        ])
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
    samples: Arc<Mutex<Vec<f32>>>,
    levels: Arc<Mutex<Vec<u8>>>,
    on_event: EventCb,
    input_device: Option<&str>,
    started_at: Instant,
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
    let last_emit = Arc::new(Mutex::new(Instant::now()));

    let _listener = stream
        .add_local_listener::<()>()
        .process(move |stream, _| unsafe {
            let b = stream.dequeue_raw_buffer();
            if b.is_null() {
                return;
            }
            let buf = (*b).buffer;
            if !buf.is_null() && (*buf).n_datas > 0 && !(*buf).datas.is_null() {
                let d = &*(*buf).datas;
                if !d.data.is_null() && !d.chunk.is_null() {
                    let chunk = &*d.chunk;
                    let off = chunk.offset as usize;
                    let sz = chunk.size as usize;
                    if off + sz <= d.maxsize as usize && sz >= 4 {
                        let ptr = (d.data as *const u8).add(off);
                        let raw = std::slice::from_raw_parts(ptr, sz);
                        let mut sum_sq = 0.0f32;
                        let count = sz / 4;
                        if let Ok(mut g) = samples.try_lock() {
                            // Cap voice note recording at 5 minutes (14.4M samples).
                            if g.len() < 48_000 * 300 {
                                for c in raw.chunks_exact(4) {
                                    let s = f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                                    sum_sq += s * s;
                                    g.push(s);
                                }
                            }
                        }
                        if count > 0 {
                            let rms = (sum_sq / count as f32).sqrt();
                            let lvl = ((rms * 400.0).min(100.0)) as u8;
                            if let Ok(mut le) = last_emit.try_lock()
                                && le.elapsed() >= Duration::from_millis(120)
                            {
                                *le = Instant::now();
                                let lvls = if let Ok(mut lg) = levels.try_lock() {
                                    lg.push(lvl);
                                    if lg.len() > 32 {
                                        lg.remove(0);
                                    }
                                    lg.clone()
                                } else {
                                    Vec::new()
                                };
                                (on_event)(CoreEvent::VoiceRecordingState(VoiceRecordingState {
                                    active: true,
                                    duration_ms: started_at.elapsed().as_millis() as u64,
                                    levels: lvls,
                                }));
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

#[allow(clippy::too_many_arguments)]
fn run_pw_playback(
    quit_rx: pw::channel::Receiver<()>,
    pcm: Vec<f32>,
    paused: Arc<AtomicBool>,
    position_ms: Arc<AtomicU64>,
    duration_ms: u64,
    message_id: String,
    attachment_index: usize,
    on_event: EventCb,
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
    let last_emit = Arc::new(Mutex::new(Instant::now()));
    let done_loop = mainloop.downgrade();
    let on_ev = Arc::clone(&on_event);
    let mid = message_id.clone();

    let _listener = stream
        .add_local_listener::<()>()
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
                    if paused.load(Ordering::Relaxed) {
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
                            (on_ev)(CoreEvent::VoicePlaybackState(None));
                            if let Some(ml) = done_loop.upgrade() {
                                ml.quit();
                            }
                        } else if let Ok(mut le) = last_emit.try_lock()
                            && le.elapsed() >= Duration::from_millis(150)
                        {
                            *le = Instant::now();
                            (on_ev)(CoreEvent::VoicePlaybackState(Some(VoicePlaybackState {
                                message_id: mid.clone(),
                                attachment_index,
                                playing: true,
                                position_ms: pos_ms,
                                duration_ms,
                            })));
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
        // Generate 240 ms (4 Opus 60 ms frames) of 440 Hz sine wave at 48 kHz.
        let n = SAMPLE_RATE as usize * 240 / 1000;
        let pcm: Vec<f32> = (0..n)
            .map(|i| 0.3 * (2.0 * std::f32::consts::PI * 440.0 * (i as f32) / 48_000.0).sin())
            .collect();
        let ogg = encode_ogg_opus(&pcm).expect("encode ogg opus");
        assert!(ogg.starts_with(b"OggS"));
        assert!(ogg.windows(8).any(|w| w == b"OpusHead"));
        assert!(ogg.windows(8).any(|w| w == b"OpusTags"));

        let (decoded, dur_ms) = decode_ogg_opus(&ogg).expect("decode ogg opus");
        assert!(decoded.len() >= n / 2, "decoded {} samples", decoded.len());
        assert!(dur_ms >= 180 && dur_ms <= 300, "duration_ms={dur_ms}");
        let peak = decoded.iter().fold(0.0f32, |m, s| m.max(s.abs()));
        assert!(peak > 0.05, "decoded sine peak too low: {peak}");
    }
}
