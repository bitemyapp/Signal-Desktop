//! Native Linux PipeWire full-duplex voice I/O + `libopus` VOIP codec
//! (48 kHz mono, 60 ms / 2880-sample frames, 32 kbps CBR, in-band FEC, DTX)
//! matching Signal RingRTC's Opus audio parameters.

use std::ffi::{c_float, c_int, c_uchar, c_void};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use pipewire as pw;
use pw::spa;

pub const SAMPLE_RATE: i32 = 48_000;
pub const CHANNELS: i32 = 1;
/// Signal RingRTC V4 uses `ptime=60` (60 ms = 2880 samples @ 48 kHz).
pub const OPUS_FRAME_SAMPLES: usize = 2880;
/// Maximum Opus decoded frame (120 ms @ 48 kHz).
const MAX_DECODE_SAMPLES: usize = 5760;

// libopus C API constants
const OPUS_APPLICATION_VOIP: c_int = 2048;
const OPUS_SET_BITRATE_REQUEST: c_int = 4002;
const OPUS_SET_VBR_REQUEST: c_int = 4006;
const OPUS_SET_INBAND_FEC_REQUEST: c_int = 4012;
const OPUS_SET_PACKET_LOSS_PERC_REQUEST: c_int = 4014;
const OPUS_SET_DTX_REQUEST: c_int = 4016;

unsafe extern "C" {
    fn opus_encoder_create(
        fs: i32,
        channels: c_int,
        application: c_int,
        error: *mut c_int,
    ) -> *mut c_void;
    fn opus_encoder_destroy(st: *mut c_void);
    fn opus_encoder_ctl(st: *mut c_void, request: c_int, ...) -> c_int;
    fn opus_encode_float(
        st: *mut c_void,
        pcm: *const c_float,
        frame_size: c_int,
        data: *mut c_uchar,
        max_data_bytes: i32,
    ) -> i32;

    fn opus_decoder_create(fs: i32, channels: c_int, error: *mut c_int) -> *mut c_void;
    fn opus_decoder_destroy(st: *mut c_void);
    fn opus_decode_float(
        st: *mut c_void,
        data: *const c_uchar,
        len: i32,
        pcm: *mut c_float,
        frame_size: c_int,
        decode_fec: c_int,
    ) -> c_int;
}

/// Safe wrapper around a `libopus` 48 kHz mono VOIP encoder configured to match Signal RingRTC.
pub struct OpusVoiceEncoder {
    raw: *mut c_void,
}

unsafe impl Send for OpusVoiceEncoder {}

impl OpusVoiceEncoder {
    pub fn new() -> Result<Self, String> {
        let mut err: c_int = 0;
        let raw = unsafe { opus_encoder_create(SAMPLE_RATE, CHANNELS, OPUS_APPLICATION_VOIP, &mut err) };
        if raw.is_null() || err != 0 {
            return Err(format!("opus_encoder_create failed (err={err})"));
        }
        unsafe {
            // Match Signal RingRTC V4 parameters: 32 kbps CBR, in-band FEC, DTX
            let _ = opus_encoder_ctl(raw, OPUS_SET_BITRATE_REQUEST, 32_000i32);
            let _ = opus_encoder_ctl(raw, OPUS_SET_VBR_REQUEST, 0i32);
            let _ = opus_encoder_ctl(raw, OPUS_SET_INBAND_FEC_REQUEST, 1i32);
            let _ = opus_encoder_ctl(raw, OPUS_SET_DTX_REQUEST, 1i32);
            let _ = opus_encoder_ctl(raw, OPUS_SET_PACKET_LOSS_PERC_REQUEST, 5i32);
        }
        Ok(Self { raw })
    }

    pub fn encode(&mut self, pcm: &[f32]) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; 1276];
        let n = unsafe {
            opus_encode_float(
                self.raw,
                pcm.as_ptr(),
                pcm.len() as c_int,
                out.as_mut_ptr(),
                out.len() as i32,
            )
        };
        if n < 0 {
            return Err(format!("opus_encode_float error {n}"));
        }
        out.truncate(n as usize);
        Ok(out)
    }
}

impl Drop for OpusVoiceEncoder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { opus_encoder_destroy(self.raw) };
        }
    }
}

/// Safe wrapper around a `libopus` 48 kHz mono decoder with PLC support.
pub struct OpusVoiceDecoder {
    raw: *mut c_void,
}

unsafe impl Send for OpusVoiceDecoder {}

impl OpusVoiceDecoder {
    pub fn new() -> Result<Self, String> {
        let mut err: c_int = 0;
        let raw = unsafe { opus_decoder_create(SAMPLE_RATE, CHANNELS, &mut err) };
        if raw.is_null() || err != 0 {
            return Err(format!("opus_decoder_create failed (err={err})"));
        }
        Ok(Self { raw })
    }

    pub fn decode(&mut self, packet: &[u8]) -> Result<Vec<f32>, String> {
        let mut pcm = vec![0.0f32; MAX_DECODE_SAMPLES];
        let n = unsafe {
            opus_decode_float(
                self.raw,
                packet.as_ptr(),
                packet.len() as i32,
                pcm.as_mut_ptr(),
                MAX_DECODE_SAMPLES as c_int,
                0,
            )
        };
        if n < 0 {
            return Err(format!("opus_decode_float error {n}"));
        }
        pcm.truncate(n as usize);
        Ok(pcm)
    }
}

impl Drop for OpusVoiceDecoder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { opus_decoder_destroy(self.raw) };
        }
    }
}

/// Preallocated fixed-capacity PCM ring buffer (zero heap reallocations on the RT audio thread).
struct FixedPcmRing {
    buf: Vec<f32>,
    read: usize,
    write: usize,
    len: usize,
}

impl FixedPcmRing {
    fn new(cap: usize) -> Self {
        Self {
            buf: vec![0.0; cap.max(1)],
            read: 0,
            write: 0,
            len: 0,
        }
    }

    fn push_slice(&mut self, samples: &[f32]) {
        let cap = self.buf.len();
        for &s in samples {
            if self.len == cap {
                self.read = (self.read + 1) % cap;
                self.len -= 1;
            }
            self.buf[self.write] = s;
            self.write = (self.write + 1) % cap;
            self.len += 1;
        }
    }

    fn pop(&mut self) -> Option<f32> {
        if self.len == 0 {
            return None;
        }
        let s = self.buf[self.read];
        self.read = (self.read + 1) % self.buf.len();
        self.len -= 1;
        Some(s)
    }
}

/// Shared audio buffers & live level meters between the PipeWire RT thread and the call task.
pub struct AudioBuffers {
    /// Captured mic samples waiting to be Opus-encoded (48 kHz mono f32).
    capture_q: Mutex<FixedPcmRing>,
    /// Decoded remote voice samples waiting to be played via PipeWire (48 kHz mono f32).
    playback_q: Mutex<FixedPcmRing>,
    pub muted: AtomicBool,
    pub local_level: AtomicU8,
    pub remote_level: AtomicU8,
}

impl AudioBuffers {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            capture_q: Mutex::new(FixedPcmRing::new(OPUS_FRAME_SAMPLES * 4)),
            playback_q: Mutex::new(FixedPcmRing::new(OPUS_FRAME_SAMPLES * 6)),
            muted: AtomicBool::new(false),
            local_level: AtomicU8::new(0),
            remote_level: AtomicU8::new(0),
        })
    }

    /// Pop a full 60 ms (`OPUS_FRAME_SAMPLES`) captured mic frame if available.
    pub fn take_capture_frame(&self) -> Option<Vec<f32>> {
        let mut q = self.capture_q.lock().ok()?;
        if q.len < OPUS_FRAME_SAMPLES {
            return None;
        }
        let mut frame = Vec::with_capacity(OPUS_FRAME_SAMPLES);
        for _ in 0..OPUS_FRAME_SAMPLES {
            if let Some(s) = q.pop() {
                frame.push(s);
            }
        }
        Some(frame)
    }

    /// Push decoded remote PCM samples into the fixed-capacity playout ring (~360 ms).
    pub fn push_playback(&self, samples: &[f32]) {
        self.remote_level.store(compute_level_u8(samples), Ordering::Relaxed);
        if let Ok(mut q) = self.playback_q.lock() {
            q.push_slice(samples);
        }
    }

    /// Called on PipeWire RT thread: non-blocking `try_lock` and zero allocations.
    fn push_capture_rt(&self, samples: &[f32]) {
        if self.muted.load(Ordering::Relaxed) {
            self.local_level.store(0, Ordering::Relaxed);
            return;
        }
        self.local_level.store(compute_level_u8(samples), Ordering::Relaxed);
        if let Ok(mut q) = self.capture_q.try_lock() {
            q.push_slice(samples);
        }
    }

    /// Called on PipeWire RT thread: non-blocking `try_lock` and zero allocations.
    fn drain_playback_rt(&self, out: &mut [f32]) {
        if let Ok(mut q) = self.playback_q.try_lock() {
            for slot in out.iter_mut() {
                *slot = q.pop().unwrap_or(0.0);
            }
        } else {
            out.fill(0.0);
        }
    }
}

fn compute_level_u8(samples: &[f32]) -> u8 {
    if samples.is_empty() {
        return 0;
    }
    let sum_sq: f32 = samples.iter().map(|s| s * s).sum();
    let rms = (sum_sq / samples.len() as f32).sqrt();
    // Map voice RMS (0.0 .. ~0.25) smoothly to 0..=100
    ((rms * 400.0).min(100.0)) as u8
}

/// Active PipeWire full-duplex voice session (owns its own PipeWire main-loop thread).
pub struct PipeWireCallAudio {
    quit_tx: Option<pw::channel::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub buffers: Arc<AudioBuffers>,
}

impl PipeWireCallAudio {
    /// Start PipeWire capture + playback streams on a dedicated thread.
    /// If PipeWire is unavailable (e.g. headless test), returns a silent fallback session cleanly.
    pub fn start(peer_label: &str) -> Self {
        Self::start_with_devices(peer_label, None, None)
    }

    pub fn start_with_devices(
        peer_label: &str,
        input_device: Option<&str>,
        output_device: Option<&str>,
    ) -> Self {
        let buffers = AudioBuffers::new();
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let bufs = Arc::clone(&buffers);
        let label = peer_label.to_owned();
        let in_dev = input_device.map(ToOwned::to_owned);
        let out_dev = output_device.map(ToOwned::to_owned);

        let thread = std::thread::Builder::new()
            .name("aizu-call-pw".into())
            .spawn(move || {
                if let Err(err) =
                    run_pipewire_duplex(quit_rx, bufs, &label, in_dev.as_deref(), out_dev.as_deref())
                {
                    log::warn!("PipeWire voice audio unavailable ({err}); running in silent fallback");
                }
            })
            .ok();

        Self {
            quit_tx: thread.as_ref().map(|_| quit_tx),
            thread,
            buffers,
        }
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.quit_tx.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for PipeWireCallAudio {
    fn drop(&mut self) {
        self.stop();
    }
}

fn build_mono_48k_f32_pod() -> Result<Vec<u8>, String> {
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

fn run_pipewire_duplex(
    quit_rx: pw::channel::Receiver<()>,
    buffers: Arc<AudioBuffers>,
    peer_label: &str,
    input_device: Option<&str>,
    output_device: Option<&str>,
) -> Result<(), String> {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).map_err(|e| e.to_string())?;
    let context = pw::context::ContextRc::new(&mainloop, None).map_err(|e| e.to_string())?;
    let core = context.connect_rc(None).map_err(|e| e.to_string())?;

    let loop_weak = mainloop.downgrade();
    let _quit_attach = quit_rx.attach(mainloop.loop_(), move |_| {
        if let Some(ml) = loop_weak.upgrade() {
            ml.quit();
        }
    });

    let pod_bytes = build_mono_48k_f32_pod()?;

    // 1. Playback stream (remote voice -> speakers/headphones)
    let mut play_props = pw::properties::properties! {
        "media.type" => "Audio",
        "media.category" => "Playback",
        "media.role" => "Communication",
        "media.name" => format!("Signal Call — {peer_label}").as_str(),
        "application.name" => "Aizu",
        "application.id" => "org.aizome.Aizu",
        "node.name" => "aizu-call-playback",
        "node.latency" => "960/48000",
    };
    if let Some(out_dev) = output_device.filter(|s| !s.is_empty()) {
        play_props.insert("target.object", out_dev);
    }
    let play_stream = pw::stream::StreamRc::new(core.clone(), "aizu-call-playback", play_props)
        .map_err(|e| e.to_string())?;
    let play_bufs = Arc::clone(&buffers);
    let _play_listener = play_stream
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
                    if want > 0 && (d.data as usize).is_multiple_of(std::mem::align_of::<f32>()) {
                        let out = std::slice::from_raw_parts_mut(d.data as *mut f32, want);
                        play_bufs.drain_playback_rt(out);
                    } else if want > 0 {
                        let raw = std::slice::from_raw_parts_mut(d.data as *mut u8, want * stride);
                        let mut tmp = [0.0f32; 960];
                        let mut done = 0;
                        while done < want {
                            let n = (want - done).min(tmp.len());
                            play_bufs.drain_playback_rt(&mut tmp[..n]);
                            for (i, &s) in tmp[..n].iter().enumerate() {
                                let o = (done + i) * stride;
                                raw[o..o + stride].copy_from_slice(&s.to_ne_bytes());
                            }
                            done += n;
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
    let mut play_params = [spa::pod::Pod::from_bytes(&pod_bytes).ok_or("invalid playback pod")?];
    play_stream
        .connect(
            spa::utils::Direction::Output,
            None,
            pw::stream::StreamFlags::AUTOCONNECT
                | pw::stream::StreamFlags::MAP_BUFFERS
                | pw::stream::StreamFlags::RT_PROCESS,
            &mut play_params,
        )
        .map_err(|e| e.to_string())?;

    // 2. Capture stream (microphone -> Opus encoder)
    let mut cap_props = pw::properties::properties! {
        "media.type" => "Audio",
        "media.category" => "Capture",
        "media.role" => "Communication",
        "media.name" => format!("Signal Call Mic — {peer_label}").as_str(),
        "application.name" => "Aizu",
        "application.id" => "org.aizome.Aizu",
        "node.name" => "aizu-call-capture",
        "node.latency" => "960/48000",
    };
    if let Some(in_dev) = input_device.filter(|s| !s.is_empty()) {
        cap_props.insert("target.object", in_dev);
    }
    let cap_stream = pw::stream::StreamRc::new(core, "aizu-call-capture", cap_props)
        .map_err(|e| e.to_string())?;
    let cap_bufs = Arc::clone(&buffers);
    let _cap_listener = cap_stream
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
                    let offset = chunk.offset as usize;
                    let size = chunk.size as usize;
                    if let Some(end) = offset.checked_add(size)
                        && end <= d.maxsize as usize
                    {
                        let stride = std::mem::size_of::<f32>();
                        let count = size / stride;
                        let byte_ptr = (d.data as *const u8).add(offset);
                        if count > 0 && (byte_ptr as usize).is_multiple_of(std::mem::align_of::<f32>()) {
                            let samples = std::slice::from_raw_parts(byte_ptr as *const f32, count);
                            cap_bufs.push_capture_rt(samples);
                        } else if count > 0 {
                            let raw = std::slice::from_raw_parts(byte_ptr, count * stride);
                            let mut tmp = [0.0f32; 960];
                            let mut done = 0;
                            while done < count {
                                let n = (count - done).min(tmp.len());
                                for (i, slot) in tmp[..n].iter_mut().enumerate() {
                                    let o = (done + i) * stride;
                                    *slot = f32::from_ne_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]]);
                                }
                                cap_bufs.push_capture_rt(&tmp[..n]);
                                done += n;
                            }
                        }
                    }
                }
            }
            stream.queue_raw_buffer(b);
        })
        .register()
        .map_err(|e| e.to_string())?;
    let mut cap_params = [spa::pod::Pod::from_bytes(&pod_bytes).ok_or("invalid capture pod")?];
    cap_stream
        .connect(
            spa::utils::Direction::Input,
            None,
            pw::stream::StreamFlags::AUTOCONNECT
                | pw::stream::StreamFlags::MAP_BUFFERS
                | pw::stream::StreamFlags::RT_PROCESS,
            &mut cap_params,
        )
        .map_err(|e| e.to_string())?;

    mainloop.run();
    let _ = play_stream.disconnect();
    let _ = cap_stream.disconnect();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_60ms_voip_roundtrip() {
        let mut enc = OpusVoiceEncoder::new().expect("create opus encoder");
        let mut dec = OpusVoiceDecoder::new().expect("create opus decoder");

        // 440 Hz sine wave (60 ms @ 48 kHz = 2880 samples)
        let pcm: Vec<f32> = (0..OPUS_FRAME_SAMPLES)
            .map(|i| (2.0 * std::f32::consts::PI * 440.0 * i as f32 / SAMPLE_RATE as f32).sin() * 0.25)
            .collect();
        let encoded = enc.encode(&pcm).expect("encode 60ms opus");
        assert!(!encoded.is_empty() && encoded.len() < 500);

        let decoded = dec.decode(&encoded).expect("decode 60ms opus");
        assert_eq!(decoded.len(), OPUS_FRAME_SAMPLES);
        assert!(compute_level_u8(&decoded) > 5);
    }
}
