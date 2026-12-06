//! Pure-Rust Signal 1:1 Video engine:
//! - Safe `libvpx` VP8 real-time encoder & decoder (via ABI-safe `csrc/vpx_shim.c`)
//! - RFC 7741 VP8 RTP packetizer & depacketizer (+ RFC 2198 RED unwrapping)
//! - Fast BT.601 YUV420 / YUYV / NV12 <-> premultiplied opaque RGBA conversion
//! - Native Linux V4L2 camera capture (`mmap` streaming, zero external crate deps)

use std::collections::BTreeMap;
use std::ffi::{CString, c_int, c_void};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// RingRTC V4 video RTP constants (verified from `signalapp/webrtc` `constants.h` & `peer_connection.cc`).
pub const VP8_PT: u8 = 108;
pub const RED_PT: u8 = 120;
pub const CALLER_VIDEO_SSRC: u32 = 1003;
pub const CALLEE_VIDEO_SSRC: u32 = 2003;
pub const VIDEO_CLOCK_HZ: u32 = 90_000;
pub const DEFAULT_VIDEO_FPS: u32 = 15;
pub const DEFAULT_VIDEO_WIDTH: u32 = 640;
pub const DEFAULT_VIDEO_HEIGHT: u32 = 480;
pub const DEFAULT_VIDEO_BITRATE_KBPS: u32 = 650;
pub const MAX_VP8_RTP_PAYLOAD: usize = 1180;

// ---------------------------------------------------------------------------
// FFI bindings to `csrc/vpx_shim.c`
// ---------------------------------------------------------------------------

#[repr(C)]
struct AizuVp8Encoder {
    _private: [u8; 0],
}

#[repr(C)]
struct AizuVp8Decoder {
    _private: [u8; 0],
}

type AizuVp8FrameCb = unsafe extern "C" fn(
    userdata: *mut c_void,
    y: *const u8,
    y_stride: c_int,
    u: *const u8,
    u_stride: c_int,
    v: *const u8,
    v_stride: c_int,
    width: u32,
    height: u32,
);

unsafe extern "C" {
    fn aizu_vp8_enc_new(width: u32, height: u32, fps: u32, bitrate_kbps: u32) -> *mut AizuVp8Encoder;
    fn aizu_vp8_enc_set_bitrate(enc: *mut AizuVp8Encoder, bitrate_kbps: u32) -> c_int;
    fn aizu_vp8_enc_encode(
        enc: *mut AizuVp8Encoder,
        y: *const u8,
        u: *const u8,
        v: *const u8,
        pts: i64,
        force_keyframe: c_int,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
        out_is_keyframe: *mut c_int,
    ) -> c_int;
    fn aizu_vp8_enc_free(enc: *mut AizuVp8Encoder);

    fn aizu_vp8_dec_new() -> *mut AizuVp8Decoder;
    fn aizu_vp8_dec_decode(
        dec: *mut AizuVp8Decoder,
        data: *const u8,
        len: usize,
        cb: AizuVp8FrameCb,
        userdata: *mut c_void,
    ) -> c_int;
    fn aizu_vp8_dec_free(dec: *mut AizuVp8Decoder);
}

// ---------------------------------------------------------------------------
// Frame types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct I420Frame {
    pub width: u32,
    pub height: u32,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
}

#[derive(Clone)]
pub struct RgbaFrame {
    pub width: u32,
    pub height: u32,
    /// Opaque premultiplied RGBA (`alpha == 255`), `width * height * 4` bytes.
    pub rgba: Arc<[u8]>,
}

pub struct CapturedFrame {
    pub i420: I420Frame,
    pub preview_rgba: RgbaFrame,
}

// ---------------------------------------------------------------------------
// Safe VP8 Encoder & Decoder
// ---------------------------------------------------------------------------

pub struct Vp8Encoder {
    ptr: *mut AizuVp8Encoder,
    width: u32,
    height: u32,
    scratch: Vec<u8>,
}

unsafe impl Send for Vp8Encoder {}

impl Vp8Encoder {
    pub fn new(width: u32, height: u32, fps: u32, bitrate_kbps: u32) -> Result<Self, String> {
        let ptr = unsafe { aizu_vp8_enc_new(width, height, fps, bitrate_kbps) };
        if ptr.is_null() {
            return Err(format!("libvpx VP8 encoder init failed for {width}x{height}@{fps}"));
        }
        Ok(Self {
            ptr,
            width,
            height,
            scratch: vec![0u8; 512 * 1024],
        })
    }

    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn set_bitrate_kbps(&mut self, kbps: u32) {
        unsafe {
            let _ = aizu_vp8_enc_set_bitrate(self.ptr, kbps);
        }
    }

    /// Encode an I420 frame into compressed VP8 bytes plus `is_keyframe`.
    pub fn encode(
        &mut self,
        frame: &I420Frame,
        pts: i64,
        force_keyframe: bool,
    ) -> Result<Option<(Vec<u8>, bool)>, String> {
        if frame.width != self.width || frame.height != self.height {
            return Err(format!(
                "VP8 encoder dimension mismatch: expected {}x{}, got {}x{}",
                self.width, self.height, frame.width, frame.height
            ));
        }
        let expected_y = (self.width as usize) * (self.height as usize);
        let expected_c = (self.width as usize / 2) * (self.height as usize / 2);
        if frame.y.len() < expected_y || frame.u.len() < expected_c || frame.v.len() < expected_c {
            return Err("I420 plane buffer too small".into());
        }

        let mut out_len: usize = 0;
        let mut is_kf: c_int = 0;
        let rc = unsafe {
            aizu_vp8_enc_encode(
                self.ptr,
                frame.y.as_ptr(),
                frame.u.as_ptr(),
                frame.v.as_ptr(),
                pts,
                c_int::from(force_keyframe),
                self.scratch.as_mut_ptr(),
                self.scratch.len(),
                &mut out_len,
                &mut is_kf,
            )
        };
        if rc != 0 {
            return Err(format!("vpx_codec_encode failed (rc={rc})"));
        }
        if out_len == 0 {
            return Ok(None);
        }
        Ok(Some((self.scratch[..out_len].to_vec(), is_kf != 0)))
    }
}

impl Drop for Vp8Encoder {
    fn drop(&mut self) {
        unsafe { aizu_vp8_enc_free(self.ptr) };
    }
}

pub struct Vp8Decoder {
    ptr: *mut AizuVp8Decoder,
}

unsafe impl Send for Vp8Decoder {}

impl Vp8Decoder {
    pub fn new() -> Result<Self, String> {
        let ptr = unsafe { aizu_vp8_dec_new() };
        if ptr.is_null() {
            return Err("libvpx VP8 decoder init failed".into());
        }
        Ok(Self { ptr })
    }

    pub fn decode_rgba(&mut self, vp8_bitstream: &[u8]) -> Result<Option<RgbaFrame>, String> {
        if vp8_bitstream.is_empty() {
            return Ok(None);
        }
        let mut out: Option<RgbaFrame> = None;

        unsafe extern "C" fn on_frame(
            userdata: *mut c_void,
            y: *const u8,
            y_stride: c_int,
            u: *const u8,
            u_stride: c_int,
            v: *const u8,
            v_stride: c_int,
            width: u32,
            height: u32,
        ) {
            if userdata.is_null() || y.is_null() || u.is_null() || v.is_null() {
                return;
            }
            if width == 0 || height == 0 || width > 4096 || height > 4096 {
                return;
            }
            if y_stride < width as c_int || u_stride < (width / 2) as c_int || v_stride < (width / 2) as c_int {
                return;
            }
            let slot = unsafe { &mut *(userdata as *mut Option<RgbaFrame>) };
            let ys = y_stride as usize;
            let us = u_stride as usize;
            let vs = v_stride as usize;
            let h = height as usize;
            let ch = (height as usize).div_ceil(2);
            let y_slice = unsafe { std::slice::from_raw_parts(y, ys * h) };
            let u_slice = unsafe { std::slice::from_raw_parts(u, us * ch) };
            let v_slice = unsafe { std::slice::from_raw_parts(v, vs * ch) };
            let rgba = i420_planes_to_rgba(y_slice, ys, u_slice, us, v_slice, vs, width, height);
            *slot = Some(RgbaFrame { width, height, rgba });
        }

        let rc = unsafe {
            aizu_vp8_dec_decode(
                self.ptr,
                vp8_bitstream.as_ptr(),
                vp8_bitstream.len(),
                on_frame,
                (&mut out as *mut Option<RgbaFrame>).cast::<c_void>(),
            )
        };
        if rc < 0 {
            return Err(format!("vpx_codec_decode failed (rc={rc})"));
        }
        Ok(out)
    }
}

impl Drop for Vp8Decoder {
    fn drop(&mut self) {
        unsafe { aizu_vp8_dec_free(self.ptr) };
    }
}

// ---------------------------------------------------------------------------
// Fast BT.601 Color Conversions
// ---------------------------------------------------------------------------

#[inline]
fn clamp_u8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

#[inline]
fn yuv_to_rgb(y: u8, u: u8, v: u8) -> [u8; 4] {
    let c = i32::from(y) - 16;
    let d = i32::from(u) - 128;
    let e = i32::from(v) - 128;
    let y298 = 298 * c + 128;
    let r = clamp_u8((y298 + 409 * e) >> 8);
    let g = clamp_u8((y298 - 100 * d - 208 * e) >> 8);
    let b = clamp_u8((y298 + 516 * d) >> 8);
    [r, g, b, 255]
}

/// Convert strided I420 planes into opaque premultiplied RGBA (`alpha == 255`).
pub fn i420_planes_to_rgba(
    y: &[u8],
    y_stride: usize,
    u: &[u8],
    u_stride: usize,
    v: &[u8],
    v_stride: usize,
    width: u32,
    height: u32,
) -> Arc<[u8]> {
    let w = width as usize;
    let h = height as usize;
    let mut out = vec![0u8; w * h * 4];
    for row in 0..h {
        let y_row = &y[row * y_stride..row * y_stride + w];
        let u_row = &u[(row / 2) * u_stride..];
        let v_row = &v[(row / 2) * v_stride..];
        let dst_row = &mut out[row * w * 4..(row + 1) * w * 4];
        for col in 0..w {
            let px = yuv_to_rgb(y_row[col], u_row[col / 2], v_row[col / 2]);
            let o = col * 4;
            dst_row[o..o + 4].copy_from_slice(&px);
        }
    }
    Arc::from(out)
}

/// Convert RGBA pixels (`width * height * 4`) to tightly packed I420 (even dimensions).
pub fn rgba_to_i420(rgba: &[u8], width: u32, height: u32) -> I420Frame {
    let w = (width & !1).max(2) as usize;
    let h = (height & !1).max(2) as usize;
    let cw = w / 2;
    let ch = h / 2;
    let src_w = width as usize;
    let mut y = vec![0u8; w * h];
    let mut u = vec![0u8; cw * ch];
    let mut v = vec![0u8; cw * ch];

    for row in 0..h {
        for col in 0..w {
            let idx = (row * src_w + col) * 4;
            let r = i32::from(rgba[idx]);
            let g = i32::from(rgba[idx + 1]);
            let b = i32::from(rgba[idx + 2]);
            y[row * w + col] = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
        }
    }

    for row in 0..ch {
        for col in 0..cw {
            let mut r_sum = 0i32;
            let mut g_sum = 0i32;
            let mut b_sum = 0i32;
            for dy in 0..2 {
                for dx in 0..2 {
                    let idx = ((row * 2 + dy) * src_w + (col * 2 + dx)) * 4;
                    r_sum += i32::from(rgba[idx]);
                    g_sum += i32::from(rgba[idx + 1]);
                    b_sum += i32::from(rgba[idx + 2]);
                }
            }
            let r = r_sum >> 2;
            let g = g_sum >> 2;
            let b = b_sum >> 2;
            u[row * cw + col] = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
            v[row * cw + col] = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
        }
    }

    I420Frame { width: w as u32, height: h as u32, y, u, v }
}

/// Convert packed YUYV (`Y0 U Y1 V`) camera buffer (respecting V4L2 `bytesperline`) to I420
/// (un-mirrored for remote) + horizontally mirrored RGBA (natural self-view preview).
fn yuyv_to_captured(
    yuyv: &[u8],
    src_w: u32,
    src_h: u32,
    bytesperline: u32,
    dst_w: u32,
    dst_h: u32,
) -> Option<CapturedFrame> {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let stride = (bytesperline as usize).max(sw * 2);
    if sw < 2 || sh < 2 || yuyv.len() < stride.checked_mul(sh)? {
        return None;
    }
    let dw = (dst_w & !1).max(2) as usize;
    let dh = (dst_h & !1).max(2) as usize;
    let cw = dw / 2;
    let ch = dh / 2;

    let mut y_plane = vec![0u8; dw * dh];
    let mut u_plane = vec![0u8; cw * ch];
    let mut v_plane = vec![0u8; cw * ch];
    let mut rgba = vec![0u8; dw * dh * 4];

    for row in 0..dh {
        let sy = (row * sh) / dh;
        let src_row = &yuyv[sy * stride..sy * stride + sw * 2];
        for col in 0..dw {
            let sx = (col * sw) / dw;
            let pair = (sx / 2) * 4;
            let y_val = if (sx & 1) == 0 { src_row[pair] } else { src_row[pair + 2] };
            let u_val = src_row[pair + 1];
            let v_val = src_row[pair + 3];

            y_plane[row * dw + col] = y_val;
            if (row & 1) == 0 && (col & 1) == 0 {
                u_plane[(row / 2) * cw + (col / 2)] = u_val;
                v_plane[(row / 2) * cw + (col / 2)] = v_val;
            }

            // Mirror horizontally for natural self-view.
            let mcol = dw - 1 - col;
            let px = yuv_to_rgb(y_val, u_val, v_val);
            let o = (row * dw + mcol) * 4;
            rgba[o..o + 4].copy_from_slice(&px);
        }
    }

    Some(CapturedFrame {
        i420: I420Frame {
            width: dw as u32,
            height: dh as u32,
            y: y_plane,
            u: u_plane,
            v: v_plane,
        },
        preview_rgba: RgbaFrame {
            width: dw as u32,
            height: dh as u32,
            rgba: Arc::from(rgba),
        },
    })
}

/// Convert NV12 (`Y` plane followed by interleaved `UV` plane, respecting `bytesperline`) to `CapturedFrame`.
fn nv12_to_captured(
    nv12: &[u8],
    src_w: u32,
    src_h: u32,
    bytesperline: u32,
    dst_w: u32,
    dst_h: u32,
) -> Option<CapturedFrame> {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let stride = (bytesperline as usize).max(sw);
    let y_bytes = stride.checked_mul(sh)?;
    let uv_bytes = stride.checked_mul(sh / 2)?;
    if sw < 2 || sh < 2 || nv12.len() < y_bytes.checked_add(uv_bytes)? {
        return None;
    }
    let uv_base = y_bytes;
    let dw = (dst_w & !1).max(2) as usize;
    let dh = (dst_h & !1).max(2) as usize;
    let cw = dw / 2;
    let ch = dh / 2;

    let mut y_plane = vec![0u8; dw * dh];
    let mut u_plane = vec![0u8; cw * ch];
    let mut v_plane = vec![0u8; cw * ch];
    let mut rgba = vec![0u8; dw * dh * 4];

    for row in 0..dh {
        let sy = (row * sh) / dh;
        let suv_row = uv_base + (sy / 2) * stride;
        for col in 0..dw {
            let sx = (col * sw) / dw;
            let y_val = nv12[sy * stride + sx];
            let uv_off = suv_row + (sx & !1);
            let u_val = nv12[uv_off];
            let v_val = nv12[uv_off + 1];

            y_plane[row * dw + col] = y_val;
            if (row & 1) == 0 && (col & 1) == 0 {
                u_plane[(row / 2) * cw + (col / 2)] = u_val;
                v_plane[(row / 2) * cw + (col / 2)] = v_val;
            }

            let mcol = dw - 1 - col;
            let px = yuv_to_rgb(y_val, u_val, v_val);
            let o = (row * dw + mcol) * 4;
            rgba[o..o + 4].copy_from_slice(&px);
        }
    }

    Some(CapturedFrame {
        i420: I420Frame {
            width: dw as u32,
            height: dh as u32,
            y: y_plane,
            u: u_plane,
            v: v_plane,
        },
        preview_rgba: RgbaFrame {
            width: dw as u32,
            height: dh as u32,
            rgba: Arc::from(rgba),
        },
    })
}

/// Convert YU12 (planar I420, respecting `bytesperline`) camera buffer to `CapturedFrame`.
fn yu12_to_captured(
    yu12: &[u8],
    src_w: u32,
    src_h: u32,
    bytesperline: u32,
    dst_w: u32,
    dst_h: u32,
) -> Option<CapturedFrame> {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let y_stride = (bytesperline as usize).max(sw);
    let c_stride = (y_stride / 2).max(sw / 2);
    let sch = sh / 2;
    let y_bytes = y_stride.checked_mul(sh)?;
    let c_bytes = c_stride.checked_mul(sch)?;
    if sw < 2 || sh < 2 || yu12.len() < y_bytes.checked_add(c_bytes.checked_mul(2)?)? {
        return None;
    }
    let u_base = y_bytes;
    let v_base = u_base + c_bytes;

    let dw = (dst_w & !1).max(2) as usize;
    let dh = (dst_h & !1).max(2) as usize;
    let cw = dw / 2;
    let ch = dh / 2;

    let mut y_plane = vec![0u8; dw * dh];
    let mut u_plane = vec![0u8; cw * ch];
    let mut v_plane = vec![0u8; cw * ch];
    let mut rgba = vec![0u8; dw * dh * 4];

    for row in 0..dh {
        let sy = (row * sh) / dh;
        for col in 0..dw {
            let sx = (col * sw) / dw;
            let y_val = yu12[sy * y_stride + sx];
            let u_val = yu12[u_base + (sy / 2) * c_stride + (sx / 2)];
            let v_val = yu12[v_base + (sy / 2) * c_stride + (sx / 2)];

            y_plane[row * dw + col] = y_val;
            if (row & 1) == 0 && (col & 1) == 0 {
                u_plane[(row / 2) * cw + (col / 2)] = u_val;
                v_plane[(row / 2) * cw + (col / 2)] = v_val;
            }

            let mcol = dw - 1 - col;
            let px = yuv_to_rgb(y_val, u_val, v_val);
            let o = (row * dw + mcol) * 4;
            rgba[o..o + 4].copy_from_slice(&px);
        }
    }

    Some(CapturedFrame {
        i420: I420Frame {
            width: dw as u32,
            height: dh as u32,
            y: y_plane,
            u: u_plane,
            v: v_plane,
        },
        preview_rgba: RgbaFrame {
            width: dw as u32,
            height: dh as u32,
            rgba: Arc::from(rgba),
        },
    })
}

// ---------------------------------------------------------------------------
// RFC 7741 VP8 RTP Packetizer & Depacketizer (+ RFC 2198 RED unwrapper)
// ---------------------------------------------------------------------------

/// Split an encoded VP8 frame into RFC 7741 RTP payloads with 15-bit PictureID.
/// Returns `Vec<(rtp_payload, rtp_marker_bit)>`.
pub fn packetize_vp8(frame: &[u8], picture_id: u16, max_payload: usize) -> Vec<(Vec<u8>, bool)> {
    if frame.is_empty() {
        return Vec::new();
    }
    // 4-byte VP8 payload descriptor:
    // byte 0: X=1 (0x80), R=0, N=0, S=1 on first packet (0x10), R=0, PID=0
    // byte 1: I=1 (0x80), L=0, T=0, K=0
    // byte 2: M=1 (0x80) | ((picture_id >> 8) & 0x7F)
    // byte 3: (picture_id & 0xFF)
    const DESC_LEN: usize = 4;
    let chunk_size = max_payload.saturating_sub(DESC_LEN).max(64);
    let total_chunks = frame.len().div_ceil(chunk_size);
    let pic_hi = 0x80u8 | (((picture_id >> 8) as u8) & 0x7F);
    let pic_lo = (picture_id & 0xFF) as u8;

    let mut out = Vec::with_capacity(total_chunks);
    for (idx, chunk) in frame.chunks(chunk_size).enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == total_chunks;
        let mut pkt = Vec::with_capacity(DESC_LEN + chunk.len());
        pkt.push(if is_first { 0x90 } else { 0x80 });
        pkt.push(0x80);
        pkt.push(pic_hi);
        pkt.push(pic_lo);
        pkt.extend_from_slice(chunk);
        out.push((pkt, is_last));
    }
    out
}

/// Unwrap an RFC 2198 RED payload to extract the primary (last) media block `(block_pt, block_data)`.
pub fn unwrap_red_primary(payload: &[u8]) -> Option<(u8, &[u8])> {
    let mut off = 0usize;
    let mut red_blocks_len = 0usize;
    while off < payload.len() {
        let first = payload[off];
        let f_bit = (first & 0x80) != 0;
        let block_pt = first & 0x7F;
        if f_bit {
            if off + 4 > payload.len() {
                return None;
            }
            let block_len = (((payload[off + 2] & 0x03) as usize) << 8) | (payload[off + 3] as usize);
            red_blocks_len += block_len;
            off += 4;
        } else {
            // Final 1-byte header: primary payload follows all preceding redundant blocks.
            let data_start = off + 1 + red_blocks_len;
            if data_start > payload.len() {
                return None;
            }
            return Some((block_pt, &payload[data_start..]));
        }
    }
    None
}

/// Parse an RFC 7741 VP8 payload descriptor, returning `(start_of_partition_0, vp8_payload_slice)`.
pub fn parse_vp8_descriptor(payload: &[u8]) -> Option<(bool, &[u8])> {
    if payload.is_empty() {
        return None;
    }
    let b0 = payload[0];
    let x = (b0 & 0x80) != 0;
    let s = (b0 & 0x10) != 0;
    let pid = b0 & 0x07;
    let mut off = 1usize;

    if x {
        if off >= payload.len() {
            return None;
        }
        let ext = payload[off];
        off += 1;
        let i = (ext & 0x80) != 0;
        let l = (ext & 0x40) != 0;
        let t = (ext & 0x20) != 0;
        let k = (ext & 0x10) != 0;
        if i {
            if off >= payload.len() {
                return None;
            }
            let m = (payload[off] & 0x80) != 0;
            off += if m { 2 } else { 1 };
        }
        if l {
            off += 1;
        }
        if t || k {
            off += 1;
        }
    }
    if off > payload.len() {
        return None;
    }
    Some((s && pid == 0, &payload[off..]))
}

#[derive(Default)]
pub struct DepacketizeOutcome {
    pub frame: Option<Vec<u8>>,
    pub request_keyframe: bool,
}

/// Reassembles RFC 7741 VP8 RTP packets belonging to a single video frame.
pub struct Vp8Depacketizer {
    current_ts: Option<u32>,
    last_completed_ts: Option<u32>,
    first_seq: Option<u16>,
    last_seq: Option<u16>,
    fragments: BTreeMap<i32, Vec<u8>>,
    base_seq: u16,
    got_keyframe: bool,
}

impl Default for Vp8Depacketizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Vp8Depacketizer {
    const MAX_PACKETS_PER_FRAME: usize = 1024;

    pub fn new() -> Self {
        Self {
            current_ts: None,
            last_completed_ts: None,
            first_seq: None,
            last_seq: None,
            fragments: BTreeMap::new(),
            base_seq: 0,
            got_keyframe: false,
        }
    }

    pub fn push(&mut self, seq: u16, timestamp: u32, marker: bool, vp8_rtp_payload: &[u8]) -> DepacketizeOutcome {
        let mut outcome = DepacketizeOutcome::default();
        let Some((is_start, data)) = parse_vp8_descriptor(vp8_rtp_payload) else {
            return outcome;
        };

        // Ignore stale or duplicate packets from an already-completed timestamp.
        if let Some(done_ts) = self.last_completed_ts
            && (timestamp == done_ts || timestamp.wrapping_sub(done_ts) > 0x8000_0000)
        {
            return outcome;
        }

        // If RTP timestamp advanced, abandon any incomplete previous frame, invalidate the
        // reference chain (`got_keyframe = false`), and ask the peer for a clean keyframe.
        if let Some(cur_ts) = self.current_ts
            && cur_ts != timestamp
        {
            if timestamp.wrapping_sub(cur_ts) > 0x8000_0000 {
                return outcome;
            }
            if !self.fragments.is_empty() {
                self.got_keyframe = false;
                outcome.request_keyframe = true;
            }
            self.reset_frame();
        }

        if self.current_ts.is_none() {
            self.current_ts = Some(timestamp);
            self.base_seq = seq;
        }

        let rel_seq = seq.wrapping_sub(self.base_seq) as i16 as i32;
        if is_start {
            self.first_seq = Some(seq);
        }
        if marker {
            self.last_seq = Some(seq);
        }
        if self.fragments.len() < Self::MAX_PACKETS_PER_FRAME {
            self.fragments.insert(rel_seq, data.to_vec());
        }

        // Check if we have a complete contiguous frame from `first_seq` to `last_seq`.
        if let (Some(first), Some(last)) = (self.first_seq, self.last_seq) {
            let start_rel = first.wrapping_sub(self.base_seq) as i16 as i32;
            let end_rel = last.wrapping_sub(self.base_seq) as i16 as i32;
            if end_rel >= start_rel && (end_rel - start_rel) < Self::MAX_PACKETS_PER_FRAME as i32 {
                let expected = (end_rel - start_rel + 1) as usize;
                let mut complete = true;
                for r in start_rel..=end_rel {
                    if !self.fragments.contains_key(&r) {
                        complete = false;
                        break;
                    }
                }
                if complete && expected > 0 {
                    let total_bytes: usize =
                        (start_rel..=end_rel).filter_map(|r| self.fragments.get(&r).map(Vec::len)).sum();
                    let mut frame = Vec::with_capacity(total_bytes);
                    for r in start_rel..=end_rel {
                        if let Some(chunk) = self.fragments.get(&r) {
                            frame.extend_from_slice(chunk);
                        }
                    }
                    self.last_completed_ts = Some(timestamp);
                    self.reset_frame();

                    // RFC 6386 §9.1: bit 0 of the 3-byte uncompressed VP8 frame tag is 0 for keyframes.
                    let is_kf = !frame.is_empty() && (frame[0] & 0x01) == 0;
                    if is_kf {
                        self.got_keyframe = true;
                    }
                    if self.got_keyframe {
                        outcome.frame = Some(frame);
                    } else {
                        outcome.request_keyframe = true;
                    }
                }
            }
        }

        outcome
    }

    fn reset_frame(&mut self) {
        self.current_ts = None;
        self.first_seq = None;
        self.last_seq = None;
        self.fragments.clear();
    }
}

// ---------------------------------------------------------------------------
// Native Linux V4L2 Camera Capture (zero extra crate dependencies)
// ---------------------------------------------------------------------------

const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
const V4L2_MEMORY_MMAP: u32 = 1;
const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

const FOURCC_YUYV: u32 = u32::from_le_bytes(*b"YUYV");
const FOURCC_NV12: u32 = u32::from_le_bytes(*b"NV12");
const FOURCC_YU12: u32 = u32::from_le_bytes(*b"YU12");

// Linux generic ioctl encoding (`_IOC` on x86_64 and aarch64).
const fn ioc(dir: libc::c_ulong, ty: libc::c_ulong, nr: libc::c_ulong, size: libc::c_ulong) -> libc::c_ulong {
    (dir << 30) | (size << 16) | (ty << 8) | nr
}
const fn ior<T>(ty: u8, nr: u8) -> libc::c_ulong {
    ioc(2, ty as libc::c_ulong, nr as libc::c_ulong, std::mem::size_of::<T>() as libc::c_ulong)
}
const fn iow<T>(ty: u8, nr: u8) -> libc::c_ulong {
    ioc(1, ty as libc::c_ulong, nr as libc::c_ulong, std::mem::size_of::<T>() as libc::c_ulong)
}
const fn iowr<T>(ty: u8, nr: u8) -> libc::c_ulong {
    ioc(3, ty as libc::c_ulong, nr as libc::c_ulong, std::mem::size_of::<T>() as libc::c_ulong)
}

#[repr(C)]
struct V4l2Capability {
    driver: [u8; 16],
    card: [u8; 32],
    bus_info: [u8; 32],
    version: u32,
    capabilities: u32,
    device_caps: u32,
    reserved: [u32; 3],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct V4l2PixFormat {
    width: u32,
    height: u32,
    pixelformat: u32,
    field: u32,
    bytesperline: u32,
    sizeimage: u32,
    colorspace: u32,
    priv_: u32,
    flags: u32,
    enc: u32,
    quantization: u32,
    xfer_func: u32,
}

#[repr(C)]
union V4l2FmtUnion {
    pix: V4l2PixFormat,
    raw_data: [u8; 200],
}

#[repr(C)]
struct V4l2Format {
    type_: u32,
    _pad: u32, // 8-byte alignment for union on 64-bit Linux (contains pointers in v4l2_window)
    fmt: V4l2FmtUnion,
}

#[repr(C)]
struct V4l2RequestBuffers {
    count: u32,
    type_: u32,
    memory: u32,
    capabilities: u32,
    flags: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct V4l2Timecode {
    type_: u32,
    flags: u32,
    frames: u8,
    seconds: u8,
    minutes: u8,
    hours: u8,
    userbits: [u8; 4],
}

#[repr(C)]
#[derive(Copy, Clone)]
union V4l2BufferM {
    offset: u32,
    userptr: libc::c_ulong,
    planes: *mut c_void,
    fd: i32,
}

#[repr(C)]
struct V4l2Buffer {
    index: u32,
    type_: u32,
    bytesused: u32,
    flags: u32,
    field: u32,
    timestamp: libc::timeval,
    timecode: V4l2Timecode,
    sequence: u32,
    memory: u32,
    m: V4l2BufferM,
    length: u32,
    reserved2: u32,
    request_fd: i32,
}

struct MmapBuf {
    ptr: *mut u8,
    len: usize,
}

/// Shared latest-frame slot populated by the background camera capture thread.
pub struct CameraCapture {
    stop: Arc<AtomicBool>,
    latest: Arc<Mutex<Option<CapturedFrame>>>,
    handle: Option<JoinHandle<()>>,
    pub width: u32,
    pub height: u32,
}

impl CameraCapture {
    pub fn start(target_w: u32, target_h: u32, fps: u32) -> Option<Self> {
        Self::start_device(None, target_w, target_h, fps)
    }

    /// Try to open `preferred_path` (if provided) or the first streaming V4L2 capture device (`/dev/video0`..`/dev/video7`).
    /// Returns `None` cleanly if no camera is attached or accessible.
    pub fn start_device(preferred_path: Option<&str>, target_w: u32, target_h: u32, fps: u32) -> Option<Self> {
        let (fd, dev_path, src_w, src_h, bytesperline, pixfmt) =
            open_v4l2_camera(preferred_path, target_w, target_h)?;
        log::info!(
            "opened V4L2 camera {dev_path} ({src_w}x{src_h}, bpl={bytesperline}, fourcc=0x{pixfmt:08x}) -> {target_w}x{target_h}@{fps}"
        );

        let stop = Arc::new(AtomicBool::new(false));
        let latest: Arc<Mutex<Option<CapturedFrame>>> = Arc::new(Mutex::new(None));
        let stop_t = Arc::clone(&stop);
        let latest_t = Arc::clone(&latest);
        let frame_interval = Duration::from_millis((1000 / fps.max(5)) as u64);

        let handle = std::thread::Builder::new()
            .name("aizu-cam".into())
            .spawn(move || {
                run_v4l2_loop(
                    fd,
                    src_w,
                    src_h,
                    bytesperline,
                    pixfmt,
                    target_w,
                    target_h,
                    frame_interval,
                    stop_t,
                    latest_t,
                );
            })
            .ok()?;

        Some(Self {
            stop,
            latest,
            handle: Some(handle),
            width: target_w,
            height: target_h,
        })
    }

    pub fn take_latest(&self) -> Option<CapturedFrame> {
        self.latest.lock().ok().and_then(|mut g| g.take())
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CameraCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Enumerate streaming V4L2 video capture cameras (`/dev/video0`..`/dev/video15`).
pub fn enumerate_v4l2_cameras() -> Vec<aizu_protocol::MediaDeviceInfo> {
    let vidioc_querycap = ior::<V4l2Capability>(b'V', 0);
    let mut out = Vec::new();
    for idx in 0..16 {
        let path = format!("/dev/video{idx}");
        let Ok(cpath) = CString::new(path.as_str()) else { continue };
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            continue;
        }
        let mut cap: V4l2Capability = unsafe { std::mem::zeroed() };
        let ok = unsafe { libc::ioctl(fd, vidioc_querycap as _, &mut cap) } >= 0;
        unsafe { libc::close(fd) };
        if !ok {
            continue;
        }
        let eff_caps = if (cap.capabilities & V4L2_CAP_DEVICE_CAPS) != 0 {
            cap.device_caps
        } else {
            cap.capabilities
        };
        if (eff_caps & V4L2_CAP_VIDEO_CAPTURE) == 0 || (eff_caps & V4L2_CAP_STREAMING) == 0 {
            continue;
        }
        let nul = cap.card.iter().position(|&b| b == 0).unwrap_or(cap.card.len());
        let card = String::from_utf8_lossy(&cap.card[..nul]).trim().to_owned();
        let name = if card.is_empty() {
            format!("Camera ({path})")
        } else {
            format!("{card} ({path})")
        };
        out.push(aizu_protocol::MediaDeviceInfo {
            id: path,
            name,
            kind: aizu_protocol::MediaDeviceKind::VideoInput,
        });
    }
    out
}

fn open_v4l2_camera(
    preferred_path: Option<&str>,
    target_w: u32,
    target_h: u32,
) -> Option<(c_int, String, u32, u32, u32, u32)> {
    let vidioc_querycap = ior::<V4l2Capability>(b'V', 0);
    let vidioc_s_fmt = iowr::<V4l2Format>(b'V', 5);

    let mut candidates: Vec<String> = Vec::new();
    if let Some(pref) = preferred_path.filter(|s| !s.is_empty()) {
        candidates.push(pref.to_owned());
    }
    for idx in 0..8 {
        let p = format!("/dev/video{idx}");
        if !candidates.contains(&p) {
            candidates.push(p);
        }
    }

    for path in candidates {
        let Ok(cpath) = CString::new(path.as_str()) else { continue };
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            continue;
        }

        let mut cap: V4l2Capability = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(fd, vidioc_querycap as _, &mut cap) } < 0 {
            unsafe { libc::close(fd) };
            continue;
        }
        let eff_caps = if (cap.capabilities & V4L2_CAP_DEVICE_CAPS) != 0 {
            cap.device_caps
        } else {
            cap.capabilities
        };
        if (eff_caps & V4L2_CAP_VIDEO_CAPTURE) == 0 || (eff_caps & V4L2_CAP_STREAMING) == 0 {
            unsafe { libc::close(fd) };
            continue;
        }

        for fourcc in [FOURCC_YUYV, FOURCC_NV12, FOURCC_YU12] {
            let mut fmt: V4l2Format = unsafe { std::mem::zeroed() };
            fmt.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            fmt.fmt.pix.width = target_w;
            fmt.fmt.pix.height = target_h;
            fmt.fmt.pix.pixelformat = fourcc;
            fmt.fmt.pix.field = 1; // V4L2_FIELD_NONE

            if unsafe { libc::ioctl(fd, vidioc_s_fmt as _, &mut fmt) } == 0 {
                let got_fmt = unsafe { fmt.fmt.pix.pixelformat };
                let got_w = unsafe { fmt.fmt.pix.width };
                let got_h = unsafe { fmt.fmt.pix.height };
                let got_bpl = unsafe { fmt.fmt.pix.bytesperline };
                if matches!(got_fmt, FOURCC_YUYV | FOURCC_NV12 | FOURCC_YU12) && got_w >= 64 && got_h >= 64 {
                    return Some((fd, path, got_w, got_h, got_bpl, got_fmt));
                }
            }
        }
        unsafe { libc::close(fd) };
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn run_v4l2_loop(
    fd: c_int,
    src_w: u32,
    src_h: u32,
    bytesperline: u32,
    pixfmt: u32,
    dst_w: u32,
    dst_h: u32,
    frame_interval: Duration,
    stop: Arc<AtomicBool>,
    latest: Arc<Mutex<Option<CapturedFrame>>>,
) {
    let vidioc_reqbufs = iowr::<V4l2RequestBuffers>(b'V', 8);
    let vidioc_querybuf = iowr::<V4l2Buffer>(b'V', 9);
    let vidioc_qbuf = iowr::<V4l2Buffer>(b'V', 15);
    let vidioc_dqbuf = iowr::<V4l2Buffer>(b'V', 17);
    let vidioc_streamon = iow::<u32>(b'V', 18);
    let vidioc_streamoff = iow::<u32>(b'V', 19);

    let mut req: V4l2RequestBuffers = unsafe { std::mem::zeroed() };
    req.count = 4;
    req.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    req.memory = V4L2_MEMORY_MMAP;
    if unsafe { libc::ioctl(fd, vidioc_reqbufs as _, &mut req) } < 0 || req.count == 0 {
        unsafe { libc::close(fd) };
        return;
    }

    let mut bufs: Vec<MmapBuf> = Vec::with_capacity(req.count as usize);
    for i in 0..req.count {
        let mut vb: V4l2Buffer = unsafe { std::mem::zeroed() };
        vb.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        vb.memory = V4L2_MEMORY_MMAP;
        vb.index = i;
        if unsafe { libc::ioctl(fd, vidioc_querybuf as _, &mut vb) } < 0 {
            break;
        }
        let offset = unsafe { vb.m.offset } as libc::off_t;
        let len = vb.length as usize;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                offset,
            )
        };
        if ptr == libc::MAP_FAILED {
            break;
        }
        bufs.push(MmapBuf { ptr: ptr.cast::<u8>(), len });
    }

    if bufs.is_empty() {
        unsafe { libc::close(fd) };
        return;
    }

    for i in 0..bufs.len() {
        let mut vb: V4l2Buffer = unsafe { std::mem::zeroed() };
        vb.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        vb.memory = V4L2_MEMORY_MMAP;
        vb.index = i as u32;
        let _ = unsafe { libc::ioctl(fd, vidioc_qbuf as _, &mut vb) };
    }

    let mut stream_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if unsafe { libc::ioctl(fd, vidioc_streamon as _, &mut stream_type) } < 0 {
        for b in &bufs {
            unsafe { libc::munmap(b.ptr.cast::<c_void>(), b.len) };
        }
        unsafe { libc::close(fd) };
        return;
    }

    let mut last_emit = Instant::now() - frame_interval;
    while !stop.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let prc = unsafe { libc::poll(&mut pfd, 1, 80) };
        if prc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
            log::warn!("V4L2 camera poll error (errno={err}); stopping capture thread");
            break;
        }
        if prc == 0 {
            continue;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            log::warn!("V4L2 camera disconnected (revents=0x{:x}); stopping capture thread", pfd.revents);
            break;
        }

        let mut vb: V4l2Buffer = unsafe { std::mem::zeroed() };
        vb.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        vb.memory = V4L2_MEMORY_MMAP;
        if unsafe { libc::ioctl(fd, vidioc_dqbuf as _, &mut vb) } < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EAGAIN || err == libc::EINTR {
                continue;
            }
            log::warn!("V4L2 camera DQBUF fatal error (errno={err}); stopping capture thread");
            break;
        }

        let idx = vb.index as usize;
        if idx < bufs.len() && last_emit.elapsed() >= frame_interval {
            last_emit = Instant::now();
            let used = (vb.bytesused as usize).min(bufs[idx].len);
            let raw = unsafe { std::slice::from_raw_parts(bufs[idx].ptr, used) };
            let captured = match pixfmt {
                FOURCC_YUYV => yuyv_to_captured(raw, src_w, src_h, bytesperline, dst_w, dst_h),
                FOURCC_NV12 => nv12_to_captured(raw, src_w, src_h, bytesperline, dst_w, dst_h),
                FOURCC_YU12 => yu12_to_captured(raw, src_w, src_h, bytesperline, dst_w, dst_h),
                _ => None,
            };
            if let Some(frame) = captured
                && let Ok(mut g) = latest.lock()
            {
                *g = Some(frame);
            }
        }

        let _ = unsafe { libc::ioctl(fd, vidioc_qbuf as _, &mut vb) };
    }

    let _ = unsafe { libc::ioctl(fd, vidioc_streamoff as _, &mut stream_type) };
    for b in &bufs {
        unsafe { libc::munmap(b.ptr.cast::<c_void>(), b.len) };
    }
    unsafe { libc::close(fd) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vp8_encode_rtp_packetize_depacketize_decode_roundtrip() {
        let w = 320u32;
        let h = 240u32;
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * w + x) * 4) as usize;
                // Distinct color bands: red left, green middle, blue right.
                if x < w / 3 {
                    rgba[i..i + 4].copy_from_slice(&[220, 40, 40, 255]);
                } else if x < (2 * w) / 3 {
                    rgba[i..i + 4].copy_from_slice(&[40, 210, 50, 255]);
                } else {
                    rgba[i..i + 4].copy_from_slice(&[40, 60, 220, 255]);
                }
            }
        }

        let i420 = rgba_to_i420(&rgba, w, h);
        let mut enc = Vp8Encoder::new(w, h, 15, 500).expect("vp8 encoder");
        let (encoded, is_kf) = enc.encode(&i420, 0, true).expect("encode").expect("frame bytes");
        assert!(is_kf, "first forced frame must be keyframe");
        assert!(!encoded.is_empty());

        // Packetize across multiple small MTU packets, test RED unwrapping on packet 0,
        // and deliver packets slightly out-of-order to verify reassembly.
        let packets = packetize_vp8(&encoded, 42, 300);
        assert!(packets.len() >= 2, "expected fragmented VP8 frame, got {} pkts", packets.len());

        let mut depack = Vp8Depacketizer::new();
        let mut reassembled = None;
        let base_seq = 100u16;
        let ts = 90_000u32;

        // Swap packets 0 and 1 to verify out-of-order tolerance!
        let mut order: Vec<usize> = (0..packets.len()).collect();
        order.swap(0, 1);

        for idx in order {
            let (ref payload, marker) = packets[idx];
            let actual_payload = if idx == 0 {
                // Wrap packet 0 in RFC 2198 RED and unwrap it!
                let mut red = Vec::with_capacity(1 + payload.len());
                red.push(VP8_PT); // F=0, PT=108
                red.extend_from_slice(payload);
                let (pt, unwrapped) = unwrap_red_primary(&red).expect("unwrap RED");
                assert_eq!(pt, VP8_PT);
                unwrapped.to_vec()
            } else {
                payload.clone()
            };
            let out = depack.push(base_seq.wrapping_add(idx as u16), ts, marker, &actual_payload);
            if let Some(f) = out.frame {
                reassembled = Some(f);
            }
        }

        let reassembled = reassembled.expect("complete VP8 frame reassembled");
        assert_eq!(reassembled, encoded);

        let mut dec = Vp8Decoder::new().expect("vp8 decoder");
        let decoded = dec.decode_rgba(&reassembled).expect("decode").expect("rgba frame");
        assert_eq!(decoded.width, w);
        assert_eq!(decoded.height, h);
        assert_eq!(decoded.rgba.len(), (w * h * 4) as usize);

        // Verify left band is red-dominant, center green-dominant, right blue-dominant, opaque alpha.
        let sample = |x: u32, y: u32| -> [u8; 4] {
            let o = ((y * w + x) * 4) as usize;
            [decoded.rgba[o], decoded.rgba[o + 1], decoded.rgba[o + 2], decoded.rgba[o + 3]]
        };
        let left = sample(w / 6, h / 2);
        let mid = sample(w / 2, h / 2);
        let right = sample((5 * w) / 6, h / 2);
        assert!(left[0] > 170 && left[1] < 90 && left[3] == 255, "left={left:?}");
        assert!(mid[1] > 160 && mid[0] < 90 && mid[3] == 255, "mid={mid:?}");
        assert!(right[2] > 170 && right[0] < 90 && right[3] == 255, "right={right:?}");
    }
}
