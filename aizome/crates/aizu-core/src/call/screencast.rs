//! Pure-Rust Wayland Screen Sharing via `org.freedesktop.portal.ScreenCast` (`zbus`)
//! + PipeWire video capture stream (`BGRA`/`BGRx`/`RGBA`/`RGBx` -> scaled `I420Frame` + `RgbaFrame`).

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pipewire as pw;
use pw::spa;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use crate::call::video::{CapturedFrame, I420Frame, RgbaFrame};

/// Active Wayland ScreenCast capture producing `CapturedFrame`s for the VP8 video pipeline.
pub struct ScreenCastCapture {
    quit_tx: Option<pw::channel::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    latest: Arc<Mutex<Option<CapturedFrame>>>,
    pub width: u32,
    pub height: u32,
}

impl ScreenCastCapture {
    /// Prompt the user via `xdg-desktop-portal` ScreenCast and start streaming frames into `latest`.
    pub async fn start(target_w: u32, target_h: u32, fps: u32) -> Result<Self, String> {
        let (pw_fd, node_id) = request_portal_screencast().await?;
        log::info!(
            "Wayland ScreenCast portal granted PipeWire node_id={node_id}; streaming -> {target_w}x{target_h}@{fps}"
        );

        let latest: Arc<Mutex<Option<CapturedFrame>>> = Arc::new(Mutex::new(None));
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let latest_t = Arc::clone(&latest);
        let frame_interval = Duration::from_millis((1000 / fps.max(5)) as u64);

        let thread = std::thread::Builder::new()
            .name("aizu-screencast".into())
            .spawn(move || {
                if let Err(e) = run_pipewire_screencast(
                    quit_rx,
                    pw_fd,
                    node_id,
                    target_w,
                    target_h,
                    frame_interval,
                    latest_t,
                ) {
                    log::warn!("PipeWire ScreenCast stream ended: {e}");
                }
            })
            .map_err(|e| format!("spawn screencast thread: {e}"))?;

        Ok(Self {
            quit_tx: Some(quit_tx),
            thread: Some(thread),
            latest,
            width: target_w,
            height: target_h,
        })
    }

    pub fn take_latest(&self) -> Option<CapturedFrame> {
        self.latest.lock().ok().and_then(|mut g| g.take())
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

impl Drop for ScreenCastCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Run the `org.freedesktop.portal.ScreenCast` D-Bus sequence on a blocking task:
/// `CreateSession` -> `SelectSources` -> `Start` -> `OpenPipeWireRemote`.
async fn request_portal_screencast() -> Result<(OwnedFd, u32), String> {
    tokio::task::spawn_blocking(request_portal_screencast_blocking)
        .await
        .map_err(|e| format!("portal task join failed: {e}"))?
}

fn portal_wait_response(
    conn: &zbus::blocking::Connection,
    request_path: &OwnedObjectPath,
) -> Result<HashMap<String, OwnedValue>, String> {
    let proxy = zbus::blocking::Proxy::new(
        conn,
        "org.freedesktop.portal.Desktop",
        request_path.as_str(),
        "org.freedesktop.portal.Request",
    )
    .map_err(|e| format!("portal Request proxy: {e}"))?;
    let mut signals = proxy
        .receive_signal("Response")
        .map_err(|e| format!("portal Response signal: {e}"))?;
    let msg = signals
        .next()
        .ok_or_else(|| "portal Request closed without Response".to_owned())?;
    let (code, results): (u32, HashMap<String, OwnedValue>) = msg
        .body()
        .deserialize()
        .map_err(|e| format!("portal Response decode: {e}"))?;
    if code != 0 {
        return Err(if code == 1 {
            "Screen share cancelled by user".into()
        } else {
            format!("ScreenCast portal returned error code {code}")
        });
    }
    Ok(results)
}

fn request_portal_screencast_blocking() -> Result<(OwnedFd, u32), String> {
    let conn = zbus::blocking::Connection::session()
        .map_err(|e| format!("D-Bus session connect failed: {e}"))?;
    let proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.ScreenCast",
    )
    .map_err(|e| format!("ScreenCast portal proxy failed: {e}"))?;

    let token_base = rand::random::<u32>();

    // 1. CreateSession
    let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
    let req_tok1 = format!("aizu_sc_req1_{token_base}");
    let sess_tok = format!("aizu_sc_sess_{token_base}");
    opts.insert("handle_token", Value::from(req_tok1.as_str()));
    opts.insert("session_handle_token", Value::from(sess_tok.as_str()));
    let req1_path: OwnedObjectPath = proxy
        .call("CreateSession", &(opts,))
        .map_err(|e| format!("ScreenCast CreateSession: {e}"))?;
    let res1 = portal_wait_response(&conn, &req1_path)?;
    let session_handle: String = res1
        .get("session_handle")
        .and_then(|v| v.downcast_ref::<zbus::zvariant::Str<'_>>().ok())
        .map(|s| s.as_str().to_owned())
        .ok_or_else(|| "ScreenCast CreateSession missing session_handle".to_owned())?;
    let session_path = OwnedObjectPath::try_from(session_handle)
        .map_err(|e| format!("invalid session_handle path: {e}"))?;

    // 2. SelectSources (Monitor | Window = 1 | 2 = 3, cursor_mode = 2 Embedded)
    let mut opts2: HashMap<&str, Value<'_>> = HashMap::new();
    let req_tok2 = format!("aizu_sc_req2_{token_base}");
    opts2.insert("handle_token", Value::from(req_tok2.as_str()));
    opts2.insert("types", Value::from(3u32));
    opts2.insert("multiple", Value::from(false));
    opts2.insert("cursor_mode", Value::from(2u32));
    let req2_path: OwnedObjectPath = proxy
        .call("SelectSources", &(&session_path, opts2))
        .map_err(|e| format!("ScreenCast SelectSources: {e}"))?;
    let _ = portal_wait_response(&conn, &req2_path)?;

    // 3. Start
    let mut opts3: HashMap<&str, Value<'_>> = HashMap::new();
    let req_tok3 = format!("aizu_sc_req3_{token_base}");
    opts3.insert("handle_token", Value::from(req_tok3.as_str()));
    let req3_path: OwnedObjectPath = proxy
        .call("Start", &(&session_path, "", opts3))
        .map_err(|e| format!("ScreenCast Start: {e}"))?;
    let res3 = portal_wait_response(&conn, &req3_path)?;

    // Extract first stream's PipeWire node_id from `streams: a(ua{sv})`.
    let streams_val = res3
        .get("streams")
        .ok_or_else(|| "ScreenCast Start missing streams".to_owned())?;
    let streams: Vec<(u32, HashMap<String, OwnedValue>)> = streams_val
        .clone()
        .try_into()
        .map_err(|e| format!("ScreenCast streams decode failed: {e}"))?;
    let node_id = streams
        .first()
        .map(|(id, _)| *id)
        .ok_or_else(|| "ScreenCast returned zero video streams".to_owned())?;

    // 4. OpenPipeWireRemote
    let empty_opts: HashMap<&str, Value<'_>> = HashMap::new();
    let fd: zbus::zvariant::OwnedFd = proxy
        .call("OpenPipeWireRemote", &(&session_path, empty_opts))
        .map_err(|e| format!("ScreenCast OpenPipeWireRemote: {e}"))?;
    Ok((fd.into(), node_id))
}

#[derive(Clone, Copy, Debug)]
struct VideoFormatState {
    width: u32,
    height: u32,
    is_bgra: bool,
}

fn run_pipewire_screencast(
    quit_rx: pw::channel::Receiver<()>,
    pw_fd: OwnedFd,
    node_id: u32,
    target_w: u32,
    target_h: u32,
    frame_interval: Duration,
    latest: Arc<Mutex<Option<CapturedFrame>>>,
) -> Result<(), String> {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).map_err(|e| e.to_string())?;
    let context = pw::context::ContextRc::new(&mainloop, None).map_err(|e| e.to_string())?;
    let core = context.connect_fd_rc(pw_fd, None).map_err(|e| e.to_string())?;

    let loop_weak = mainloop.downgrade();
    let _quit = quit_rx.attach(mainloop.loop_(), move |_| {
        if let Some(ml) = loop_weak.upgrade() {
            ml.quit();
        }
    });

    let props = pw::properties::properties! {
        "media.type" => "Video",
        "media.category" => "Capture",
        "media.role" => "Screen",
        "application.name" => "Aizu",
        "node.name" => "aizu-screencast-capture",
    };
    let stream = pw::stream::StreamRc::new(core, "aizu-screencast-capture", props)
        .map_err(|e| e.to_string())?;

    let fmt_state: Arc<Mutex<Option<VideoFormatState>>> = Arc::new(Mutex::new(None));
    let fmt_p = Arc::clone(&fmt_state);
    let fmt_c = Arc::clone(&fmt_state);
    let last_frame = Arc::new(Mutex::new(Instant::now() - frame_interval));

    let _listener = stream
        .add_local_listener::<()>()
        .param_changed(move |_stream, _ud, id, param| {
            if id != spa::sys::SPA_PARAM_Format {
                return;
            }
            let Some(pod) = param else { return };
            let mut info = spa::param::video::VideoInfoRaw::new();
            if info.parse(pod).is_ok() {
                let sz = info.size();
                let is_bgra = matches!(
                    info.format(),
                    spa::param::video::VideoFormat::BGRA | spa::param::video::VideoFormat::BGRx
                );
                if sz.width > 0 && sz.height > 0 && let Ok(mut g) = fmt_p.lock() {
                    *g = Some(VideoFormatState {
                        width: sz.width,
                        height: sz.height,
                        is_bgra,
                    });
                }
            }
        })
        .process(move |stream, _| unsafe {
            let b = stream.dequeue_raw_buffer();
            if b.is_null() {
                return;
            }
            let should_take = last_frame
                .try_lock()
                .map(|mut t| {
                    if t.elapsed() >= frame_interval {
                        *t = Instant::now();
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(false);

            if should_take
                && let Ok(fg) = fmt_c.try_lock()
                && let Some(fmt) = *fg
            {
                let buf = (*b).buffer;
                if !buf.is_null() && (*buf).n_datas > 0 && !(*buf).datas.is_null() {
                    let d = &*(*buf).datas;
                    if !d.data.is_null() && !d.chunk.is_null() {
                        let chunk = &*d.chunk;
                        let off = chunk.offset as usize;
                        let sz = chunk.size as usize;
                        let stride = (chunk.stride as usize).max(fmt.width as usize * 4);
                        if off + sz <= d.maxsize as usize && sz >= fmt.height as usize * 4 {
                            let src = std::slice::from_raw_parts((d.data as *const u8).add(off), sz);
                            let frame = rgbx_to_i420_and_rgba_scaled(
                                src,
                                fmt.width,
                                fmt.height,
                                stride,
                                fmt.is_bgra,
                                target_w,
                                target_h,
                            );
                            if let Ok(mut g) = latest.try_lock() {
                                *g = Some(frame);
                            }
                        }
                    }
                }
            }
            stream.queue_raw_buffer(b);
        })
        .register()
        .map_err(|e| e.to_string())?;

    // Negotiate BGRA / BGRx / RGBA / RGBx video stream from portal PipeWire node.
    let pod_bytes = build_video_enum_format_pod()?;
    let mut params = [spa::pod::Pod::from_bytes(&pod_bytes).ok_or("invalid video pod")?];
    stream
        .connect(
            spa::utils::Direction::Input,
            Some(node_id),
            pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .map_err(|e| e.to_string())?;

    mainloop.run();
    Ok(())
}

fn build_video_enum_format_pod() -> Result<Vec<u8>, String> {
    use spa::pod::{ChoiceValue, Object, Property, PropertyFlags, Value, ValueArray};
    use spa::utils::{Choice, ChoiceEnum, ChoiceFlags, Fraction, Id, Rectangle};

    let obj = Object {
        type_: spa::sys::SPA_TYPE_OBJECT_Format,
        id: spa::sys::SPA_PARAM_EnumFormat,
        properties: vec![
            Property {
                key: spa::sys::SPA_FORMAT_mediaType,
                flags: PropertyFlags::empty(),
                value: Value::Id(Id(spa::sys::SPA_MEDIA_TYPE_video)),
            },
            Property {
                key: spa::sys::SPA_FORMAT_mediaSubtype,
                flags: PropertyFlags::empty(),
                value: Value::Id(Id(spa::sys::SPA_MEDIA_SUBTYPE_raw)),
            },
            Property {
                key: spa::sys::SPA_FORMAT_VIDEO_format,
                flags: PropertyFlags::empty(),
                value: Value::Choice(ChoiceValue::Id(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Enum {
                        default: Id(spa::sys::SPA_VIDEO_FORMAT_BGRx),
                        alternatives: vec![
                            Id(spa::sys::SPA_VIDEO_FORMAT_BGRx),
                            Id(spa::sys::SPA_VIDEO_FORMAT_BGRA),
                            Id(spa::sys::SPA_VIDEO_FORMAT_RGBx),
                            Id(spa::sys::SPA_VIDEO_FORMAT_RGBA),
                        ],
                    },
                ))),
            },
            Property {
                key: spa::sys::SPA_FORMAT_VIDEO_size,
                flags: PropertyFlags::empty(),
                value: Value::Choice(ChoiceValue::Rectangle(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: Rectangle { width: 1280, height: 720 },
                        min: Rectangle { width: 160, height: 120 },
                        max: Rectangle { width: 3840, height: 2160 },
                    },
                ))),
            },
            Property {
                key: spa::sys::SPA_FORMAT_VIDEO_framerate,
                flags: PropertyFlags::empty(),
                value: Value::Choice(ChoiceValue::Fraction(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: Fraction { num: 15, denom: 1 },
                        min: Fraction { num: 0, denom: 1 },
                        max: Fraction { num: 30, denom: 1 },
                    },
                ))),
            },
        ],
    };
    let _ = ValueArray::Id(Vec::new()); // keeps import clarity
    spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &Value::Object(obj),
    )
    .map(|(cur, _)| cur.into_inner())
    .map_err(|e| format!("video SPA pod serialize: {e:?}"))
}

/// Convert packed 32-bit `BGRA`/`BGRx`/`RGBA`/`RGBx` desktop frame to scaled opaque RGBA + BT.601 I420.
pub fn rgbx_to_i420_and_rgba_scaled(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    stride: usize,
    is_bgra: bool,
    dst_w: u32,
    dst_h: u32,
) -> CapturedFrame {
    let dw = (dst_w & !1).max(2) as usize;
    let dh = (dst_h & !1).max(2) as usize;
    let sw = src_w.max(1) as usize;
    let sh = src_h.max(1) as usize;

    let mut rgba = vec![255u8; dw * dh * 4];
    let mut y_plane = vec![16u8; dw * dh];
    let mut u_plane = vec![128u8; (dw / 2) * (dh / 2)];
    let mut v_plane = vec![128u8; (dw / 2) * (dh / 2)];

    for dy in 0..dh {
        let sy = (dy * sh) / dh;
        let row_off = sy * stride;
        for dx in 0..dw {
            let sx = (dx * sw) / dw;
            let p = row_off + sx * 4;
            let (r, g, b) = if p + 3 < src.len() {
                if is_bgra {
                    (src[p + 2], src[p + 1], src[p])
                } else {
                    (src[p], src[p + 1], src[p + 2])
                }
            } else {
                (0, 0, 0)
            };
            let o = (dy * dw + dx) * 4;
            rgba[o] = r;
            rgba[o + 1] = g;
            rgba[o + 2] = b;
            rgba[o + 3] = 255;

            let ri = r as i32;
            let gi = g as i32;
            let bi = b as i32;
            let yv = ((66 * ri + 129 * gi + 25 * bi + 128) >> 8) + 16;
            y_plane[dy * dw + dx] = yv.clamp(0, 255) as u8;

            if (dy & 1) == 0 && (dx & 1) == 0 {
                let uv = ((-38 * ri - 74 * gi + 112 * bi + 128) >> 8) + 128;
                let vv = ((112 * ri - 94 * gi - 18 * bi + 128) >> 8) + 128;
                let cidx = (dy / 2) * (dw / 2) + (dx / 2);
                u_plane[cidx] = uv.clamp(0, 255) as u8;
                v_plane[cidx] = vv.clamp(0, 255) as u8;
            }
        }
    }

    CapturedFrame {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgbx_to_i420_and_rgba_scaled_converts_bgra_and_scales_cleanly() {
        // 4x4 pure red in BGRA: B=0, G=0, R=255, A=255
        let mut bgra = vec![0u8; 4 * 4 * 4];
        for px in bgra.chunks_exact_mut(4) {
            px[0] = 0;
            px[1] = 0;
            px[2] = 255;
            px[3] = 255;
        }
        let frame = rgbx_to_i420_and_rgba_scaled(&bgra, 4, 4, 16, true, 8, 6);
        assert_eq!(frame.i420.width, 8);
        assert_eq!(frame.i420.height, 6);
        assert_eq!(frame.preview_rgba.rgba[0], 255); // R
        assert_eq!(frame.preview_rgba.rgba[1], 0); // G
        assert_eq!(frame.preview_rgba.rgba[2], 0); // B
        assert_eq!(frame.preview_rgba.rgba[3], 255); // A
        assert!(frame.i420.v[0] > 200, "red chroma V should be high: {}", frame.i420.v[0]);
    }
}
