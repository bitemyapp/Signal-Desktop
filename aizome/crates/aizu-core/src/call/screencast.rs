//! Pure-Rust Wayland Screen Sharing via `org.freedesktop.portal.ScreenCast` (`zbus`)
//! + PipeWire video capture stream (`BGRA`/`BGRx`/`RGBA`/`RGBx` -> scaled `I420Frame` + `RgbaFrame`).
//!
//! Portal protocol guarantees:
//! - Subscribes to `org.freedesktop.portal.Request::Response` on the predicted request path
//!   *before* issuing `CreateSession`, `SelectSources`, and `Start` (no D-Bus signal race).
//! - Holds the D-Bus `Connection` and `session_path` alive for the full lifetime of the capture
//!   and calls `org.freedesktop.portal.Session::Close` cleanly on `stop()` / `Drop`.
//! - Restricts PipeWire `SPA_PARAM_Buffers` to `MemFd | MemPtr` so compositors do not hand out
//!   unmapped `SPA_DATA_DmaBuf` descriptors, validates signed `chunk.stride` + `checked_add`,
//!   and offloads RGB->I420 scaling from PipeWire's callback to a dedicated worker thread.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pipewire as pw;
use pw::spa;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use crate::call::video::{CapturedFrame, I420Frame, RgbaFrame};

/// Keep the portal D-Bus connection and session path alive while streaming;
/// closing `conn` prematurely tells `xdg-desktop-portal` to destroy the stream!
struct PortalSessionGuard {
    inner: Option<(zbus::blocking::Connection, OwnedObjectPath)>,
}

impl PortalSessionGuard {
    fn new(conn: zbus::blocking::Connection, session_path: OwnedObjectPath) -> Self {
        Self {
            inner: Some((conn, session_path)),
        }
    }

    /// Close the portal session on a detached background thread so a stalled `xdg-desktop-portal`
    /// D-Bus call can NEVER block call hangup, mic/camera teardown, or account relinking!
    fn close_detached(&mut self) {
        if let Some((conn, session_path)) = self.inner.take() {
            let _ = std::thread::Builder::new()
                .name("aizu-portal-close".into())
                .spawn(move || {
                    if let Ok(proxy) = zbus::blocking::Proxy::new(
                        &conn,
                        "org.freedesktop.portal.Desktop",
                        session_path.as_str(),
                        "org.freedesktop.portal.Session",
                    ) {
                        let _: Result<(), _> = proxy.call("Close", &());
                    }
                    let _ = conn.close();
                });
        }
    }
}

impl Drop for PortalSessionGuard {
    fn drop(&mut self) {
        self.close_detached();
    }
}

struct RawFrame {
    bytes: Vec<u8>,
    width: u32,
    height: u32,
    stride: usize,
    is_bgra: bool,
}

/// Cancellable handle for an in-flight `org.freedesktop.portal.ScreenCast` picker running on a
/// detached OS thread (NEVER `tokio::task::spawn_blocking`, so closing the app with an open
/// compositor dialog NEVER freezes Tokio runtime drop for 120 seconds!).
pub struct ScreenCastPickerHandle {
    cancelled: Arc<AtomicBool>,
    active_request: Arc<Mutex<Option<(zbus::blocking::Connection, String)>>>,
}

impl ScreenCastPickerHandle {
    /// Cancel the in-flight picker and ask `xdg-desktop-portal` to dismiss its compositor dialog
    /// via `org.freedesktop.portal.Request::Close` on the SAME D-Bus connection (required by the
    /// portal spec so the request owner matches) on a detached background thread.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let req = self.active_request.lock().ok().and_then(|mut g| g.take());
        if let Some((conn, path)) = req {
            let _ = std::thread::Builder::new()
                .name("aizu-portal-cancel".into())
                .spawn(move || {
                    if let Ok(proxy) = zbus::blocking::Proxy::new(
                        &conn,
                        "org.freedesktop.portal.Desktop",
                        path.as_str(),
                        "org.freedesktop.portal.Request",
                    ) {
                        let _: Result<(), _> = proxy.call("Close", &());
                    }
                    let _ = conn.close();
                });
        }
    }
}

impl Drop for ScreenCastPickerHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Active Wayland ScreenCast capture producing `CapturedFrame`s for the VP8 video pipeline.
pub struct ScreenCastCapture {
    quit_tx: Option<pw::channel::Sender<()>>,
    pw_thread: Option<JoinHandle<()>>,
    alive: Arc<AtomicBool>,
    conv_stop: Arc<AtomicBool>,
    conv_mailbox: Arc<(Mutex<Option<RawFrame>>, Condvar)>,
    conv_thread: Option<JoinHandle<()>>,
    portal_guard: Option<PortalSessionGuard>,
    latest: Arc<Mutex<Option<CapturedFrame>>>,
    pub width: u32,
    pub height: u32,
}

impl ScreenCastCapture {
    /// Start streaming PipeWire frames from an already-authorized portal ScreenCast session.
    fn start_from_portal(
        portal_guard: PortalSessionGuard,
        pw_fd: OwnedFd,
        node_id: u32,
        target_w: u32,
        target_h: u32,
        fps: u32,
    ) -> Result<Self, String> {
        log::info!(
            "Wayland ScreenCast portal granted PipeWire node_id={node_id}; streaming -> {target_w}x{target_h}@{fps}"
        );

        let latest: Arc<Mutex<Option<CapturedFrame>>> = Arc::new(Mutex::new(None));
        let conv_stop = Arc::new(AtomicBool::new(false));
        let conv_mailbox: Arc<(Mutex<Option<RawFrame>>, Condvar)> =
            Arc::new((Mutex::new(None), Condvar::new()));

        // Dedicated non-RT conversion worker thread (keeps RGB->I420 scaling & allocs off PipeWire's callback).
        let conv_stop_t = Arc::clone(&conv_stop);
        let conv_mb_t = Arc::clone(&conv_mailbox);
        let latest_t = Arc::clone(&latest);
        let conv_thread = std::thread::Builder::new()
            .name("aizu-sc-conv".into())
            .spawn(move || {
                while !conv_stop_t.load(Ordering::Acquire) {
                    let raw = {
                        let (lock, cv) = &*conv_mb_t;
                        let mut g = match lock.lock() {
                            Ok(g) => g,
                            Err(_) => break,
                        };
                        while g.is_none() && !conv_stop_t.load(Ordering::Acquire) {
                            let Ok((ng, _)) = cv.wait_timeout(g, Duration::from_millis(100)) else {
                                return;
                            };
                            g = ng;
                        }
                        g.take()
                    };
                    let Some(raw) = raw else { continue };
                    let frame = rgbx_to_i420_and_rgba_scaled(
                        &raw.bytes,
                        raw.width,
                        raw.height,
                        raw.stride,
                        raw.is_bgra,
                        target_w,
                        target_h,
                    );
                    if let Ok(mut g) = latest_t.lock() {
                        *g = Some(frame);
                    }
                }
            })
            .map_err(|e| format!("spawn screencast converter: {e}"))?;

        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let alive = Arc::new(AtomicBool::new(true));
        let alive_pw = Arc::clone(&alive);
        let pw_mb = Arc::clone(&conv_mailbox);
        let frame_interval = Duration::from_millis((1000 / fps.max(5)) as u64);

        let pw_thread = match std::thread::Builder::new()
            .name("aizu-screencast".into())
            .spawn(move || {
                if let Err(e) = run_pipewire_screencast(
                    quit_rx,
                    ready_tx.clone(),
                    Arc::clone(&alive_pw),
                    pw_fd,
                    node_id,
                    frame_interval,
                    pw_mb,
                ) {
                    let _ = ready_tx.try_send(Err(e.clone()));
                    log::warn!("PipeWire ScreenCast stream ended: {e}");
                }
                alive_pw.store(false, Ordering::Release);
            }) {
            Ok(t) => t,
            Err(e) => {
                conv_stop.store(true, Ordering::Release);
                conv_mailbox.1.notify_all();
                let _ = conv_thread.join();
                return Err(format!("spawn screencast thread: {e}"));
            }
        };

        let mut cap = Self {
            quit_tx: Some(quit_tx),
            pw_thread: Some(pw_thread),
            alive,
            conv_stop,
            conv_mailbox,
            conv_thread: Some(conv_thread),
            portal_guard: Some(portal_guard),
            latest,
            width: target_w,
            height: target_h,
        };

        // Wait up to 5s for PipeWire to actually enter `Streaming` (NOT merely `Paused`, which can
        // immediately transition to `Error` before producing any frames) before returning `Ok` so
        // a dead stream NEVER stops a working camera!
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                cap.stop();
                return Err("Timed out waiting for PipeWire ScreenCast stream to start streaming".into());
            }
            match ready_rx.recv_timeout(rem.min(Duration::from_millis(100))) {
                Ok(Ok(())) => return Ok(cap),
                Ok(Err(e)) => {
                    cap.stop();
                    return Err(e);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    cap.stop();
                    return Err("PipeWire ScreenCast stream exited before streaming".into());
                }
            }
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn take_latest(&self) -> Option<CapturedFrame> {
        self.latest.lock().ok().and_then(|mut g| g.take())
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.quit_tx.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.pw_thread.take() {
            let _ = t.join();
        }
        self.conv_stop.store(true, Ordering::Release);
        self.conv_mailbox.1.notify_all();
        if let Some(t) = self.conv_thread.take() {
            let _ = t.join();
        }
        if let Some(mut guard) = self.portal_guard.take() {
            guard.close_detached();
        }
    }
}

impl Drop for ScreenCastCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Predict the `xdg-desktop-portal` request object path for `handle_token` per portal spec.
pub fn predict_portal_request_path(unique_name: &str, handle_token: &str) -> String {
    let sender = unique_name.trim_start_matches(':').replace('.', "_");
    format!("/org/freedesktop/portal/desktop/request/{sender}/{handle_token}")
}

/// Spawn the Wayland ScreenCast picker + PipeWire capture setup on a regular detached OS thread
/// (NEVER `tokio::task::spawn_blocking`!) returning a oneshot receiver and a cancellable handle
/// that dismisses the compositor dialog via `org.freedesktop.portal.Request::Close`.
impl ScreenCastCapture {
    pub fn spawn_picker(
        target_w: u32,
        target_h: u32,
        fps: u32,
    ) -> (
        tokio::sync::oneshot::Receiver<Result<Self, String>>,
        ScreenCastPickerHandle,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let active_request: Arc<Mutex<Option<(zbus::blocking::Connection, String)>>> =
            Arc::new(Mutex::new(None));
        let handle = ScreenCastPickerHandle {
            cancelled: Arc::clone(&cancelled),
            active_request: Arc::clone(&active_request),
        };
        let spawn_res = std::thread::Builder::new()
            .name("aizu-portal-picker".into())
            .spawn(move || {
                let res = Self::start_blocking_cancellable(
                    target_w,
                    target_h,
                    fps,
                    &cancelled,
                    &active_request,
                );
                let _ = tx.send(res);
            });
        if let Err(e) = spawn_res {
            let (err_tx, err_rx) = tokio::sync::oneshot::channel();
            let _ = err_tx.send(Err(format!("spawn screencast picker thread: {e}")));
            return (err_rx, handle);
        }
        (rx, handle)
    }

    fn start_blocking_cancellable(
        target_w: u32,
        target_h: u32,
        fps: u32,
        cancelled: &AtomicBool,
        active_request: &Mutex<Option<(zbus::blocking::Connection, String)>>,
    ) -> Result<Self, String> {
        let (portal_guard, pw_fd, node_id) =
            request_portal_screencast_blocking(cancelled, active_request)?;
        if cancelled.load(Ordering::Acquire) {
            drop(portal_guard);
            return Err("Screen share cancelled".into());
        }
        Self::start_from_portal(portal_guard, pw_fd, node_id, target_w, target_h, fps)
    }
}

/// Subscribe to `org.freedesktop.portal.Request::Response` on the predicted request path
/// *before* executing `call_fn`, then wait in short 250ms slices up to `timeout` (exiting
/// immediately if `cancelled` is set!).
fn call_portal_with_response<F>(
    conn: &zbus::blocking::Connection,
    handle_token: &str,
    timeout: Duration,
    cancelled: &AtomicBool,
    active_request: &Mutex<Option<(zbus::blocking::Connection, String)>>,
    call_fn: F,
) -> Result<HashMap<String, OwnedValue>, String>
where
    F: FnOnce() -> Result<OwnedObjectPath, String>,
{
    if cancelled.load(Ordering::Acquire) {
        return Err("Screen share cancelled".into());
    }
    let unique = conn
        .unique_name()
        .ok_or_else(|| "D-Bus connection has no unique name".to_owned())?;
    let expected_path = predict_portal_request_path(unique.as_str(), handle_token);

    let req_proxy = zbus::blocking::Proxy::new(
        conn,
        "org.freedesktop.portal.Desktop",
        expected_path.as_str(),
        "org.freedesktop.portal.Request",
    )
    .map_err(|e| format!("portal Request proxy: {e}"))?;

    // CRITICAL: register D-Bus match rule BEFORE invoking the portal method so fast
    // non-interactive calls (CreateSession / SelectSources) can never race ahead of us.
    let mut signals = req_proxy
        .receive_signal("Response")
        .map_err(|e| format!("portal Response signal subscribe: {e}"))?;

    let actual_path = call_fn()?;
    let already_cancelled = {
        let mut g = active_request
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cancelled.load(Ordering::Acquire) {
            true
        } else {
            *g = Some((conn.clone(), actual_path.as_str().to_owned()));
            false
        }
    };
    if already_cancelled {
        if let Ok(p) = zbus::blocking::Proxy::new(
            conn,
            "org.freedesktop.portal.Desktop",
            actual_path.as_str(),
            "org.freedesktop.portal.Request",
        ) {
            let _: Result<(), _> = p.call("Close", &());
        }
        let _ = conn.clone().close();
        return Err("Screen share cancelled".into());
    }
    if actual_path.as_str() != expected_path {
        log::debug!(
            "portal returned request path {} (expected {}); subscribing fallback",
            actual_path.as_str(),
            expected_path
        );
        let fallback_proxy = zbus::blocking::Proxy::new(
            conn,
            "org.freedesktop.portal.Desktop",
            actual_path.as_str(),
            "org.freedesktop.portal.Request",
        )
        .map_err(|e| format!("portal fallback Request proxy: {e}"))?;
        signals = fallback_proxy
            .receive_signal("Response")
            .map_err(|e| format!("portal fallback Response signal: {e}"))?;
    }

    // Receive in short slices so hangup/cancel exits within <=250ms instead of blocking for 120s!
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("aizu-portal-wait".into())
        .spawn(move || {
            let res = match signals.next() {
                Some(msg) => msg
                    .body()
                    .deserialize::<(u32, HashMap<String, OwnedValue>)>()
                    .map_err(|e| format!("portal Response decode: {e}")),
                None => Err("portal Request closed without Response".to_owned()),
            };
            let _ = tx.send(res);
        })
        .map_err(|e| format!("spawn portal wait thread: {e}"))?;

    let deadline = Instant::now() + timeout;
    let outcome = loop {
        if cancelled.load(Ordering::Acquire) {
            break Err("Screen share cancelled".to_owned());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break Err("Timed out waiting for ScreenCast portal response".to_owned());
        }
        match rx.recv_timeout(rem.min(Duration::from_millis(250))) {
            Ok(res) => break res,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break Err("portal wait thread closed without Response".to_owned());
            }
        }
    };
    let still_pending = active_request.lock().ok().and_then(|mut g| g.take());
    if outcome.is_err() {
        // On timeout or cancellation, close the portal Request and D-Bus connection on a detached
        // thread (with a bounded 5s method_timeout on `conn`) so a hung `xdg-desktop-portal` can
        // NEVER block the picker timeout return, while closing `conn` unblocks `aizu-portal-wait`!
        let close_conn = conn.clone();
        let _ = std::thread::Builder::new()
            .name("aizu-portal-timeout-close".into())
            .spawn(move || {
                if let Some((c, p)) = still_pending {
                    if let Ok(proxy) = zbus::blocking::Proxy::new(
                        &c,
                        "org.freedesktop.portal.Desktop",
                        p.as_str(),
                        "org.freedesktop.portal.Request",
                    ) {
                        let _: Result<(), _> = proxy.call("Close", &());
                    }
                    let _ = c.close();
                } else {
                    let _ = close_conn.close();
                }
            });
    }
    let (code, results) = outcome?;

    if code != 0 {
        return Err(if code == 1 {
            "Screen share cancelled by user".into()
        } else {
            format!("ScreenCast portal returned error code {code}")
        });
    }
    Ok(results)
}

fn request_portal_screencast_blocking(
    cancelled: &AtomicBool,
    active_request: &Mutex<Option<(zbus::blocking::Connection, String)>>,
) -> Result<(PortalSessionGuard, OwnedFd, u32), String> {
    if cancelled.load(Ordering::Acquire) {
        return Err("Screen share cancelled".into());
    }
    // Configure an explicit 5s D-Bus method timeout so a hung `xdg-desktop-portal` cannot park
    // `Request::Close` / `CreateSession` / `SelectSources` / `OpenPipeWireRemote` indefinitely!
    let conn = zbus::blocking::connection::Builder::session()
        .map_err(|e| format!("D-Bus session builder failed: {e}"))?
        .method_timeout(Duration::from_secs(5))
        .build()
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
    let req_tok1 = format!("aizu_sc_req1_{token_base}");
    let sess_tok = format!("aizu_sc_sess_{token_base}");
    let res1 = call_portal_with_response(
        &conn,
        &req_tok1,
        Duration::from_secs(15),
        cancelled,
        active_request,
        || {
            let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
            opts.insert("handle_token", Value::from(req_tok1.as_str()));
            opts.insert("session_handle_token", Value::from(sess_tok.as_str()));
            proxy
                .call("CreateSession", &(opts,))
                .map_err(|e| format!("ScreenCast CreateSession: {e}"))
        },
    )?;
    let session_handle: String = res1
        .get("session_handle")
        .and_then(|v| v.downcast_ref::<zbus::zvariant::Str<'_>>().ok())
        .map(|s| s.as_str().to_owned())
        .ok_or_else(|| "ScreenCast CreateSession missing session_handle".to_owned())?;
    let session_path = OwnedObjectPath::try_from(session_handle)
        .map_err(|e| format!("invalid session_handle path: {e}"))?;
    // Hold guard early so any cancellation/error in steps 2-4 cleanly closes the portal session!
    let guard = PortalSessionGuard::new(conn.clone(), session_path.clone());

    // 2. SelectSources (Monitor | Window = 1 | 2 = 3, cursor_mode = 2 Embedded)
    let req_tok2 = format!("aizu_sc_req2_{token_base}");
    let _ = call_portal_with_response(
        &conn,
        &req_tok2,
        Duration::from_secs(15),
        cancelled,
        active_request,
        || {
            let mut opts2: HashMap<&str, Value<'_>> = HashMap::new();
            opts2.insert("handle_token", Value::from(req_tok2.as_str()));
            opts2.insert("types", Value::from(3u32));
            opts2.insert("multiple", Value::from(false));
            opts2.insert("cursor_mode", Value::from(2u32));
            proxy
                .call("SelectSources", &(&session_path, opts2))
                .map_err(|e| format!("ScreenCast SelectSources: {e}"))
        },
    )?;

    // 3. Start (user-interactive compositor picker — allow up to 120s, polled every 250ms for cancel)
    let req_tok3 = format!("aizu_sc_req3_{token_base}");
    let res3 = call_portal_with_response(
        &conn,
        &req_tok3,
        Duration::from_secs(120),
        cancelled,
        active_request,
        || {
            let mut opts3: HashMap<&str, Value<'_>> = HashMap::new();
            opts3.insert("handle_token", Value::from(req_tok3.as_str()));
            proxy
                .call("Start", &(&session_path, "", opts3))
                .map_err(|e| format!("ScreenCast Start: {e}"))
        },
    )?;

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

    if cancelled.load(Ordering::Acquire) {
        drop(guard);
        return Err("Screen share cancelled".into());
    }

    // 4. OpenPipeWireRemote
    let empty_opts: HashMap<&str, Value<'_>> = HashMap::new();
    let fd: zbus::zvariant::OwnedFd = proxy
        .call("OpenPipeWireRemote", &(&session_path, empty_opts))
        .map_err(|e| format!("ScreenCast OpenPipeWireRemote: {e}"))?;

    Ok((guard, fd.into(), node_id))
}

#[derive(Clone, Copy, Debug)]
struct VideoFormatState {
    width: u32,
    height: u32,
    is_bgra: bool,
}

fn run_pipewire_screencast(
    quit_rx: pw::channel::Receiver<()>,
    ready_tx: std::sync::mpsc::SyncSender<Result<(), String>>,
    alive: Arc<AtomicBool>,
    pw_fd: OwnedFd,
    node_id: u32,
    frame_interval: Duration,
    mailbox: Arc<(Mutex<Option<RawFrame>>, Condvar)>,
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
                alive.store(false, Ordering::Release);
                if let Some(tx) = ready_state_tx.take() {
                    let _ = tx.try_send(Err(format!("PipeWire ScreenCast stream error: {err}")));
                }
                if let Some(ml) = loop_err_weak.upgrade() {
                    ml.quit();
                }
            }
            _ => {}
        })
        .param_changed(move |stream, _ud, id, param| {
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
                if sz.width > 0 && sz.height > 0 {
                    if let Ok(mut g) = fmt_p.lock() {
                        *g = Some(VideoFormatState {
                            width: sz.width,
                            height: sz.height,
                            is_bgra,
                        });
                    }
                    // Explicitly negotiate CPU-mappable buffers (MemFd | MemPtr) so compositors
                    // do not send unmapped SPA_DATA_DmaBuf buffers with null `d.data`.
                    if let Ok(buf_pod_bytes) = build_buffers_param_pod(sz.width, sz.height)
                        && let Some(buf_pod) = spa::pod::Pod::from_bytes(&buf_pod_bytes)
                    {
                        let mut params = [buf_pod];
                        let _ = stream.update_params(&mut params);
                    }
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
                        let min_stride = (fmt.width as usize).saturating_mul(4);
                        // Reject negative signed stride values cleanly instead of casting to usize::MAX.
                        let stride = usize::try_from(chunk.stride)
                            .ok()
                            .filter(|&s| s >= min_stride)
                            .unwrap_or(min_stride);
                        let min_needed = (fmt.height as usize).saturating_mul(stride);
                        if let Some(end) = off.checked_add(sz)
                            && end <= d.maxsize as usize
                            && sz >= min_needed
                            && min_needed > 0
                        {
                            let src = std::slice::from_raw_parts((d.data as *const u8).add(off), sz);
                            let (lock, cv) = &*mailbox;
                            if let Ok(mut g) = lock.try_lock() {
                                // Reuse existing backing buffer when overwriting an unconsumed frame.
                                let mut reuse = g.take().map(|rf| rf.bytes).unwrap_or_default();
                                reuse.clear();
                                reuse.extend_from_slice(src);
                                *g = Some(RawFrame {
                                    bytes: reuse,
                                    width: fmt.width,
                                    height: fmt.height,
                                    stride,
                                    is_bgra: fmt.is_bgra,
                                });
                                cv.notify_one();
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

/// Build `SPA_PARAM_Buffers` pod restricting buffer memory types to `MemFd | MemPtr`.
fn build_buffers_param_pod(width: u32, height: u32) -> Result<Vec<u8>, String> {
    use spa::pod::{ChoiceValue, Object, Property, PropertyFlags, Value};
    use spa::utils::{Choice, ChoiceEnum, ChoiceFlags};

    let stride = (width as i32).saturating_mul(4);
    let size = stride.saturating_mul(height as i32).max(4096);
    let data_types = (1i32 << spa::sys::SPA_DATA_MemFd) | (1i32 << spa::sys::SPA_DATA_MemPtr);

    let obj = Object {
        type_: spa::sys::SPA_TYPE_OBJECT_ParamBuffers,
        id: spa::sys::SPA_PARAM_Buffers,
        properties: vec![
            Property {
                key: spa::sys::SPA_PARAM_BUFFERS_buffers,
                flags: PropertyFlags::empty(),
                value: Value::Choice(ChoiceValue::Int(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: 4,
                        min: 1,
                        max: 8,
                    },
                ))),
            },
            Property {
                key: spa::sys::SPA_PARAM_BUFFERS_blocks,
                flags: PropertyFlags::empty(),
                value: Value::Int(1),
            },
            Property {
                key: spa::sys::SPA_PARAM_BUFFERS_size,
                flags: PropertyFlags::empty(),
                value: Value::Int(size),
            },
            Property {
                key: spa::sys::SPA_PARAM_BUFFERS_stride,
                flags: PropertyFlags::empty(),
                value: Value::Int(stride),
            },
            Property {
                key: spa::sys::SPA_PARAM_BUFFERS_dataType,
                flags: PropertyFlags::empty(),
                value: Value::Choice(ChoiceValue::Int(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Flags {
                        default: data_types,
                        flags: vec![data_types],
                    },
                ))),
            },
        ],
    };
    spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &Value::Object(obj),
    )
    .map(|(cur, _)| cur.into_inner())
    .map_err(|e| format!("buffers SPA pod serialize: {e:?}"))
}

fn build_video_enum_format_pod() -> Result<Vec<u8>, String> {
    use spa::pod::{ChoiceValue, Object, Property, PropertyFlags, Value};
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
        let row_off = sy.saturating_mul(stride);
        for dx in 0..dw {
            let sx = (dx * sw) / dw;
            let p = row_off.saturating_add(sx.saturating_mul(4));
            let (r, g, b) = if p.checked_add(3).is_some_and(|e| e < src.len()) {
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
        assert_eq!(frame.preview_rgba.rgba[0], 255);
        assert_eq!(frame.preview_rgba.rgba[1], 0);
        assert_eq!(frame.preview_rgba.rgba[2], 0);
        assert_eq!(frame.preview_rgba.rgba[3], 255);
        assert!(frame.i420.v[0] > 200);
    }

    #[test]
    fn portal_request_path_sanitizes_dbus_unique_name() {
        assert_eq!(
            predict_portal_request_path(":1.234", "aizu_sc_req1_42"),
            "/org/freedesktop/portal/desktop/request/1_234/aizu_sc_req1_42"
        );
    }

    #[test]
    fn buffers_param_pod_serializes_cleanly() {
        let pod = build_buffers_param_pod(1280, 720).expect("buffers pod");
        assert!(spa::pod::Pod::from_bytes(&pod).is_some());
    }
}
