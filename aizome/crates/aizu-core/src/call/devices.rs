//! Live Linux media device enumeration (PipeWire Audio/Source & Audio/Sink + V4L2 cameras)
//! and active device selection state for calls and voice notes.

use std::sync::{Arc, Mutex};

use aizu_protocol::{MediaDeviceInfo, MediaDeviceKind, MediaDevicesSnapshot};
use pipewire as pw;

use crate::call::video::enumerate_v4l2_cameras;

#[derive(Clone, Debug, Default)]
pub struct SelectedMediaDevices {
    pub audio_input: Option<String>,
    pub audio_output: Option<String>,
    pub video_input: Option<String>,
}

/// Enumerate PipeWire audio sources/sinks (non-blocking bounded roundtrip) + V4L2 video capture devices.
pub fn enumerate_media_devices(selected: &SelectedMediaDevices) -> MediaDevicesSnapshot {
    let (audio_inputs, audio_outputs) = enumerate_pipewire_audio_devices();
    let video_inputs = enumerate_v4l2_cameras();
    MediaDevicesSnapshot {
        audio_inputs,
        audio_outputs,
        video_inputs,
        selected_audio_input: selected.audio_input.clone(),
        selected_audio_output: selected.audio_output.clone(),
        selected_video_input: selected.video_input.clone(),
    }
}

fn enumerate_pipewire_audio_devices() -> (Vec<MediaDeviceInfo>, Vec<MediaDeviceInfo>) {
    // Run on a short-lived dedicated thread so PipeWire's thread-local MainLoop never clashes.
    let res = std::thread::Builder::new()
        .name("aizu-pw-enum".into())
        .spawn(enumerate_pipewire_audio_inner)
        .ok()
        .and_then(|h| h.join().ok());
    res.unwrap_or_default()
}

fn enumerate_pipewire_audio_inner() -> (Vec<MediaDeviceInfo>, Vec<MediaDeviceInfo>) {
    pw::init();
    let Ok(mainloop) = pw::main_loop::MainLoopRc::new(None) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(context) = pw::context::ContextRc::new(&mainloop, None) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(core) = context.connect_rc(None) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(registry) = core.get_registry_rc() else {
        return (Vec::new(), Vec::new());
    };

    let inputs: Arc<Mutex<Vec<MediaDeviceInfo>>> = Arc::new(Mutex::new(Vec::new()));
    let outputs: Arc<Mutex<Vec<MediaDeviceInfo>>> = Arc::new(Mutex::new(Vec::new()));

    let in_c = Arc::clone(&inputs);
    let out_c = Arc::clone(&outputs);
    let _reg_listener = registry
        .add_listener_local()
        .global(move |global| {
            if global.type_ != pw::types::ObjectType::Node {
                return;
            }
            let Some(props) = global.props else { return };
            let media_class = props.get("media.class").unwrap_or("");
            let Some(node_name) = props.get("node.name") else { return };
            let desc = props
                .get("node.description")
                .or_else(|| props.get("node.nick"))
                .unwrap_or(node_name);

            if media_class == "Audio/Source" || media_class == "Audio/Source/Virtual" {
                if let Ok(mut g) = in_c.lock()
                    && !g.iter().any(|d| d.id == node_name)
                {
                    g.push(MediaDeviceInfo {
                        id: node_name.to_owned(),
                        name: desc.to_owned(),
                        kind: MediaDeviceKind::AudioInput,
                    });
                }
            } else if (media_class == "Audio/Sink" || media_class == "Audio/Sink/Virtual")
                && let Ok(mut g) = out_c.lock()
                && !g.iter().any(|d| d.id == node_name)
            {
                g.push(MediaDeviceInfo {
                    id: node_name.to_owned(),
                    name: desc.to_owned(),
                    kind: MediaDeviceKind::AudioOutput,
                });
            }
        })
        .register();

    // Trigger one PipeWire core sync and quit the loop as soon as all initial globals arrive.
    let pending = core.sync(0).ok();
    let loop_weak = mainloop.downgrade();
    let _core_listener = core
        .add_listener_local()
        .done(move |_id, seq| {
            if pending.is_none_or(|p| p == seq)
                && let Some(ml) = loop_weak.upgrade()
            {
                ml.quit();
            }
        })
        .register();

    // Safety timer (400 ms) so enumeration never hangs even if PipeWire daemon stalls.
    let loop_weak2 = mainloop.downgrade();
    let timer = mainloop.loop_().add_timer(move |_| {
        if let Some(ml) = loop_weak2.upgrade() {
            ml.quit();
        }
    });
    let _ = timer.update_timer(Some(std::time::Duration::from_millis(400)), None);

    mainloop.run();

    let mut ins = inputs.lock().map(|g| g.clone()).unwrap_or_default();
    let mut outs = outputs.lock().map(|g| g.clone()).unwrap_or_default();
    ins.sort_by(|a, b| a.name.cmp(&b.name));
    outs.sort_by(|a, b| a.name.cmp(&b.name));
    (ins, outs)
}
