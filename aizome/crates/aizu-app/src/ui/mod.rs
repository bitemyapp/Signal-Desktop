//! Top-level Aizu view composer and power-user modal overlays:
//! - Quick Switcher (`❖K`)
//! - Global FTS5 Message Search (`⇧❖F`)
//! - Settings & Keyring Manager (`❖,`)
//! - Lightbox Image Viewer
//! - Full Reaction Picker & Delete Confirmation

pub mod composer;
pub mod inspector;
pub mod keyring_ui;
pub mod sidebar;
pub mod timeline;

use std::rc::Rc;

use aizome_kit::element::MsgFn;
use aizome_kit::sidestep_ui::KeyEvent;
use aizome_kit::widget::{Event, EventCx, LayoutCx, Status, Widget};
use aizome_kit::{Constraints, column, prelude::*, row, stack};
use aizu_protocol::{
    CallPhase, ConversationKind, MediaDeviceKind, MediaDevicesSnapshot, WireCallState,
};

use crate::format::{format_bytes, format_duration_ms, format_sidebar_time};
use crate::state::{AizuState, Msg, Overlay, Phase, SettingsTab};
use crate::ui::inspector::view_inspector;
use crate::ui::keyring_ui::{view_discovering, view_keyring_chooser, view_linking, view_unlocking};
use crate::ui::sidebar::{avatar_tile, view_sidebar};
use crate::ui::timeline::view_conversation_pane;

const REACTION_GRID: [&str; 24] = [
    "👍", "👎", "❤️", "😂", "😮", "😢", "😡", "🔥", "🎉", "🙏", "✅", "❌", "👀", "🤔", "💯", "🚀", "👏", "🤝", "✨",
    "💡", "⚡", "🫡", "🫶", "😬",
];

pub fn view_root(state: &AizuState) -> Element<Msg> {
    let base: Element<Msg> = match &state.phase {
        Phase::Discovering => view_discovering(),
        Phase::ChooseKeyring { error } => view_keyring_chooser(state, error.as_deref()),
        Phase::Unlocking { profile_label, source_label } => view_unlocking(profile_label, source_label),
        Phase::Linking { state: link_state } => view_linking(link_state),
        Phase::Ready => view_workspace(state),
    };

    let banner_slot: Element<Msg> = if let Some((msg, is_error)) = &state.status_banner {
        container(
            row![
                icon(if *is_error { Icon::CircleX } else { Icon::CircleCheck }).size(14.0).role(if *is_error {
                    Role::Danger
                } else {
                    Role::Success
                }),
                text(msg.clone()).size(12.5).width(Fill),
                icon_button(Icon::X).compact().plain().on_press(Msg::DismissBanner),
            ]
            .spacing(8.0),
        )
        .padding([6.0, 12.0])
        .fill(Tone::Chrome)
        .edges(Edge::Line, Sides::BOTTOM)
        .left_bar(if *is_error { Edge::Color(Color::rgb(0.84, 0.27, 0.32)) } else { Edge::Focus }, 3.0)
        .width(Fill)
        .into()
    } else {
        space(0.0)
    };

    let (fullscreen_call, call_slot): (Option<Element<Msg>>, Element<Msg>) = if let Some(call) = &state.active_call {
        if call.is_group_call {
            if state.video_call_expanded {
                (Some(view_group_call_stage(state, call, true)), space(0.0))
            } else {
                (None, view_group_call_stage(state, call, false))
            }
        } else {
            let show_video_stage = call.phase != CallPhase::IncomingRinging
                && (call.is_video_call
                    || call.local_video_enabled
                    || call.remote_video_enabled
                    || state.remote_video_frame.is_some()
                    || state.local_video_frame.is_some());
            if show_video_stage {
                if state.video_call_expanded {
                    (Some(view_video_stage(state, call, true)), space(0.0))
                } else {
                    (None, view_video_stage(state, call, false))
                }
            } else {
                (None, view_call_bar(call))
            }
        }
    } else {
        (None, space(0.0))
    };

    // Keep `base` at a fixed tree path across status banners, call bars, and overlays so
    // transient UIchrome never changes ancestor `NodeId`s or resets timeline scroll state.
    let with_call: Element<Msg> = if let Some(fs) = fullscreen_call {
        fs
    } else {
        column![call_slot, banner_slot, base].width(Fill).height(Fill).into()
    };

    let mut root_layers: Vec<Element<Msg>> = vec![with_call];
    if !matches!(state.overlay, Overlay::None) {
        root_layers.push(view_overlay(state, &state.overlay));
    }
    let root: Element<Msg> = stack(root_layers).width(Fill).height(Fill).into();

    let overlay_open = !matches!(state.overlay, Overlay::None);
    let quick_switcher_open = matches!(state.overlay, Overlay::QuickSwitcher { .. });
    let emoji_open = state.emoji_popover_open;
    keys(root, move |k| {
        let m = k.modifiers;
        if m.super_key() || m.control() || m.alt() {
            return None;
        }
        match &k.key {
            aizome_kit::sidestep_ui::Key::Named(aizome_kit::sidestep_ui::NamedKey::Escape) => {
                if overlay_open {
                    Some(Msg::CloseOverlay)
                } else if emoji_open {
                    Some(Msg::ToggleEmojiPopover)
                } else {
                    None
                }
            }
            aizome_kit::sidestep_ui::Key::Named(aizome_kit::sidestep_ui::NamedKey::ArrowUp)
                if quick_switcher_open =>
            {
                Some(Msg::QuickSwitcherMove(-1))
            }
            aizome_kit::sidestep_ui::Key::Named(aizome_kit::sidestep_ui::NamedKey::ArrowDown)
                if quick_switcher_open =>
            {
                Some(Msg::QuickSwitcherMove(1))
            }
            _ => None,
        }
    })
}

/// Window-level key catcher for unhandled keys (global Escape overlay close,
/// Quick Switcher arrow navigation when the search box isn't focused).
fn keys<Msg: Clone + Send + 'static>(
    child: impl Into<Element<Msg>>,
    on_key: impl Fn(&KeyEvent) -> Option<Msg> + 'static,
) -> Element<Msg> {
    Element::new(KeyCatcher { on_key: Rc::new(on_key) }, vec![child.into()])
        .width(Length::Fill)
        .height(Length::Fill)
}

struct KeyCatcher<Msg> {
    on_key: Rc<dyn Fn(&KeyEvent) -> Option<Msg>>,
}

impl<Msg: Clone + Send + 'static> Widget for KeyCatcher<Msg> {
    fn name(&self) -> &'static str {
        "aizu-keys"
    }

    fn layout(&mut self, cx: &mut LayoutCx, bc: Constraints) -> Size {
        let mut size = Size::ZERO;
        for i in 0..cx.child_count() {
            let s = cx.layout_child(i, bc);
            cx.place_child(i, Point::ZERO);
            size = Size::new(size.width.max(s.width), size.height.max(s.height));
        }
        bc.constrain(size)
    }

    fn event(&mut self, cx: &mut EventCx, event: &Event) -> Status {
        if let Event::Key(k) = event
            && k.pressed
            && let Some(msg) = (self.on_key)(k)
        {
            cx.emit(&MsgFn::new(msg));
            return Status::Handled;
        }
        Status::Ignored
    }
}

fn call_status_text(call: &WireCallState) -> String {
    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    match call.phase {
        CallPhase::IncomingRinging => {
            if call.is_video_call { "Incoming video call…" } else { "Incoming audio call…" }.to_owned()
        }
        CallPhase::OutgoingRinging => {
            if call.is_video_call { "Calling (video)…" } else { "Ringing…" }.to_owned()
        }
        CallPhase::Connecting => "Connecting encrypted media…".to_owned(),
        CallPhase::Reconnecting => "Reconnecting…".to_owned(),
        CallPhase::Ended => "Call ended".to_owned(),
        CallPhase::Connected => {
            let elapsed = call.connected_at_ms.map(|s| now_ms.saturating_sub(s)).unwrap_or(0);
            let mut parts = vec![format_duration_ms(elapsed)];
            if call.muted {
                parts.push("Muted".to_owned());
            }
            if call.remote_muted {
                parts.push("Peer muted".to_owned());
            }
            parts.join(" · ")
        }
    }
}

fn view_speaking_indicator(call: &WireCallState) -> Element<Msg> {
    if call.phase == CallPhase::Connected {
        let remote_active = call.remote_level > 6;
        let local_active = !call.muted && call.local_level > 6;
        row![
            icon(if remote_active { Icon::Volume2 } else { Icon::VolumeX })
                .size(13.0)
                .role(if remote_active { Role::Success } else { Role::Text3 }),
            icon(if call.muted { Icon::MicOff } else { Icon::Mic })
                .size(13.0)
                .role(if call.muted {
                    Role::Danger
                } else if local_active {
                    Role::Success
                } else {
                    Role::Text3
                }),
        ]
        .spacing(6.0)
        .into()
    } else {
        space(0.0)
    }
}

fn view_call_bar(call: &WireCallState) -> Element<Msg> {
    let status_text = call_status_text(call);
    let (bar_edge, icon_role) = match call.phase {
        CallPhase::Connected => (Edge::Color(Color::rgb(0.24, 0.68, 0.42)), Role::Success),
        _ => (Edge::Focus, Role::Accent),
    };

    let actions: Element<Msg> = if call.phase == CallPhase::IncomingRinging {
        if call.is_video_call {
            row![
                button("Accept Video")
                    .icon(Icon::Video)
                    .primary()
                    .on_press(Msg::AcceptCall { call_id: call.call_id, with_video: true }),
                button("Audio Only")
                    .icon(Icon::Phone)
                    .on_press(Msg::AcceptCall { call_id: call.call_id, with_video: false }),
                button("Decline").icon(Icon::X).destructive().on_press(Msg::DeclineCall(call.call_id)),
            ]
            .spacing(8.0)
            .into()
        } else {
            row![
                button("Accept")
                    .icon(Icon::Phone)
                    .primary()
                    .on_press(Msg::AcceptCall { call_id: call.call_id, with_video: false }),
                button("Decline").icon(Icon::X).destructive().on_press(Msg::DeclineCall(call.call_id)),
            ]
            .spacing(8.0)
            .into()
        }
    } else {
        row![
            button(if call.local_video_enabled && !call.screen_sharing { "Camera Off" } else { "Camera" })
                .icon(if call.local_video_enabled && !call.screen_sharing { Icon::EyeOff } else { Icon::Video })
                .on_press(Msg::ToggleCallVideo),
            button(if call.screen_sharing { "Stop Share" } else { "Share Screen" })
                .icon(Icon::Monitor)
                .on_press(Msg::ToggleCallScreenShare),
            button(if call.muted { "Unmute" } else { "Mute" })
                .icon(if call.muted { Icon::MicOff } else { Icon::Mic })
                .on_press(Msg::ToggleCallMute),
            icon_button(Icon::SlidersHorizontal)
                .toolbar()
                .tooltip("Audio & video devices")
                .on_press(Msg::OpenCallDevices),
            button("End Call").icon(Icon::X).destructive().on_press(Msg::HangupCall(call.call_id)),
        ]
        .spacing(8.0)
        .into()
    };

    let detail_note: Element<Msg> = if let Some(detail) = &call.status_detail {
        text(format!("· {detail}")).size(11.5).role(Role::Text3).into()
    } else {
        space(0.0)
    };

    container(
        row![
            icon(if call.is_video_call { Icon::Video } else { Icon::Phone }).size(15.0).role(icon_role),
            text(call.peer_name.clone()).size(13.0).semibold(),
            text(status_text).size(12.0).mono().role(Role::Text2),
            detail_note,
            view_speaking_indicator(call),
            spacer(),
            actions,
        ]
        .spacing(10.0),
    )
    .padding([7.0, 14.0])
    .fill(Tone::Chrome)
    .edges(Edge::Line, Sides::BOTTOM)
    .left_bar(bar_edge, 3.0)
    .width(Fill)
    .into()
}

fn view_group_call_stage(state: &AizuState, call: &WireCallState, expanded: bool) -> Element<Msg> {
    let status_text = call_status_text(call);
    let theater_bg = Tone::Color(Color::rgb(0.06, 0.07, 0.10));
    let participant_count = call.participants.len().max(1);

    // Build responsive 2-per-row (docked) or 3-per-row (expanded) participant tile grid.
    let cols = if expanded { 3 } else { 2 }.min(participant_count).max(1);
    let mut tile_rows: Vec<Element<Msg>> = Vec::new();
    for chunk in call.participants.chunks(cols) {
        let tiles: Vec<Element<Msg>> = chunk
            .iter()
            .map(|p| {
                let video_img = if p.is_self {
                    state.local_video_frame.clone()
                } else {
                    state.participant_video_frames.get(&p.demux_id).cloned()
                };
                let tile_body: Element<Msg> = if let Some(img) = video_img {
                    image(img).fit(Fit::Cover).width(Fill).height(Fill).into()
                } else {
                    container(
                        column![
                            icon(if p.video_enabled { Icon::Video } else { Icon::User })
                                .size(24.0)
                                .role(if p.is_speaking { Role::Success } else { Role::Text3 }),
                            text(p.display_name.clone()).size(13.5).semibold(),
                            text(if p.audio_muted { "Muted" } else if p.is_speaking { "Speaking" } else { "Connected" })
                                .size(11.0)
                                .role(if p.is_speaking { Role::Success } else { Role::Text3 }),
                        ]
                        .spacing(4.0)
                        .align(Align::Center),
                    )
                    .fill(Tone::Color(Color::rgb(0.10, 0.12, 0.16)))
                    .center()
                    .width(Fill)
                    .height(Fill)
                    .into()
                };

                let badge = container(
                    row![
                        icon(if p.audio_muted { Icon::MicOff } else { Icon::Mic })
                            .size(11.0)
                            .role(if p.audio_muted { Role::Danger } else if p.is_speaking { Role::Success } else { Role::Text2 }),
                        text(p.display_name.clone()).size(11.5).semibold(),
                    ]
                    .spacing(5.0),
                )
                .padding([3.0, 7.0])
                .fill(Tone::Chrome)
                .border(Edge::Line);

                let border_edge = if p.is_speaking {
                    Edge::Color(Color::rgb(0.24, 0.78, 0.48))
                } else {
                    Edge::Line
                };

                container(
                    stack![
                        tile_body,
                        container(container(badge).padding(6.0))
                            .align_x(Align::Start)
                            .align_y(Align::End)
                            .width(Fill)
                            .height(Fill),
                    ]
                    .width(Fill)
                    .height(Fill),
                )
                .border(border_edge)
                .width(Fill)
                .height(Fill)
                .into()
            })
            .collect();
        tile_rows.push(row(tiles).spacing(8.0).width(Fill).height(Fill).into());
    }

    let grid = container(column(tile_rows).spacing(8.0).width(Fill).height(Fill))
        .padding(10.0)
        .fill(theater_bg)
        .width(Fill)
        .height(Fill);

    let controls = container(
        row![
            icon(Icon::Users)
                .size(15.0)
                .role(if call.phase == CallPhase::Connected { Role::Success } else { Role::Accent }),
            text(call.peer_name.clone()).size(13.0).semibold(),
            text(format!("{participant_count} in call")).size(11.5).role(Role::Text3),
            text(status_text).size(12.0).mono().role(Role::Text2),
            spacer(),
            button(if call.local_video_enabled && !call.screen_sharing { "Camera Off" } else { "Camera On" })
                .icon(if call.local_video_enabled && !call.screen_sharing { Icon::EyeOff } else { Icon::Video })
                .on_press(Msg::ToggleCallVideo),
            button(if call.screen_sharing { "Stop Share" } else { "Share Screen" })
                .icon(Icon::Monitor)
                .on_press(Msg::ToggleCallScreenShare),
            button(if call.muted { "Unmute" } else { "Mute" })
                .icon(if call.muted { Icon::MicOff } else { Icon::Mic })
                .on_press(Msg::ToggleCallMute),
            icon_button(Icon::SlidersHorizontal)
                .toolbar()
                .tooltip("Audio & video devices")
                .on_press(Msg::OpenCallDevices),
            icon_button(if expanded { Icon::Minimize2 } else { Icon::Maximize2 })
                .toolbar()
                .tooltip(if expanded { "Dock group call above chat" } else { "Expand group call" })
                .on_press(Msg::ToggleVideoCallExpanded),
            button("Leave")
                .icon(Icon::X)
                .destructive()
                .on_press(Msg::HangupCall(call.call_id)),
        ]
        .spacing(8.0),
    )
    .padding([8.0, 14.0])
    .fill(Tone::Chrome)
    .edges(Edge::Line, Sides::BOTTOM)
    .width(Fill);

    let stage = column![grid, controls].width(Fill);
    if expanded {
        stage.height(Fill).into()
    } else {
        stage.height(270.0).into()
    }
}

fn view_video_stage(state: &AizuState, call: &WireCallState, expanded: bool) -> Element<Msg> {
    let status_text = call_status_text(call);
    let theater_bg = Tone::Color(Color::rgb(0.06, 0.07, 0.10));

    let remote_view: Element<Msg> = if let Some(img) = &state.remote_video_frame {
        container(image(img.clone()).fit(Fit::Contain).width(Fill).height(Fill))
            .fill(theater_bg)
            .center()
            .width(Fill)
            .height(Fill)
            .into()
    } else {
        let subtitle = if call.phase != CallPhase::Connected {
            status_text.clone()
        } else if call.remote_video_enabled {
            "Waiting for peer video keyframe…".to_owned()
        } else {
            "Peer camera is off".to_owned()
        };
        container(
            column![
                icon(Icon::Video).size(28.0).role(Role::Text3),
                text(call.peer_name.clone()).size(16.0).semibold(),
                text(subtitle).size(12.0).role(Role::Text3),
            ]
            .spacing(6.0)
            .align(Align::Center),
        )
        .fill(theater_bg)
        .center()
        .width(Fill)
        .height(Fill)
        .into()
    };

    let stage_with_pip: Element<Msg> = if let Some(local_img) = &state.local_video_frame {
        let pip_w = if expanded { 224.0 } else { 160.0 };
        let pip_h = if expanded { 140.0 } else { 100.0 };
        let pip = container(image(local_img.clone()).fit(Fit::Cover).width(pip_w).height(pip_h))
            .fill(Tone::Sunk)
            .border(Edge::Focus);
        stack![
            remote_view,
            container(container(pip).padding(12.0)).align_x(Align::End).align_y(Align::End).width(Fill).height(Fill),
        ]
        .width(Fill)
        .height(Fill)
        .into()
    } else if !call.camera_available {
        let note = container(
            row![icon(Icon::EyeOff).size(12.0).role(Role::Text3), text("No camera detected").size(11.5).role(Role::Text3)]
                .spacing(6.0),
        )
        .padding([4.0, 8.0])
        .fill(Tone::Chrome)
        .border(Edge::Line);
        stack![
            remote_view,
            container(container(note).padding(10.0)).align_x(Align::End).align_y(Align::End).width(Fill).height(Fill),
        ]
        .width(Fill)
        .height(Fill)
        .into()
    } else {
        remote_view
    };

    let controls = container(
        row![
            icon(Icon::Video)
                .size(15.0)
                .role(if call.phase == CallPhase::Connected { Role::Success } else { Role::Accent }),
            text(call.peer_name.clone()).size(13.0).semibold(),
            text(status_text).size(12.0).mono().role(Role::Text2),
            view_speaking_indicator(call),
            spacer(),
            button(if call.local_video_enabled && !call.screen_sharing { "Camera Off" } else { "Camera On" })
                .icon(if call.local_video_enabled && !call.screen_sharing { Icon::EyeOff } else { Icon::Video })
                .on_press(Msg::ToggleCallVideo),
            button(if call.screen_sharing { "Stop Share" } else { "Share Screen" })
                .icon(Icon::Monitor)
                .on_press(Msg::ToggleCallScreenShare),
            button(if call.muted { "Unmute" } else { "Mute" })
                .icon(if call.muted { Icon::MicOff } else { Icon::Mic })
                .on_press(Msg::ToggleCallMute),
            icon_button(Icon::SlidersHorizontal)
                .toolbar()
                .tooltip("Audio & video devices")
                .on_press(Msg::OpenCallDevices),
            icon_button(if expanded { Icon::Minimize2 } else { Icon::Maximize2 })
                .toolbar()
                .tooltip(if expanded { "Dock video above chat" } else { "Expand video call" })
                .on_press(Msg::ToggleVideoCallExpanded),
            button("End Call").icon(Icon::X).destructive().on_press(Msg::HangupCall(call.call_id)),
        ]
        .spacing(8.0),
    )
    .padding([8.0, 14.0])
    .fill(Tone::Chrome)
    .edges(Edge::Line, Sides::BOTTOM)
    .left_bar(
        if call.phase == CallPhase::Connected {
            Edge::Color(Color::rgb(0.24, 0.68, 0.42))
        } else {
            Edge::Focus
        },
        3.0,
    )
    .width(Fill);

    let stage = column![stage_with_pip, controls].width(Fill);
    if expanded {
        stage.height(Fill).into()
    } else {
        stage.height(330.0).into()
    }
}

fn view_workspace(state: &AizuState) -> Element<Msg> {
    let left = view_sidebar(state);
    let center = view_conversation_pane(state);

    let inspector_slot: Element<Msg> = if state.inspector_open
        && let Some(convo) = state.active_conversation()
    {
        view_inspector(state, convo)
    } else {
        space(0.0)
    };
    let main_area: Element<Msg> = row![center, inspector_slot].width(Fill).height(Fill).into();

    split(left, main_area).first_size(state.sidebar_width).min_sizes(220.0, 420.0).width(Fill).height(Fill).into()
}

fn view_overlay(state: &AizuState, overlay: &Overlay) -> Element<Msg> {
    let dialog_content: Element<Msg> = match overlay {
        Overlay::None => return space(0.0),
        Overlay::QuickSwitcher { query, selected } => view_quick_switcher(state, query, *selected),
        Overlay::GlobalSearch { query, results, searching } => view_global_search(query, results, *searching),
        Overlay::Settings { tab } => view_settings(state, *tab),
        Overlay::Lightbox { title, subtitle, image_key, file_path, .. } => {
            view_lightbox(state, title, subtitle, image_key, file_path.as_deref())
        }
        Overlay::ReactionPicker { message_id } => view_reaction_picker(message_id),
        Overlay::ConfirmDelete { message_id, can_delete_for_everyone } => {
            view_confirm_delete(message_id, *can_delete_for_everyone)
        }
        Overlay::NewChat { tab, dm_query, group_name, selected_member_ids, creating, error } => {
            view_new_chat_overlay(state, *tab, dm_query, group_name, selected_member_ids, *creating, error.as_deref())
        }
        Overlay::ForwardMessage { message_id, query } => view_forward_overlay(state, message_id, query),
        Overlay::CallDevices { devices } => view_call_devices_overlay(devices),
    };

    container(dialog_content)
        .fill(Tone::Color(Color::rgba(0.04, 0.05, 0.08, 0.72)))
        .center()
        .width(Fill)
        .height(Fill)
        .into()
}

fn view_quick_switcher(state: &AizuState, query: &str, selected: usize) -> Element<Msg> {
    let matches = state.quick_switcher_matches(query);
    let rows: Vec<Element<Msg>> = if matches.is_empty() {
        vec![container(text("No matching conversations").role(Role::Text3)).padding(16.0).center().width(Fill).into()]
    } else {
        matches
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let is_sel = i == selected.min(matches.len().saturating_sub(1));
                mouse_area(
                    container(
                        row![
                            avatar_tile(state, c, 28.0),
                            column![
                                text(c.title.clone()).size(13.0).semibold().role(if is_sel {
                                    Role::OnSelection
                                } else {
                                    Role::Text
                                }),
                                text(c.last_message.as_deref().unwrap_or("").replace('\n', " "))
                                    .size(11.5)
                                    .role(if is_sel { Role::OnSelection } else { Role::Text3 }),
                            ]
                            .spacing(1.0)
                            .width(Fill),
                            if c.unread_count > 0 {
                                Element::<Msg>::from(badge(c.unread_count.to_string()).role(if is_sel {
                                    Role::Warning
                                } else {
                                    Role::Accent
                                }))
                            } else {
                                space(0.0)
                            },
                        ]
                        .spacing(10.0),
                    )
                    .padding([6.0, 10.0])
                    .fill(if is_sel { Tone::Selection } else { Tone::Chrome })
                    .left_bar(if is_sel { Edge::Focus } else { Edge::Line }, if is_sel { 3.0 } else { 0.0 })
                    .width(Fill),
                )
                .on_press(Msg::SelectConversation(c.id.clone()))
                .into()
            })
            .collect()
    };

    container(
        column![
            row![
                icon(Icon::Keyboard).size(15.0).role(Role::Accent),
                text("Quick Switcher").semibold(),
                spacer(),
                keycap("↩"),
                text("open").size(11.0).role(Role::Text3),
                keycap("⎋"),
                text("close").size(11.0).role(Role::Text3),
                icon_button(Icon::X).compact().plain().on_press(Msg::CloseOverlay),
            ]
            .spacing(6.0),
            search_field(query)
                .placeholder("Jump to conversation by name, @username, or number…")
                .on_change(Msg::QuickSwitcherQuery)
                .on_submit(Msg::QuickSwitcherConfirm)
                .on_up(Msg::QuickSwitcherMove(-1))
                .on_down(Msg::QuickSwitcherMove(1))
                .on_escape(Msg::CloseOverlay)
                .id("quick-switcher-input")
                .width(Fill),
            divider(),
            scroll(column(rows).spacing(2.0)).height(320.0).width(Fill),
        ]
        .spacing(10.0)
        .width(500.0),
    )
    .padding(14.0)
    .floating()
    .into()
}

fn view_global_search(query: &str, results: &[aizu_protocol::WireSearchResult], searching: bool) -> Element<Msg> {
    let body: Element<Msg> = if searching {
        container(
            row![
                progress_indeterminate().width(140.0),
                text("Searching encrypted SQLCipher FTS5 index…").role(Role::Text2)
            ]
            .spacing(10.0),
        )
        .padding(24.0)
        .center()
        .width(Fill)
        .into()
    } else if query.trim().is_empty() {
        container(text("Type to search across every Signal conversation locally.").role(Role::Text3))
            .padding(24.0)
            .center()
            .width(Fill)
            .into()
    } else if results.is_empty() {
        container(text("No messages matched.").role(Role::Text3)).padding(24.0).center().width(Fill).into()
    } else {
        let cards: Vec<Element<Msg>> = results
            .iter()
            .map(|r| {
                let cid = r.message.conversation_id.clone();
                let mid = r.message.id.clone();
                mouse_area(
                    container(
                        column![
                            row![
                                text(r.conversation_title.clone()).size(12.5).semibold(),
                                text(format!("· {}", r.message.author_name)).size(11.5).role(Role::Accent),
                                spacer(),
                                text(format_sidebar_time(r.message.timestamp)).size(11.0).mono().role(Role::Text3),
                            ]
                            .spacing(6.0),
                            text(r.snippet.replace('\n', " ")).size(12.5).role(Role::Text2).wrap().max_lines(2),
                        ]
                        .spacing(3.0),
                    )
                    .padding([8.0, 10.0])
                    .fill(Tone::Sunk)
                    .border(Edge::Line)
                    .width(Fill),
                )
                .on_press(Msg::JumpToMessage { conversation_id: cid, message_id: mid })
                .into()
            })
            .collect();
        scroll(column(cards).spacing(6.0)).height(380.0).width(Fill).into()
    };

    container(
        column![
            row![
                icon(Icon::Search).size(15.0).role(Role::Accent),
                text("Search All Messages").semibold(),
                spacer(),
                text(format!("{} results", results.len())).size(11.5).mono().role(Role::Text3),
                icon_button(Icon::X).compact().plain().on_press(Msg::CloseOverlay),
            ]
            .spacing(8.0),
            search_field(query)
                .placeholder("Full-text search across all Signal history…")
                .on_change(Msg::GlobalSearchQuery)
                .on_escape(Msg::CloseOverlay)
                .id("global-search-input")
                .width(Fill),
            divider(),
            body,
        ]
        .spacing(10.0)
        .width(600.0),
    )
    .padding(16.0)
    .floating()
    .into()
}

fn view_settings(state: &AizuState, tab: SettingsTab) -> Element<Msg> {
    let tab_idx = match tab {
        SettingsTab::Keyring => 0,
        SettingsTab::Appearance => 1,
        SettingsTab::Shortcuts => 2,
        SettingsTab::Diagnostics => 3,
    };

    let content: Element<Msg> = match tab {
        SettingsTab::Keyring => {
            let p = &state.provenance;
            let profile_path =
                p.profile_path.as_ref().map(|d| d.display().to_string()).unwrap_or_else(|| "(demo mode)".to_owned());
            let backup_str = p.backup_note.as_deref().unwrap_or("No migration backup needed");
            column![
                form_section(
                    "Active Session & Keyring",
                    vec![
                        form_row("Profile", text(p.profile_label.clone()).semibold()).into(),
                        form_row("Profile Path", text(profile_path).size(11.5).mono().role(Role::Text2)).into(),
                        form_row("Key Source", text(p.key_source_label.clone()).role(Role::Success)).into(),
                        form_row("Key Detail", text(p.key_source_detail.clone()).size(11.5).role(Role::Text2)).into(),
                        form_row("Safety Backup", text(backup_str).size(11.5).mono().role(Role::Text2)).into(),
                    ],
                ),
                row![
                    button(if p.native_binding_saved {
                        "Saved in Aizu Keyring ✓"
                    } else {
                        "Save Native Aizu Keyring Binding"
                    })
                    .icon(Icon::KeyRound)
                    .primary()
                    .enabled(!p.native_binding_saved && state.core.is_some() && state.active_key_for_save.is_some())
                    .on_press(Msg::SaveNativeKeyringBinding),
                    button("Switch Profile / Keyring…").on_press(Msg::OpenKeyringChooser),
                ]
                .spacing(8.0),
                text("Saving a native Aizu binding stores a clean entry under org.aizome.Aizu in your desktop Secret Service without modifying Signal Desktop's own config.json.")
                    .size(11.5)
                    .role(Role::Text3)
                    .wrap(),
            ]
            .spacing(12.0)
            .into()
        }
        SettingsTab::Appearance => column![
            form_section(
                "Aizome Appearance",
                vec![
                    form_row("Theme", row![button("Toggle Day / Night").on_press(Msg::ToggleTheme),].spacing(8.0),)
                        .into(),
                ],
            ),
            text("Aizu follows your Aizome desktop theme, focus color, and font scale automatically.")
                .size(12.0)
                .role(Role::Text3)
                .wrap(),
        ]
        .spacing(12.0)
        .into(),
        SettingsTab::Shortcuts => {
            let pairs = [
                ("❖K", "Quick Switcher — jump to any chat"),
                ("❖F", "Search in current conversation"),
                ("⇧❖F", "Global full-text search across all chats"),
                ("❖I", "Toggle conversation details & media inspector"),
                ("❖↑ / ❖↓", "Previous / next conversation"),
                ("❖1 / 2 / 3 / 4", "All / Unread / Groups / Archived filters"),
                ("↩ / ⇧↩", "Send message / insert newline"),
                ("↑ (empty composer)", "Quick-edit your last sent message"),
                ("❖V (image)", "Paste screenshot from clipboard as attachment"),
                ("⎋", "Cancel reply/edit or close overlay"),
                ("❖,", "Open Settings & Keyring Manager"),
                ("❖Q", "Cleanly checkpoint database and quit"),
            ];
            let rows: Vec<Element<Msg>> = pairs
                .into_iter()
                .map(|(k, desc)| {
                    row![container(keycap(k)).width(130.0), text(desc).size(12.5).role(Role::Text2),]
                        .spacing(10.0)
                        .padding([3.0, 0.0])
                        .into()
                })
                .collect();
            scroll(column(rows).spacing(4.0)).height(300.0).width(Fill).into()
        }
        SettingsTab::Diagnostics => {
            let rss = state.core_metrics.as_ref().map(|m| format_bytes(m.rss_bytes)).unwrap_or_else(|| "—".to_owned());
            let heap =
                state.core_metrics.as_ref().map(|m| format_bytes(m.heap_used_bytes)).unwrap_or_else(|| "—".to_owned());
            let pid = state.core_metrics.as_ref().map(|m| m.pid.to_string()).unwrap_or_else(|| "—".to_owned());
            column![
                form_section(
                    "Native Rust Signal Core",
                    vec![
                        form_row("Signal Engine", text(state.provenance.signal_version.clone()).mono())
                            .into(),
                        form_row("Socket State", text(state.socket_status.display_label()).mono()).into(),
                        form_row("Process PID", text(pid).mono()).into(),
                        form_row("Process RSS / Anon", text(format!("{rss} / {heap}")).mono()).into(),
                        form_row("Conversations Loaded", text(state.conversations.len().to_string()).mono()).into(),
                    ],
                ),
                row![
                    button("Refresh Metrics").on_press(Msg::RefreshMetrics),
                    button("Link Another Device…").icon(Icon::QrCode).on_press(Msg::StartLinkingNewDevice),
                ]
                .spacing(8.0),
            ]
            .spacing(12.0)
            .into()
        }
    };

    container(
        column![
            row![
                icon(Icon::Settings).size(16.0).role(Role::Accent),
                text("Aizu Settings").size(15.0).semibold(),
                spacer(),
                icon_button(Icon::X).compact().plain().on_press(Msg::CloseOverlay),
            ]
            .spacing(8.0),
            segmented(["Keyring", "Appearance", "Shortcuts", "Diagnostics"], tab_idx)
                .on_select(|i| {
                    let next = match i {
                        1 => SettingsTab::Appearance,
                        2 => SettingsTab::Shortcuts,
                        3 => SettingsTab::Diagnostics,
                        _ => SettingsTab::Keyring,
                    };
                    Msg::OpenSettings(next)
                })
                .width(Fill),
            divider(),
            content,
        ]
        .spacing(12.0)
        .width(580.0),
    )
    .padding(18.0)
    .floating()
    .into()
}

fn view_lightbox(
    state: &AizuState,
    title: &str,
    subtitle: &str,
    image_key: &str,
    file_path: Option<&std::path::Path>,
) -> Element<Msg> {
    let img_view: Element<Msg> = if let Some(img) = state.media_cache.get(image_key) {
        image(img.clone()).fit(Fit::Contain).width(720.0).height(480.0).into()
    } else {
        container(progress_indeterminate().width(140.0)).width(720.0).height(480.0).center().into()
    };

    let open_btn: Element<Msg> = if let Some(p) = file_path {
        button("Open Externally")
            .icon(Icon::ExternalLink)
            .on_press(Msg::OpenLocalFile(p.to_path_buf()))
            .into()
    } else {
        space(0.0)
    };

    container(
        column![
            row![
                column![text(title.to_owned()).semibold(), text(subtitle.to_owned()).size(11.5).role(Role::Text3),]
                    .spacing(1.0),
                spacer(),
                open_btn,
                icon_button(Icon::X).compact().plain().on_press(Msg::CloseOverlay),
            ]
            .spacing(10.0),
            divider(),
            container(img_view).fill(Tone::Sunk).border(Edge::Line).center(),
        ]
        .spacing(10.0)
        .width(760.0),
    )
    .padding(16.0)
    .floating()
    .into()
}

fn view_reaction_picker(message_id: &str) -> Element<Msg> {
    let mut rows_el: Vec<Element<Msg>> = Vec::new();
    for chunk in REACTION_GRID.chunks(8) {
        let btns: Vec<Element<Msg>> = chunk
            .iter()
            .map(|&e| {
                button(e)
                    .plain()
                    .on_press(Msg::ToggleReaction {
                        message_id: message_id.to_owned(),
                        emoji: e.to_owned(),
                        remove: false,
                    })
                    .width(38.0)
                    .into()
            })
            .collect();
        rows_el.push(row(btns).spacing(4.0).into());
    }

    container(
        column![
            row![
                icon(Icon::Smile).size(15.0).role(Role::Accent),
                text("React to Message").semibold(),
                spacer(),
                icon_button(Icon::X).compact().plain().on_press(Msg::CloseOverlay),
            ]
            .spacing(8.0),
            divider(),
            column(rows_el).spacing(4.0),
        ]
        .spacing(10.0),
    )
    .padding(14.0)
    .floating()
    .into()
}

fn view_confirm_delete(message_id: &str, can_delete_for_everyone: bool) -> Element<Msg> {
    let mut actions = vec![
        button("Cancel").cancel().on_press(Msg::CloseOverlay).into(),
        spacer().into(),
        button("Delete for Me")
            .destructive()
            .on_press(Msg::ConfirmDeleteMessage { message_id: message_id.to_owned(), for_everyone: false })
            .into(),
    ];
    if can_delete_for_everyone {
        actions.push(
            button("Delete for Everyone")
                .destructive()
                .on_press(Msg::ConfirmDeleteMessage { message_id: message_id.to_owned(), for_everyone: true })
                .into(),
        );
    }

    container(
        column![
            row![icon(Icon::Trash).size(16.0).role(Role::Danger), text("Delete Message").size(15.0).semibold(),]
                .spacing(8.0),
            text("Choose whether to remove this message locally or delete it for everyone in the conversation.")
                .size(12.5)
                .role(Role::Text2)
                .wrap(),
            row(actions).spacing(8.0),
        ]
        .spacing(14.0)
        .width(420.0),
    )
    .padding(18.0)
    .floating()
    .into()
}

fn view_new_chat_overlay(
    state: &AizuState,
    tab: usize,
    dm_query: &str,
    group_name: &str,
    selected_member_ids: &[String],
    creating: bool,
    error: Option<&str>,
) -> Element<Msg> {
    let tabs = segmented(["Direct Message", "New Group"], tab)
        .on_select(Msg::NewChatTab)
        .width(Fill);

    let err_banner: Element<Msg> = if let Some(err) = error {
        container(text(err).size(12.0).role(Role::Danger).wrap())
            .padding([6.0, 10.0])
            .fill(Tone::Sunk)
            .border(Edge::Color(Color::rgb(0.84, 0.30, 0.34)))
            .width(Fill)
            .into()
    } else {
        space(0.0)
    };

    let body: Element<Msg> = if tab == 0 {
        let mut quick_contacts: Vec<Element<Msg>> = state
            .conversations
            .iter()
            .filter(|c| c.kind == ConversationKind::Private && !c.is_note_to_self)
            .filter(|c| {
                let q = dm_query.trim().to_ascii_lowercase();
                q.is_empty()
                    || c.title.to_ascii_lowercase().contains(&q)
                    || c.username.as_deref().is_some_and(|u| u.to_ascii_lowercase().contains(&q))
                    || c.e164.as_deref().is_some_and(|e| e.to_ascii_lowercase().contains(&q))
            })
            .take(8)
            .map(|c| {
                mouse_area(
                    container(
                        row![
                            avatar_tile(state, c, 26.0),
                            column![
                                text(c.title.clone()).size(12.5).semibold(),
                                text(
                                    c.username
                                        .as_deref()
                                        .map(|u| format!("@{u}"))
                                        .or_else(|| c.e164.clone())
                                        .unwrap_or_default()
                                )
                                .size(11.0)
                                .mono()
                                .role(Role::Text3),
                            ]
                            .spacing(1.0)
                            .width(Fill),
                        ]
                        .spacing(8.0),
                    )
                    .padding([5.0, 8.0])
                    .fill(Tone::Chrome)
                    .border(Edge::Line)
                    .width(Fill),
                )
                .on_press(Msg::SelectConversation(c.id.clone()))
                .into()
            })
            .collect();
        if quick_contacts.is_empty() {
            quick_contacts.push(
                container(
                    text("Press Start Chat to look up a Signal @username.01 or ACI UUID")
                        .size(12.0)
                        .role(Role::Text3)
                        .wrap(),
                )
                .padding(10.0)
                .into(),
            );
        }
        column![
            text("Start a chat by Signal username (e.g. alice.01), ACI UUID, or pick an existing contact:")
                .size(12.0)
                .role(Role::Text2)
                .wrap(),
            text_field(dm_query)
                .placeholder("@username.01, ACI UUID, or contact name…")
                .on_change(Msg::NewChatDmQueryChanged)
                .on_submit(Msg::NewChatSubmit)
                .on_escape(Msg::CloseOverlay)
                .id("new-chat-dm-input")
                .width(Fill),
            scroll(column(quick_contacts).spacing(4.0)).height(210.0).width(Fill),
        ]
        .spacing(8.0)
        .width(Fill)
        .into()
    } else {
        let member_rows: Vec<Element<Msg>> = state
            .conversations
            .iter()
            .filter(|c| c.kind == ConversationKind::Private && !c.is_note_to_self && c.aci.is_some())
            .map(|c| {
                let checked = selected_member_ids.iter().any(|id| id == &c.id);
                let cid = c.id.clone();
                mouse_area(
                    container(
                        row![
                            icon(if checked { Icon::SquareCheck } else { Icon::Square })
                                .size(14.0)
                                .role(if checked { Role::Accent } else { Role::Text3 }),
                            avatar_tile(state, c, 24.0),
                            text(c.title.clone()).size(12.5).width(Fill),
                        ]
                        .spacing(8.0)
                        .align(Align::Center),
                    )
                    .padding([5.0, 8.0])
                    .fill(if checked { Tone::Selection } else { Tone::Chrome })
                    .border(Edge::Line)
                    .width(Fill),
                )
                .on_press(Msg::NewChatToggleMember(cid))
                .into()
            })
            .collect();
        column![
            text_field(group_name)
                .placeholder("Group name…")
                .on_change(Msg::NewChatGroupNameChanged)
                .on_submit(Msg::NewChatSubmit)
                .on_escape(Msg::CloseOverlay)
                .id("new-chat-group-input")
                .width(Fill),
            caption(format!("Select members ({} selected)", selected_member_ids.len())),
            scroll(column(member_rows).spacing(4.0)).height(210.0).width(Fill),
        ]
        .spacing(8.0)
        .width(Fill)
        .into()
    };

    let submit_label = if creating {
        "Working…"
    } else if tab == 0 {
        "Start Chat"
    } else {
        "Create Group"
    };
    let can_submit = !creating
        && if tab == 0 {
            !dm_query.trim().is_empty()
        } else {
            !group_name.trim().is_empty() && !selected_member_ids.is_empty()
        };

    container(
        column![
            row![
                icon(Icon::SquarePen).size(15.0).role(Role::Accent),
                text("New Conversation").size(14.5).semibold(),
                spacer(),
                icon_button(Icon::X).compact().plain().on_press(Msg::CloseOverlay),
            ]
            .spacing(8.0),
            tabs,
            err_banner,
            body,
            divider(),
            row![
                button("Cancel").cancel().on_press(Msg::CloseOverlay),
                spacer(),
                button(submit_label)
                    .primary()
                    .enabled(can_submit)
                    .on_press(Msg::NewChatSubmit),
            ]
            .spacing(8.0),
        ]
        .spacing(10.0)
        .width(460.0),
    )
    .padding(16.0)
    .floating()
    .into()
}

fn view_forward_overlay(state: &AizuState, message_id: &str, query: &str) -> Element<Msg> {
    let matches = state.quick_switcher_matches(query);
    let rows: Vec<Element<Msg>> = if matches.is_empty() {
        vec![container(text("No matching chats").role(Role::Text3)).padding(14.0).center().width(Fill).into()]
    } else {
        matches
            .into_iter()
            .map(|c| {
                let mid = message_id.to_owned();
                let target = c.id.clone();
                mouse_area(
                    container(
                        row![
                            avatar_tile(state, c, 26.0),
                            text(c.title.clone()).size(13.0).semibold().width(Fill),
                            icon(Icon::Forward).size(13.0).role(Role::Accent),
                        ]
                        .spacing(8.0)
                        .align(Align::Center),
                    )
                    .padding([6.0, 10.0])
                    .fill(Tone::Chrome)
                    .border(Edge::Line)
                    .width(Fill),
                )
                .on_press(Msg::ConfirmForwardMessage {
                    message_id: mid,
                    target_conversation_id: target,
                })
                .into()
            })
            .collect()
    };

    container(
        column![
            row![
                icon(Icon::Forward).size(15.0).role(Role::Accent),
                text("Forward Message").size(14.5).semibold(),
                spacer(),
                icon_button(Icon::X).compact().plain().on_press(Msg::CloseOverlay),
            ]
            .spacing(8.0),
            text_field(query)
                .placeholder("Filter destination chats…")
                .on_change(Msg::ForwardQueryChanged)
                .on_escape(Msg::CloseOverlay)
                .id("forward-search-input")
                .width(Fill),
            scroll(column(rows).spacing(4.0)).height(280.0).width(Fill),
        ]
        .spacing(10.0)
        .width(440.0),
    )
    .padding(16.0)
    .floating()
    .into()
}

fn view_call_devices_overlay(devices: &MediaDevicesSnapshot) -> Element<Msg> {
    let build_section = |title: &str,
                         kind: MediaDeviceKind,
                         list: &[aizu_protocol::MediaDeviceInfo],
                         selected: Option<&str>|
     -> Element<Msg> {
        let mut rows: Vec<Element<Msg>> = vec![
            mouse_area(
                container(
                    row![
                        icon(if selected.is_none() { Icon::Check } else { Icon::SlidersHorizontal })
                            .size(13.0)
                            .role(if selected.is_none() { Role::Accent } else { Role::Text3 }),
                        text("System Default").size(12.5).width(Fill),
                    ]
                    .spacing(8.0),
                )
                .padding([6.0, 10.0])
                .fill(if selected.is_none() { Tone::Selection } else { Tone::Chrome })
                .border(Edge::Line)
                .width(Fill),
            )
            .on_press(Msg::SelectMediaDevice { kind, device_id: None })
            .into(),
        ];
        for dev in list {
            let is_sel = selected == Some(dev.id.as_str());
            let id = dev.id.clone();
            rows.push(
                mouse_area(
                    container(
                        row![
                            icon(if is_sel { Icon::Check } else { Icon::SlidersHorizontal })
                                .size(13.0)
                                .role(if is_sel { Role::Accent } else { Role::Text3 }),
                            text(dev.name.clone()).size(12.5).width(Fill),
                        ]
                        .spacing(8.0),
                    )
                    .padding([6.0, 10.0])
                    .fill(if is_sel { Tone::Selection } else { Tone::Chrome })
                    .border(Edge::Line)
                    .width(Fill),
                )
                .on_press(Msg::SelectMediaDevice { kind, device_id: Some(id) })
                .into(),
            );
        }
        column![caption(title), column(rows).spacing(4.0)].spacing(6.0).width(Fill).into()
    };

    container(
        column![
            row![
                icon(Icon::SlidersHorizontal).size(15.0).role(Role::Accent),
                text("Call Audio & Video Devices").size(14.5).semibold(),
                spacer(),
                icon_button(Icon::X).compact().plain().on_press(Msg::CloseOverlay),
            ]
            .spacing(8.0),
            divider(),
            scroll(
                column![
                    build_section(
                        "Microphone (PipeWire Input)",
                        MediaDeviceKind::AudioInput,
                        &devices.audio_inputs,
                        devices.selected_audio_input.as_deref(),
                    ),
                    build_section(
                        "Speaker / Headphones (PipeWire Output)",
                        MediaDeviceKind::AudioOutput,
                        &devices.audio_outputs,
                        devices.selected_audio_output.as_deref(),
                    ),
                    build_section(
                        "Camera (V4L2 Video)",
                        MediaDeviceKind::VideoInput,
                        &devices.video_inputs,
                        devices.selected_video_input.as_deref(),
                    ),
                ]
                .spacing(12.0)
            )
            .height(320.0)
            .width(Fill),
            divider(),
            row![spacer(), button("Done").primary().on_press(Msg::CloseOverlay)],
        ]
        .spacing(10.0)
        .width(480.0),
    )
    .padding(16.0)
    .floating()
    .into()
}
