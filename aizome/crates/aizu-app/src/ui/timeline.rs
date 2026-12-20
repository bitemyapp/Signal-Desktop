//! Center message timeline: conversation header, collapsible in-chat FTS5 search,
//! date separators, smart sender grouping, quoted replies, inline media/files/links,
//! interactive reaction pills, delivery/read checkmarks, context menus, and a
//! floating "↓ Latest" jump pill.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;

use aizome_kit::{column, prelude::*, row, stack};
use aizu_protocol::{
    BodyRangeKind, ConversationKind, MessageStatus, WireAttachment, WireConversation, WireMessage,
};

use crate::format::{
    day_key, format_bytes, format_date_divider, format_duration_ms, format_expire_timer, format_message_time,
    signal_accent_color,
};
use crate::links::{Link, find_links};
use crate::state::{AizuState, Msg};
use crate::ui::composer::view_composer;
use crate::ui::sidebar::avatar_tile;

const QUICK_REACTIONS: [&str; 6] = ["👍", "❤️", "😂", "😮", "😢", "🔥"];

pub fn view_conversation_pane(state: &AizuState) -> Element<Msg> {
    let Some(convo) = state.active_conversation() else {
        return view_empty_stage();
    };

    let header = view_header(state, convo);
    let group_call_banner: Element<Msg> = if convo.kind == ConversationKind::Group
        && state.active_group_calls.contains_key(&convo.id)
        && state.active_call.as_ref().is_none_or(|c| c.conversation_id != convo.id)
    {
        container(
            row![
                icon(Icon::Users).size(14.0).role(Role::Success),
                text("Group call in progress").size(12.5).semibold(),
                spacer(),
                button("Join Audio")
                    .icon(Icon::Phone)
                    .on_press(Msg::StartAudioCall(convo.id.clone())),
                button("Join Video")
                    .primary()
                    .icon(Icon::Video)
                    .on_press(Msg::StartVideoCall(convo.id.clone())),
            ]
            .spacing(8.0),
        )
        .padding([6.0, 14.0])
        .fill(Tone::Chrome)
        .edges(Edge::Line, Sides::BOTTOM)
        .left_bar(Edge::Color(Color::rgb(0.24, 0.72, 0.45)), 3.0)
        .width(Fill)
        .into()
    } else {
        space(0.0)
    };
    let msg_req_banner: Element<Msg> = if convo.is_message_request {
        container(
            row![
                icon(Icon::Shield).size(14.0).role(Role::Warning),
                text("Message request — accept to share your profile and reply").size(12.5).width(Fill),
                button("Accept")
                    .primary()
                    .compact()
                    .on_press(Msg::RespondMessageRequest {
                        conversation_id: convo.id.clone(),
                        action: "accept".into(),
                    }),
                button("Delete")
                    .compact()
                    .on_press(Msg::RespondMessageRequest {
                        conversation_id: convo.id.clone(),
                        action: "delete".into(),
                    }),
                button("Block")
                    .destructive()
                    .compact()
                    .on_press(Msg::RespondMessageRequest {
                        conversation_id: convo.id.clone(),
                        action: "block".into(),
                    }),
            ]
            .spacing(8.0)
            .align(Align::Center),
        )
        .padding([8.0, 14.0])
        .fill(Tone::Chrome)
        .edges(Edge::Line, Sides::BOTTOM)
        .left_bar(Edge::Color(Color::rgb(0.88, 0.64, 0.20)), 3.0)
        .width(Fill)
        .into()
    } else {
        space(0.0)
    };
    let search_bar: Element<Msg> = if state.in_chat_search_open { view_in_chat_search(state) } else { space(0.0) };

    let timeline_stage = view_timeline_stage(state, convo);
    let composer = view_composer(state, convo);

    let pane = column![header, group_call_banner, msg_req_banner, search_bar, timeline_stage, composer]
        .width(Fill)
        .height(Fill);

    // Drag files anywhere onto the active conversation to attach them immediately!
    mouse_area(pane)
        .on_drop(|d: Dropped| {
            let paths: Vec<_> =
                d.urls.into_iter().filter_map(|u| u.strip_prefix("file://").map(percent_decode_path)).collect();
            Msg::DropFiles(paths)
        })
        .width(Fill)
        .height(Fill)
        .into()
}

fn percent_decode_path(raw: &str) -> std::path::PathBuf {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(s, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    std::path::PathBuf::from(String::from_utf8_lossy(&out).into_owned())
}

fn view_empty_stage() -> Element<Msg> {
    container(
        column![
            icon(Icon::MessageSquare).size(32.0).role(Role::Text3),
            text("Select a conversation").size(16.0).semibold().role(Role::Text2),
            row![
                text("Press").size(12.5).role(Role::Text3),
                keycap("❖K"),
                text("to jump to any chat, or").size(12.5).role(Role::Text3),
                keycap("⇧❖F"),
                text("to search all messages.").size(12.5).role(Role::Text3),
            ]
            .spacing(6.0),
        ]
        .spacing(10.0)
        .align(Align::Center),
    )
    .fill(Tone::Surface)
    .center()
    .width(Fill)
    .height(Fill)
    .into()
}

fn view_header(state: &AizuState, convo: &WireConversation) -> Element<Msg> {
    let subtitle = if !convo.typing_users.is_empty() {
        format!("{} typing…", convo.typing_users.join(", "))
    } else if convo.is_note_to_self {
        "Private notes synced to your Signal devices".to_owned()
    } else if convo.kind == ConversationKind::Group {
        let mut parts = vec![format!("{} members", convo.member_count)];
        if convo.expire_timer > 0 {
            parts.push(format!("Disappearing: {}", format_expire_timer(convo.expire_timer)));
        }
        if convo.is_muted {
            parts.push("Muted".to_owned());
        }
        parts.join(" · ")
    } else {
        let mut parts = Vec::new();
        if let Some(u) = &convo.username {
            parts.push(format!("@{u}"));
        } else if let Some(phone) = &convo.e164 {
            parts.push(phone.clone());
        }
        if convo.is_verified {
            parts.push("Verified".to_owned());
        }
        if convo.expire_timer > 0 {
            parts.push(format!("Disappearing: {}", format_expire_timer(convo.expire_timer)));
        }
        if convo.is_muted {
            parts.push("Muted".to_owned());
        }
        if parts.is_empty() { "End-to-end encrypted".to_owned() } else { parts.join(" · ") }
    };

    let sub_role = if !convo.typing_users.is_empty() {
        Role::Accent
    } else if convo.is_verified {
        Role::Success
    } else {
        Role::Text3
    };

    container(
        row![
            avatar_tile(state, convo, 32.0),
            column![
                row![
                    text(convo.title.clone()).size(14.5).semibold(),
                    if convo.is_verified {
                        Element::<Msg>::from(icon(Icon::ShieldCheck).size(13.0).role(Role::Success))
                    } else {
                        space(0.0)
                    },
                    if convo.is_pinned {
                        Element::<Msg>::from(icon(Icon::Pin).size(12.0).role(Role::Text3))
                    } else {
                        space(0.0)
                    },
                ]
                .spacing(6.0),
                text(subtitle).size(11.5).role(sub_role),
            ]
            .spacing(1.0)
            .width(Fill),
            if !convo.is_note_to_self {
                let is_group = convo.kind == ConversationKind::Group;
                Element::<Msg>::from(
                    row![
                        icon_button(Icon::Phone)
                            .toolbar()
                            .selected(state.active_call.as_ref().is_some_and(|c| c.conversation_id == convo.id && !c.is_video_call))
                            .tooltip(if is_group { "Start or join Signal group audio call" } else { "Start Signal audio call" })
                            .on_press(Msg::StartAudioCall(convo.id.clone())),
                        icon_button(Icon::Video)
                            .toolbar()
                            .selected(state.active_call.as_ref().is_some_and(|c| c.conversation_id == convo.id && c.is_video_call))
                            .tooltip(if is_group { "Start or join Signal group video call" } else { "Start Signal video call" })
                            .on_press(Msg::StartVideoCall(convo.id.clone())),
                    ]
                    .spacing(4.0),
                )
            } else {
                space(0.0)
            },
            icon_button(Icon::Search)
                .toolbar()
                .selected(state.in_chat_search_open)
                .tooltip("Search in conversation (❖F)")
                .on_press(Msg::InChatSearchToggle),
            icon_button(Icon::Info)
                .toolbar()
                .selected(state.inspector_open)
                .tooltip("Conversation details & media (❖I)")
                .on_press(Msg::ToggleInspector),
        ]
        .spacing(10.0),
    )
    .padding([8.0, 14.0])
    .fill(Tone::Chrome)
    .edges(Edge::BevelLo, Sides::BOTTOM)
    .width(Fill)
    .into()
}

fn view_in_chat_search(state: &AizuState) -> Element<Msg> {
    let mut rows: Vec<Element<Msg>> = vec![
        row![
            search_field(&state.in_chat_query)
                .placeholder("Search messages in this chat…")
                .on_change(Msg::InChatSearchChanged)
                .on_escape(Msg::InChatSearchToggle)
                .id("in-chat-search")
                .width(Fill),
            text(format!("{} matches", state.in_chat_results.len())).size(11.5).mono().role(Role::Text3),
            icon_button(Icon::X).compact().plain().on_press(Msg::InChatSearchToggle),
        ]
        .spacing(8.0)
        .into(),
    ];

    if !state.in_chat_results.is_empty() {
        let items: Vec<Element<Msg>> = state
            .in_chat_results
            .iter()
            .take(5)
            .map(|res| {
                let cid = res.message.conversation_id.clone();
                let mid = res.message.id.clone();
                mouse_area(
                    container(
                        row![
                            text(res.message.author_name.clone()).size(11.5).semibold().role(Role::Accent),
                            text(res.snippet.replace('\n', " ")).size(12.0).role(Role::Text2).width(Fill),
                            text(format_message_time(res.message.timestamp)).size(11.0).mono().role(Role::Text3),
                        ]
                        .spacing(8.0),
                    )
                    .padding([4.0, 8.0])
                    .fill(Tone::Sunk)
                    .border(Edge::Line)
                    .width(Fill),
                )
                .on_press(Msg::JumpToMessage { conversation_id: cid, message_id: mid })
                .into()
            })
            .collect();
        rows.push(column(items).spacing(3.0).into());
    }

    container(column(rows).spacing(6.0))
        .padding([8.0, 14.0])
        .fill(Tone::Chrome)
        .edges(Edge::Line, Sides::BOTTOM)
        .width(Fill)
        .into()
}

fn view_timeline_stage(state: &AizuState, convo: &WireConversation) -> Element<Msg> {
    let msgs = state.active_messages();
    let has_more = state.has_more_older.get(&convo.id).copied().unwrap_or(false);
    let is_group = convo.kind == ConversationKind::Group;

    let mut nodes: Vec<Element<Msg>> = Vec::with_capacity(msgs.len() + 8);

    if has_more {
        let older_el: Element<Msg> = if state.loading_older {
            row![progress_indeterminate().width(100.0), text("Loading earlier messages…").size(11.5).role(Role::Text3)]
                .spacing(8.0)
                .into()
        } else {
            button("Load earlier messages").compact().on_press(Msg::LoadOlderMessages).into()
        };
        nodes.push(container(older_el).padding([8.0, 0.0]).center().width(Fill).into());
    }

    if msgs.is_empty() {
        nodes.push(
            container(
                column![
                    icon(Icon::Lock).size(20.0).role(Role::Text3),
                    text("Messages are end-to-end encrypted with Signal Protocol.").size(12.5).role(Role::Text3),
                ]
                .spacing(6.0)
                .align(Align::Center),
            )
            .padding(32.0)
            .center()
            .width(Fill)
            .into(),
        );
    }

    let mut prev_day: Option<(i32, u32)> = None;
    let mut prev_author: Option<&str> = None;
    let mut prev_ts: u64 = 0;

    for msg in msgs {
        let dk = day_key(msg.timestamp);
        if prev_day != Some(dk) && msg.timestamp > 0 {
            nodes.push(view_date_divider(msg.timestamp));
            prev_day = Some(dk);
            prev_author = None;
        }

        if msg.is_system() {
            nodes.push(view_system_event(msg));
            prev_author = None;
            continue;
        }

        let same_sender_burst =
            prev_author == Some(msg.author_id.as_str()) && msg.timestamp.saturating_sub(prev_ts) <= 10 * 60 * 1000;
        let show_author = is_group && !msg.is_outgoing() && !same_sender_burst;

        nodes.push(view_message_row(state, msg, show_author, same_sender_burst));

        prev_author = Some(msg.author_id.as_str());
        prev_ts = msg.timestamp;
    }

    // Bottom breathing room above composer
    nodes.push(space(8.0));

    let timeline_scroll = scroll(column(nodes).spacing(2.0).padding([8.0, 16.0]).width(Fill))
        .key(format!("timeline-{}", convo.id))
        .id("timeline")
        .stick_to_bottom(true)
        .scroll_to_bottom(state.snap_bottom_token)
        .preserve_top_prepend(state.prepend_token)
        .on_edge_change(Msg::TimelineEdgesChanged)
        .width(Fill)
        .height(Fill);

    let mut layers: Vec<Element<Msg>> = vec![timeline_scroll.into()];
    if !state.scroll_edges.at_bottom && state.scroll_edges.overflow_y {
        let label = if state.unseen_while_scrolled_up > 0 {
            format!("{} new", state.unseen_while_scrolled_up)
        } else {
            "Latest".to_owned()
        };
        let jump_pill = container(button(label).icon(Icon::ArrowDown).primary().compact().on_press(Msg::JumpToBottom))
            .padding([0.0, 18.0, 14.0, 0.0]);
        layers.push(
            container(jump_pill)
                .align_x(Align::End)
                .align_y(Align::End)
                .width(Fill)
                .height(Fill)
                .into(),
        );
    }
    // Always keep `timeline_scroll` inside the same `stack` parent so flipping `at_bottom`
    // to show/hide the floating jump pill never changes its `NodeId` or resets `ScrollState`!
    stack(layers).width(Fill).height(Fill).into()
}

fn view_date_divider(ts_ms: u64) -> Element<Msg> {
    row![
        container(divider()).width(Fill),
        container(text(format_date_divider(ts_ms)).size(11.0).mono().role(Role::Text3))
            .padding([3.0, 10.0])
            .fill(Tone::Chrome)
            .border(Edge::Line),
        container(divider()).width(Fill),
    ]
    .spacing(10.0)
    .padding([10.0, 0.0, 6.0, 0.0])
    .width(Fill)
    .into()
}

fn view_system_event(msg: &WireMessage) -> Element<Msg> {
    container(
        container(
            row![icon(Icon::Shield).size(12.0).role(Role::Text3), text(msg.body.clone()).size(11.5).role(Role::Text3),]
                .spacing(6.0),
        )
        .padding([4.0, 10.0])
        .fill(Tone::Sunk)
        .border(Edge::Line),
    )
    .padding([4.0, 0.0])
    .center()
    .width(Fill)
    .into()
}

fn view_message_row(state: &AizuState, msg: &WireMessage, show_author: bool, grouped: bool) -> Element<Msg> {
    let outgoing = msg.is_outgoing();
    let highlighted = state.highlighted_message_id.as_deref() == Some(msg.id.as_str());

    let mut content: Vec<Element<Msg>> = Vec::new();

    if show_author {
        let color = signal_accent_color(&msg.author_color);
        content.push(text(msg.author_name.clone()).size(12.0).semibold().color(color).into());
    }

    // Quoted reply block with our new aizome-kit left_bar(Edge::Focus, 3.0)!
    if let Some(q) = &msg.quote {
        let quote_preview = if q.text.is_empty() && q.has_attachment {
            "Attachment".to_owned()
        } else if q.text.is_empty() {
            "Quoted message".to_owned()
        } else {
            q.text.clone()
        };
        let mut quote_lines: Vec<Element<Msg>> = vec![
            text(q.author_name.clone()).size(11.5).semibold().role(Role::Accent).into(),
            text(quote_preview).size(12.0).role(Role::Text2).wrap().max_lines(2).into(),
        ];
        if q.referenced_message_not_found {
            // Match Signal-Desktop `Quote.dom.tsx:492` (Round 23 M5): clearly warn readers when
            // the quoted original is missing from local history so sender-supplied excerpts are
            // never mistaken for locally verified history.
            quote_lines.push(
                row![
                    icon(Icon::Info).size(11.0).role(Role::Warning),
                    text("Original message not found").size(11.0).italic().role(Role::Text3),
                ]
                .spacing(4.0)
                .into(),
            );
        }
        content.push(
            container(column(quote_lines).spacing(2.0))
                .padding([5.0, 8.0, 5.0, 10.0])
                .fill(Tone::Sunk)
                .border(Edge::Line)
                .left_bar(Edge::Focus, 3.0)
                .width(Fill)
                .into(),
        );
    }

    // Attachments (images, voice notes, files) — strictly hidden for deleted or view-once messages.
    if !msg.is_deleted && !msg.is_view_once {
        for att in &msg.attachments {
            content.push(view_attachment_card(state, msg, att, highlighted));
        }
    }

    // Sticker indicator
    if msg.is_sticker {
        let label = msg.sticker_emoji.as_deref().unwrap_or("Sticker");
        content.push(text(format!("Sticker {label}")).size(22.0).into());
    }

    // Body text (or deleted/view-once tombstone)
    if msg.is_deleted {
        content.push(
            row![
                icon(Icon::Trash).size(12.0).role(Role::Text3),
                text("This message was deleted").size(12.5).italic().role(Role::Text3),
            ]
            .spacing(6.0)
            .into(),
        );
    } else if msg.is_view_once {
        content.push(
            row![
                icon(Icon::EyeOff).size(13.0).role(Role::Text2),
                text("View-once media (open on phone)").size(12.5).italic().role(Role::Text2),
            ]
            .spacing(6.0)
            .into(),
        );
    } else if !msg.body.is_empty() {
        content.push(view_rich_message_body(state, msg, highlighted));
    }

    // Link preview cards
    for lp in &msg.link_previews {
        let url = lp.url.clone();
        let title = lp.title.clone().unwrap_or_else(|| lp.url.clone());
        let mut lp_col: Vec<Element<Msg>> = vec![
            row![
                icon(Icon::ExternalLink).size(12.0).role(Role::Accent),
                text(title).size(12.5).semibold().width(Fill),
            ]
            .spacing(6.0)
            .into(),
        ];
        if let Some(desc) = &lp.description {
            lp_col.push(text(desc.clone()).size(11.5).role(Role::Text2).wrap().max_lines(2).into());
        }
        lp_col.push(text(lp.url.clone()).size(11.0).mono().role(Role::Text3).into());
        content.push(
            mouse_area(
                container(column(lp_col).spacing(2.0))
                    .padding([6.0, 8.0, 6.0, 10.0])
                    .fill(Tone::Sunk)
                    .border(Edge::Line)
                    .left_bar(Edge::Line2, 2.0)
                    .width(Fill),
            )
            .on_press(Msg::OpenExternalUrl(url))
            .into(),
        );
    }

    // Footer metadata: time, edited tag, expire timer, delivery/read receipt or retry error
    let mut footer: Vec<Element<Msg>> = Vec::new();
    if msg.is_edited {
        footer.push(text("edited").size(10.5).italic().role(Role::Text3).into());
    }
    if msg.expire_timer > 0 {
        footer.push(icon(Icon::Clock).size(10.5).role(Role::Text3).into());
    }
    footer.push(text(format_message_time(msg.timestamp)).size(10.5).mono().tabular().role(Role::Text3).into());

    if outgoing {
        match msg.status {
            Some(MessageStatus::Sending) => footer.push(icon(Icon::Clock).size(11.5).role(Role::Text3).into()),
            Some(MessageStatus::Sent) => footer.push(icon(Icon::Check).size(12.0).role(Role::Text3).into()),
            Some(MessageStatus::Delivered) => footer.push(icon(Icon::CheckCheck).size(12.0).role(Role::Text2).into()),
            Some(MessageStatus::Read | MessageStatus::Viewed) => {
                footer.push(icon(Icon::CheckCheck).size(12.0).role(Role::Accent).into())
            }
            Some(MessageStatus::Error) => {
                footer.push(icon(Icon::CircleX).size(12.0).role(Role::Danger).into());
                footer.push(button("Retry").compact().destructive().on_press(Msg::RetryMessage(msg.id.clone())).into());
            }
            None => {}
        }
    }

    if outgoing
        && msg.status == Some(MessageStatus::Error)
        && let Some(err_raw) = msg.error_text.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        let clean = err_raw
            .strip_prefix("Signal core error (CORE): ")
            .unwrap_or(err_raw);
        let bounded: String = if clean.chars().count() > 160 {
            let mut s: String = clean.chars().take(159).collect();
            s.push('…');
            s
        } else {
            clean.to_owned()
        };
        content.push(text(bounded).size(11.0).role(Role::Danger).into());
    }

    content.push(row(footer).spacing(5.0).into());

    // Bubble styling: crisp Aizome geometry (hugs short messages cleanly, caps at 520pt)
    let mut bubble = container(column(content).spacing(6.0))
        .padding([8.0, 12.0])
        .fill(if highlighted {
            Tone::Selection
        } else if outgoing {
            Tone::Raised
        } else {
            Tone::Chrome
        })
        .border(if highlighted { Edge::Focus } else { Edge::Line })
        .max_width(520.0)
        .min_width(110.0);

    if outgoing {
        bubble = bubble.bevel().left_bar(Edge::Focus, 2.0);
    }

    let mut stack_items: Vec<Element<Msg>> = vec![bubble.into()];

    // Grouped reaction pills right below the bubble
    if !msg.reactions.is_empty() {
        let mut grouped_rx: BTreeMap<&str, (usize, bool)> = BTreeMap::new();
        for r in &msg.reactions {
            let entry = grouped_rx.entry(r.emoji.as_str()).or_insert((0, false));
            entry.0 += 1;
            if r.is_me {
                entry.1 = true;
            }
        }
        let mut pills: Vec<Element<Msg>> = Vec::new();
        for (emoji, (count, is_me)) in grouped_rx {
            let label = if count > 1 { format!("{emoji} {count}") } else { emoji.to_owned() };
            let mid = msg.id.clone();
            let emo = emoji.to_owned();
            pills.push(
                mouse_area(
                    container(text(label).size(11.5).mono().role(if is_me { Role::OnSelection } else { Role::Text }))
                        .padding([2.0, 7.0])
                        .fill(if is_me { Tone::Selection } else { Tone::Chrome })
                        .border(if is_me { Edge::Focus } else { Edge::Line }),
                )
                .on_press(Msg::ToggleReaction { message_id: mid, emoji: emo, remove: is_me })
                .into(),
            );
        }
        pills.push(
            icon_button(Icon::Smile)
                .compact()
                .plain()
                .tooltip("Add reaction")
                .on_press(Msg::OpenReactionPicker(msg.id.clone()))
                .into(),
        );
        stack_items.push(row(pills).spacing(4.0).padding([2.0, 0.0, 0.0, 0.0]).into());
    }

    let aligned = column(stack_items).align(if outgoing { Align::End } else { Align::Start });
    let top_pad = if grouped { 1.0 } else { 8.0 };

    let row_el: Element<Msg> = if outgoing {
        row![spacer(), aligned].padding([top_pad, 0.0, 1.0, 48.0]).width(Fill).into()
    } else {
        row![aligned, spacer()].padding([top_pad, 48.0, 1.0, 0.0]).width(Fill).into()
    };

    let is_note_to_self = state
        .active_conversation()
        .is_some_and(|c| c.is_note_to_self);
    let revealed = state.revealed_spoilers.contains(&msg.id);
    context_menu(row_el, build_message_context_menu(msg, is_note_to_self, revealed))
        .key(format!("msg-{}", msg.id))
        .id(format!("msg-{}", msg.id))
        .into()
}

fn view_attachment_card(
    state: &AizuState,
    msg: &WireMessage,
    att: &WireAttachment,
    highlighted: bool,
) -> Element<Msg> {
    let media_key = format!("att:{}:{}", msg.id, att.index);

    if att.is_image() {
        let preview: Element<Msg> = if let Some(img) = state.media_cache.get(&media_key) {
            let (w, h) = img.pixel_size();
            let (dw, dh) = fit_dimensions(w as f64, h as f64, 420.0, 260.0);
            image(img.clone()).fit(Fit::Contain).width(dw).height(dh).into()
        } else {
            let placeholder = if state.media_cache.is_in_flight(&media_key) {
                "Downloading image…"
            } else if state.media_cache.is_failed(&media_key) {
                "Image unavailable (click to retry)"
            } else if att.pending {
                "Downloading image…"
            } else {
                att.file_name.as_deref().unwrap_or("Photo")
            };
            container(
                row![
                    icon(Icon::Image).size(16.0).role(Role::Text2),
                    text(placeholder)
                    .size(12.0)
                    .role(Role::Text2),
                ]
                .spacing(6.0),
            )
            .padding([16.0, 20.0])
            .fill(Tone::Sunk)
            .border(Edge::Line)
            .into()
        };

        let mut col_items = vec![
            mouse_area(container(preview).border(Edge::Line).clip())
                .on_press(Msg::OpenAttachment { message_id: msg.id.clone(), attachment_index: att.index })
                .into(),
        ];
        if let Some(cap) = &att.caption
            && !cap.is_empty()
        {
            col_items.push(view_linkified_caption(cap, highlighted));
        }
        return column(col_items).spacing(4.0).into();
    }

    if att.is_audio() {
        let active_play = state
            .voice_playback
            .as_ref()
            .filter(|vp| vp.message_id == msg.id && vp.attachment_index == att.index);
        let is_playing = active_play.is_some_and(|vp| vp.playing);
        let pos_ms = active_play.map(|vp| vp.position_ms).unwrap_or(0);
        let total_ms = active_play
            .map(|vp| vp.duration_ms)
            .filter(|&d| d > 0)
            .or(att.duration_ms)
            .unwrap_or(0);
        let dur_label = if total_ms > 0 {
            if active_play.is_some() {
                format!("{} / {}", format_duration_ms(pos_ms), format_duration_ms(total_ms))
            } else {
                format_duration_ms(total_ms)
            }
        } else {
            "Audio".to_owned()
        };
        let frac = if total_ms > 0 { (pos_ms as f64 / total_ms as f64).clamp(0.0, 1.0) } else { 0.0 };
        let bar_w = (120.0 * frac).max(if active_play.is_some() { 4.0 } else { 0.0 });
        return container(
            row![
                icon_button(if is_playing { Icon::Pause } else { Icon::Play })
                    .compact()
                    .tooltip(if is_playing { "Pause voice message" } else { "Play voice message" })
                    .on_press(Msg::ToggleVoicePlayback {
                        message_id: msg.id.clone(),
                        attachment_index: att.index,
                    }),
                column![
                    text(if att.is_voice_note {
                        "Voice message"
                    } else {
                        att.file_name.as_deref().unwrap_or("Audio")
                    })
                    .size(12.5)
                    .semibold(),
                    container(
                        container(space(bar_w))
                            .width(bar_w)
                            .height(4.0)
                            .fill(Tone::Selection)
                    )
                    .width(120.0)
                    .height(4.0)
                    .fill(Tone::Chrome),
                    text(format!("{dur_label} · {}", format_bytes(att.size)))
                        .size(10.5)
                        .mono()
                        .tabular()
                        .role(Role::Text3),
                ]
                .spacing(3.0)
                .width(Fill),
                icon_button(Icon::ExternalLink)
                    .compact()
                    .plain()
                    .tooltip("Open in external player")
                    .on_press(Msg::OpenAttachment {
                        message_id: msg.id.clone(),
                        attachment_index: att.index,
                    }),
            ]
            .spacing(8.0)
            .align(Align::Center),
        )
        .padding([8.0, 10.0])
        .fill(Tone::Sunk)
        .border(Edge::Line)
        .min_width(230.0)
        .into();
    }

    let name = att.file_name.clone().unwrap_or_else(|| att.content_type.clone());
    let file_icon = if att.is_video() { Icon::FilePlay } else { Icon::FileText };
    mouse_area(
        container(
            row![
                icon(file_icon).size(18.0).role(Role::Accent),
                column![
                    text(name.clone()).size(12.5).semibold(),
                    text(format!("{} · {}", format_bytes(att.size), att.content_type))
                        .size(11.0)
                        .mono()
                        .role(Role::Text3),
                ]
                .spacing(1.0)
                .width(Fill),
                icon_button(Icon::Download).compact().plain().tooltip("Save attachment…").on_press(
                    Msg::SaveAttachment {
                        message_id: msg.id.clone(),
                        attachment_index: att.index,
                        suggested_name: name,
                    }
                ),
            ]
            .spacing(10.0),
        )
        .padding([8.0, 10.0])
        .fill(Tone::Sunk)
        .border(Edge::Line)
        .min_width(240.0),
    )
    .on_press(Msg::OpenAttachment { message_id: msg.id.clone(), attachment_index: att.index })
    .into()
}

fn fit_dimensions(w: f64, h: f64, max_w: f64, max_h: f64) -> (f64, f64) {
    if w <= 0.0 || h <= 0.0 {
        return (240.0, 160.0);
    }
    let scale = (max_w / w).min(max_h / h).min(1.0);
    ((w * scale).round().max(80.0), (h * scale).round().max(60.0))
}

fn view_linkified_caption(caption: &str, highlighted: bool) -> Element<Msg> {
    let links = find_links(caption);
    if links.is_empty() {
        return text(caption.to_owned()).size(12.0).role(Role::Text2).wrap().into();
    }
    let mut spans = Vec::with_capacity(links.len() * 2 + 1);
    let mut pos = 0usize;
    for link in links {
        if link.range.start > pos {
            spans.push(Span::new(&caption[pos..link.range.start]));
        }
        let mut sp = Span::new(&caption[link.range.clone()]).link(link.url.as_str());
        if highlighted {
            sp = sp.role(Role::OnSelection);
        }
        spans.push(sp);
        pos = link.range.end;
    }
    if pos < caption.len() {
        spans.push(Span::new(&caption[pos..]));
    }
    rich_text(spans)
        .font(FontSpec::ui(12.0))
        .role(Role::Text2)
        .wrap()
        .width(Shrink)
        .on_link(Msg::OpenExternalUrl)
        .into()
}

/// The links of a message's text. A body still being fetched may stop in the middle of an
/// address, so a link that runs up to its end isn't one yet.
fn message_links(msg: &WireMessage) -> Vec<Link> {
    let mut links = find_links(&msg.body);
    if msg.body_incomplete {
        links.retain(|l| l.range.end < msg.body.len());
    }
    links
}

/// Resolve UTF-16 `BodyRange`s on `msg.body` into valid UTF-8 byte ranges.
fn map_body_ranges_to_bytes(msg: &WireMessage) -> Vec<(usize, usize, &aizu_protocol::WireBodyRange)> {
    if msg.body_ranges.is_empty() {
        return Vec::new();
    }
    let mut u16_to_byte: Vec<(u32, usize)> = Vec::new();
    let mut u16_off = 0u32;
    for (byte_idx, ch) in msg.body.char_indices() {
        u16_to_byte.push((u16_off, byte_idx));
        u16_off += ch.len_utf16() as u32;
    }
    u16_to_byte.push((u16_off, msg.body.len()));

    let resolve_byte = |target_u16: u32| -> usize {
        match u16_to_byte.binary_search_by_key(&target_u16, |(u, _)| *u) {
            Ok(i) => u16_to_byte[i].1,
            Err(i) => u16_to_byte.get(i.min(u16_to_byte.len() - 1)).map_or(msg.body.len(), |(_, b)| *b),
        }
    };

    let mut mapped_ranges = Vec::with_capacity(msg.body_ranges.len());
    for r in &msg.body_ranges {
        let s = resolve_byte(r.start);
        let e = resolve_byte(r.start.saturating_add(r.length));
        if s < e && e <= msg.body.len() {
            mapped_ranges.push((s, e, r));
        }
    }
    mapped_ranges
}

/// Drop links overlapping mentions or unrevealed spoilers so hidden text is never leaked.
fn retain_visible_links(
    links: &mut Vec<Link>,
    mapped_ranges: &[(usize, usize, &aizu_protocol::WireBodyRange)],
    revealed: bool,
) {
    links.retain(|l| {
        !mapped_ranges.iter().any(|&(s, e, r)| {
            let covers = r.kind == BodyRangeKind::Mention || (r.kind == BodyRangeKind::Spoiler && !revealed);
            covers && s < l.range.end && l.range.start < e
        })
    });
}

/// Collect unique visible URLs from a message's body, attachment captions, and link previews
/// (strictly omitting links inside deleted/view-once tombstones, unrevealed spoilers, or
/// incomplete trailing bodies).
fn collect_visible_message_urls(msg: &WireMessage, revealed: bool) -> Vec<String> {
    if msg.is_deleted || msg.is_view_once {
        return Vec::new();
    }
    let mut urls = Vec::new();
    let mut push_unique = |url: String| {
        if !urls.iter().any(|u| u == &url) {
            urls.push(url);
        }
    };
    if !msg.body.is_empty() {
        let mut links = message_links(msg);
        if !links.is_empty() {
            let mapped = map_body_ranges_to_bytes(msg);
            retain_visible_links(&mut links, &mapped, revealed);
            for link in links {
                push_unique(link.url);
            }
        }
    }
    for att in &msg.attachments {
        if let Some(cap) = &att.caption {
            for link in find_links(cap) {
                push_unique(link.url);
            }
        }
    }
    for lp in &msg.link_previews {
        let trimmed = lp.url.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            push_unique(trimmed.to_owned());
        }
    }
    urls
}

/// Compute rendered text spans for a message with Signal `BodyRange` formatting, mentions and links.
fn build_rich_message_spans(
    msg: &WireMessage,
    mut links: Vec<Link>,
    revealed: bool,
    highlighted: bool,
) -> Vec<(String, Span)> {
    let mapped_ranges = map_body_ranges_to_bytes(msg);

    // Collect sorted split boundaries.
    let mut cuts: Vec<usize> = vec![0, msg.body.len()];
    for &(s, e, _) in &mapped_ranges {
        cuts.push(s);
        cuts.push(e);
    }
    // A link shows all of where it leads: not one with a part masked, which opening it would give
    // away, or with a part shown as someone's name.
    retain_visible_links(&mut links, &mapped_ranges, revealed);
    cuts.extend(links.iter().flat_map(|l| [l.range.start, l.range.end]));
    cuts.sort_unstable();
    cuts.dedup();

    let mut links = links.iter().peekable();
    let mut spans: Vec<(String, Span)> = Vec::new();
    for win in cuts.windows(2) {
        let (s, e) = (win[0], win[1]);
        if s >= e {
            continue;
        }
        while links.next_if(|l| l.range.end <= s).is_some() {}
        let slice = &msg.body[s..e];
        let mut is_bold = false;
        let mut is_italic = false;
        let mut is_strike = false;
        let mut is_mono = false;
        let mut is_spoiler = false;
        let mut mention_display: Option<&str> = None;

        for &(rs, re, r) in &mapped_ranges {
            if rs <= s && e <= re {
                match r.kind {
                    BodyRangeKind::Bold => is_bold = true,
                    BodyRangeKind::Italic => is_italic = true,
                    BodyRangeKind::Strikethrough => is_strike = true,
                    BodyRangeKind::Monospace => is_mono = true,
                    BodyRangeKind::Spoiler => is_spoiler = true,
                    BodyRangeKind::Mention => {
                        mention_display = r.mention_name.as_deref().or(r.mention_aci.as_deref());
                    }
                }
            }
        }

        if is_spoiler && !revealed {
            let mask: String = if mention_display.is_some() {
                "██████".to_owned()
            } else {
                slice
                    .chars()
                    .map(|c| if c.is_whitespace() { c } else { '█' })
                    .collect()
            };
            let mut sp = Span::new(mask.clone())
                .role(Role::Text3)
                .background(Color::rgba(0.45, 0.48, 0.56, 0.35));
            if is_bold {
                sp = sp.bold();
            }
            if is_italic {
                sp = sp.italic();
            }
            if is_strike {
                sp = sp.strikethrough();
            }
            if is_mono {
                sp = sp.mono();
            }
            spans.push((mask, sp));
            continue;
        }

        if let Some(name) = mention_display {
            let label = format!("@{name}");
            let sp = Span::new(label.clone())
                .bold()
                .role(Role::Accent)
                .background(Color::rgba(0.24, 0.48, 0.92, 0.16));
            spans.push((label, sp));
            continue;
        }

        let mut sp = Span::new(slice);
        if is_bold {
            sp = sp.bold();
        }
        if is_italic {
            sp = sp.italic();
        }
        if is_strike {
            sp = sp.strikethrough();
        }
        if is_mono {
            sp = sp.mono().background(Color::rgba(0.5, 0.5, 0.55, 0.14));
        }
        if let Some(link) = links.peek().filter(|l| l.range.start <= s) {
            sp = sp.link(link.url.as_str());
            if highlighted {
                sp = sp.role(Role::OnSelection);
            }
        }
        spans.push((slice.to_owned(), sp));
    }
    spans
}

/// Render message body with Signal `BodyRange` rich formatting (Bold, Italic, Strikethrough,
/// Monospace, clickable Spoiler reveal), `@Name` mention resolution using UTF-16 offsets, and
/// links that open in the browser.
fn view_rich_message_body(state: &AizuState, msg: &WireMessage, highlighted: bool) -> Element<Msg> {
    let links = message_links(msg);
    if msg.body_ranges.is_empty() && links.is_empty() {
        return text(msg.body.clone()).size(13.5).wrap().width(Shrink).selectable().into();
    }

    let revealed = state.revealed_spoilers.contains(&msg.id);
    let has_spoiler = msg.body_ranges.iter().any(|r| r.kind == BodyRangeKind::Spoiler);
    let spans: Vec<Span> =
        build_rich_message_spans(msg, links, revealed, highlighted).into_iter().map(|(_, s)| s).collect();

    let rt = rich_text(spans).font(FontSpec::ui(13.5)).wrap().width(Shrink).on_link(Msg::OpenExternalUrl);
    if has_spoiler && !revealed {
        mouse_area(rt).on_press(Msg::RevealSpoiler(msg.id.clone())).into()
    } else {
        rt.into()
    }
}

fn build_message_context_menu(msg: &WireMessage, is_note_to_self: bool, revealed: bool) -> Menu<Msg> {
    const SEND_EDIT_DELETE_MAX_AGE_MS: u64 = 24 * 3600 * 1000;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let within_24h = msg.timestamp > 0 && now_ms.saturating_sub(msg.timestamp) <= SEND_EDIT_DELETE_MAX_AGE_MS;

    let mut items = Vec::new();
    let quick: Vec<MenuItem<Msg>> = QUICK_REACTIONS
        .iter()
        .map(|&e| {
            let already = msg.reactions.iter().any(|r| r.is_me && r.emoji == e);
            MenuItem::new(
                if already { format!("Remove {e}") } else { format!("React {e}") },
                Msg::ToggleReaction { message_id: msg.id.clone(), emoji: e.to_owned(), remove: already },
            )
        })
        .collect();
    items.push(MenuItem::submenu(Menu::new("Quick React").items(quick)));
    items.push(MenuItem::new("More Reactions…", Msg::OpenReactionPicker(msg.id.clone())));
    items.push(MenuItem::separator());
    items.push(MenuItem::new("Reply", Msg::StartReply(msg.id.clone())));
    if !msg.is_deleted && !msg.is_view_once {
        items.push(MenuItem::new("Forward…", Msg::OpenForwardMessage(msg.id.clone())));
    }
    if !msg.body.is_empty() {
        items.push(MenuItem::new("Copy Text", Msg::CopyMessageText(msg.body.clone())));
    }
    let visible_urls = collect_visible_message_urls(msg, revealed);
    if visible_urls.len() == 1 {
        let url = visible_urls[0].clone();
        items.push(MenuItem::new("Open Link", Msg::OpenExternalUrl(url.clone())));
        items.push(MenuItem::new("Copy Link", Msg::CopyLink(url)));
    } else if visible_urls.len() > 1 {
        let max_len = NonZeroUsize::new(48).unwrap();
        let open_items: Vec<MenuItem<Msg>> = visible_urls
            .iter()
            .take(12)
            .map(|u| MenuItem::new(aizome_kit::text::clip(u, max_len).into_owned(), Msg::OpenExternalUrl(u.clone())))
            .collect();
        let copy_items: Vec<MenuItem<Msg>> = visible_urls
            .iter()
            .take(12)
            .map(|u| MenuItem::new(aizome_kit::text::clip(u, max_len).into_owned(), Msg::CopyLink(u.clone())))
            .collect();
        items.push(MenuItem::submenu(Menu::new("Open Link").items(open_items)));
        items.push(MenuItem::submenu(Menu::new("Copy Link").items(copy_items)));
    }
    if msg.is_outgoing()
        && !msg.is_deleted
        && !msg.is_view_once
        && !msg.body.is_empty()
        && !msg.body_incomplete
        && !matches!(msg.status, Some(MessageStatus::Error | MessageStatus::Sending))
        && msg.error_text.is_none()
        && (is_note_to_self || within_24h)
    {
        items.push(MenuItem::new("Edit Message", Msg::StartEdit(msg.id.clone())));
    }
    if msg.status == Some(MessageStatus::Error) {
        items.push(MenuItem::new("Retry Send", Msg::RetryMessage(msg.id.clone())));
    }
    if !msg.is_deleted
        && !msg.is_view_once
        && let Some(att) = msg.attachments.first()
    {
        let name = att.file_name.clone().unwrap_or_else(|| "attachment".to_owned());
        items.push(MenuItem::new(
            "Save Attachment…",
            Msg::SaveAttachment { message_id: msg.id.clone(), attachment_index: att.index, suggested_name: name },
        ));
    }
    items.push(MenuItem::separator());
    items.push(MenuItem::new(
        "Delete Message…",
        Msg::RequestDeleteMessage {
            message_id: msg.id.clone(),
            can_delete_for_everyone: msg.is_outgoing()
                && !msg.is_deleted
                && !is_note_to_self
                && within_24h
                && !matches!(msg.status, Some(MessageStatus::Sending)),
        },
    ));
    Menu::new("Message").items(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aizu_protocol::{MessageKind, WireBodyRange};

    fn message(body: &str, body_ranges: Vec<WireBodyRange>) -> WireMessage {
        WireMessage {
            id: "m1".into(),
            conversation_id: "c1".into(),
            timestamp: 1,
            received_at: 1,
            server_timestamp: None,
            kind: MessageKind::Incoming,
            author_id: "a1".into(),
            author_name: "Bob".into(),
            author_color: "blue".into(),
            body: body.into(),
            body_incomplete: false,
            body_ranges,
            is_edited: false,
            edit_timestamp: None,
            is_deleted: false,
            is_view_once: false,
            expire_timer: 0,
            expiration_start_timestamp: None,
            status: None,
            error_text: None,
            quote: None,
            reactions: vec![],
            attachments: vec![],
            link_previews: vec![],
            sticker_emoji: None,
            is_sticker: false,
            has_story_reply: false,
        }
    }

    fn range(start: u32, length: u32, kind: BodyRangeKind) -> WireBodyRange {
        WireBodyRange { start, length, kind, mention_aci: None, mention_name: None }
    }

    /// The runs a message shows, each with what it opens.
    fn runs(msg: &WireMessage, revealed: bool) -> Vec<(String, Option<String>)> {
        build_rich_message_spans(msg, message_links(msg), revealed, false)
            .into_iter()
            .map(|(text, span)| (text, span.link.map(|l| l.to_string())))
            .collect()
    }

    #[test]
    fn spoiler_covering_mention_masks_until_revealed() {
        let mention = WireBodyRange {
            mention_aci: Some("11111111-1111-4111-8111-111111111111".into()),
            mention_name: Some("SecretPerson".into()),
            ..range(0, 1, BodyRangeKind::Mention)
        };
        let msg = message("\u{FFFC}", vec![mention, range(0, 1, BodyRangeKind::Spoiler)]);
        assert_eq!(runs(&msg, false), [("██████".to_owned(), None)]);
        assert_eq!(runs(&msg, true), [("@SecretPerson".to_owned(), None)]);
    }

    #[test]
    fn links_keep_the_formatting_they_cross() {
        // Bold from inside the address to the end of the text.
        let msg = message("🔥 see https://signal.org/a now", vec![range(22, 9, BodyRangeKind::Bold)]);
        let url = Some("https://signal.org/a".to_owned());
        assert_eq!(
            runs(&msg, true),
            [
                ("🔥 see ".to_owned(), None),
                ("https://signal.".to_owned(), url.clone()),
                ("org/a".to_owned(), url),
                (" now".to_owned(), None),
            ]
        );
    }

    #[test]
    fn a_link_never_gives_away_a_spoiler() {
        let body = "https://signal.org/secret and https://signal.org/a";
        for spoiler in [range(0, 25, BodyRangeKind::Spoiler), range(19, 6, BodyRangeKind::Spoiler)] {
            let msg = message(body, vec![spoiler]);
            let opens = |revealed| runs(&msg, revealed).into_iter().filter_map(|(_, url)| url).collect::<Vec<_>>();
            assert_eq!(opens(false), ["https://signal.org/a"]);
            assert!(opens(true).contains(&"https://signal.org/secret".to_owned()));
        }
    }

    #[test]
    fn a_name_shown_over_an_address_leaves_no_link() {
        let mention = WireBodyRange { mention_name: Some("Bob".into()), ..range(8, 12, BodyRangeKind::Mention) };
        let msg = message("https://evil.example/signal.org", vec![mention]);
        assert!(runs(&msg, true).iter().all(|(_, url)| url.is_none()));
    }

    #[test]
    fn an_address_cut_short_is_not_a_link_yet() {
        let mut msg = message("https://signal.org/a then https://signal.org/lo", vec![]);
        msg.body_incomplete = true;
        assert_eq!(message_links(&msg).iter().map(|l| l.url.as_str()).collect::<Vec<_>>(), ["https://signal.org/a"]);
        assert_eq!(collect_visible_message_urls(&msg, false), ["https://signal.org/a"]);
        msg.body_incomplete = false;
        assert_eq!(message_links(&msg).len(), 2);
    }

    #[test]
    fn highlighted_links_use_on_selection_and_visible_urls_hide_spoilers() {
        let body = "Check https://sekka.computer/ and https://secret.example/";
        let secret_start = body.find("https://secret").unwrap() as u32;
        let secret_len = "https://secret.example/".len() as u32;
        let msg = message(body, vec![range(secret_start, secret_len, BodyRangeKind::Spoiler)]);

        assert_eq!(collect_visible_message_urls(&msg, false), ["https://sekka.computer/"]);
        assert_eq!(
            collect_visible_message_urls(&msg, true),
            ["https://sekka.computer/", "https://secret.example/"]
        );

        let highlighted = build_rich_message_spans(&msg, message_links(&msg), false, true);
        assert!(highlighted
            .iter()
            .filter(|(_, sp)| sp.link.is_some())
            .all(|(_, sp)| sp.underline && sp.role == Some(Role::OnSelection)));
    }
}
