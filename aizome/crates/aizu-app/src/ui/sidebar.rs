//! Left conversation list sidebar: connection status header, smart search,
//! filter strip (All / Unread / Groups / Archived), and high-density virtualized
//! conversation rows with avatars, drafts, typing indicators, and context menus.

use aizome_kit::{column, prelude::*, row};
use aizu_protocol::{ConversationKind, WireConversation};

use crate::format::{format_sidebar_time, signal_accent_color};
use crate::state::{AizuState, ChatFilter, Msg, SettingsTab};

pub fn avatar_cache_key(convo: &WireConversation) -> Option<String> {
    let path = convo.avatar_path.as_deref().filter(|p| !p.is_empty())?;
    let key_part = convo.avatar_key.as_deref().unwrap_or("");
    let size_part = convo.avatar_size.unwrap_or(0);
    let ver_part = convo.avatar_version.unwrap_or(0);
    Some(format!("avatar:{}:{path}:{key_part}:{size_part}:{ver_part}", convo.id))
}

pub fn avatar_tile(state: &AizuState, convo: &WireConversation, size_pt: f64) -> Element<Msg> {
    if let Some(key) = avatar_cache_key(convo)
        && let Some(img) = state.media_cache.get(&key)
    {
        return container(image(img.clone()).fit(Fit::Cover).width(size_pt).height(size_pt))
            .border(Edge::Line)
            .clip()
            .width(size_pt)
            .height(size_pt)
            .into();
    }

    let bg = signal_accent_color(&convo.color);
    let label: Element<Msg> = if convo.is_note_to_self {
        icon(Icon::NotepadText).size((size_pt * 0.48).round()).role(Role::Text).into()
    } else if convo.kind == ConversationKind::Group && convo.initials().len() == 1 {
        icon(Icon::Users).size((size_pt * 0.48).round()).role(Role::Text).into()
    } else {
        text(convo.initials()).size((size_pt * 0.38).round()).semibold().color(Color::rgb(0.97, 0.98, 1.0)).into()
    };

    container(label).fill(Tone::Color(bg)).border(Edge::Line).center().width(size_pt).height(size_pt).into()
}

pub fn view_sidebar(state: &AizuState) -> Element<Msg> {
    let total_unread = state.total_unread();
    let conn_label = if state.options.demo { "Demo" } else { state.socket_status.display_label() };
    let conn_role = if state.options.demo || state.socket_status.is_connected() {
        Role::Success
    } else if conn_label.contains("Connect") || conn_label.contains("Sync") {
        Role::Warning
    } else {
        Role::Danger
    };

    let header = container(
        row![
            column![
                row![
                    text("Aizu").size(15.0).semibold(),
                    if total_unread > 0 {
                        Element::<Msg>::from(badge(total_unread.to_string()).role(Role::Accent))
                    } else {
                        space(0.0)
                    },
                ]
                .spacing(6.0),
                row![
                    container(space(6.0)).width(6.0).height(6.0).fill(if conn_role == Role::Success {
                        Tone::Color(Color::rgb(0.24, 0.72, 0.44))
                    } else if conn_role == Role::Warning {
                        Tone::Color(Color::rgb(0.88, 0.64, 0.20))
                    } else {
                        Tone::Color(Color::rgb(0.84, 0.30, 0.34))
                    }),
                    text(conn_label).size(11.0).role(conn_role).mono(),
                ]
                .spacing(5.0),
            ]
            .spacing(1.0),
            spacer(),
            icon_button(Icon::SquarePen).toolbar().tooltip("New chat or group (❖N)").on_press(Msg::OpenNewChat),
            icon_button(Icon::Search).toolbar().tooltip("Search all messages (⇧❖F)").on_press(Msg::OpenGlobalSearch),
            icon_button(Icon::Keyboard).toolbar().tooltip("Quick switcher (❖K)").on_press(Msg::OpenQuickSwitcher),
            icon_button(Icon::Settings)
                .toolbar()
                .tooltip("Settings & Keyring (❖,)")
                .on_press(Msg::OpenSettings(SettingsTab::Keyring)),
        ]
        .spacing(4.0),
    )
    .padding([8.0, 10.0])
    .fill(Tone::Chrome)
    .edges(Edge::BevelLo, Sides::BOTTOM)
    .width(Fill);

    let search_box = container(
        search_field(&state.sidebar_query)
            .placeholder("Filter chats… (❖K)")
            .on_change(Msg::SidebarQueryChanged)
            .id("sidebar-search")
            .width(Fill),
    )
    .padding([8.0, 8.0, 4.0, 8.0])
    .width(Fill);

    let unread_label = if total_unread > 0 { format!("Unread ({total_unread})") } else { "Unread".to_owned() };
    let filters = container(
        segmented(["All", unread_label.as_str(), "Groups", "Archived"], state.filter.index())
            .on_select(|i| Msg::SetFilter(ChatFilter::from_index(i)))
            .width(Fill),
    )
    .padding([4.0, 8.0, 8.0, 8.0])
    .width(Fill);

    let visible = state.visible_conversations();
    let list_area: Element<Msg> = if visible.is_empty() {
        container(
            column![
                icon(Icon::MessageSquare).size(22.0).role(Role::Text3),
                text(if !state.sidebar_query.trim().is_empty() {
                    "No chats match your filter"
                } else {
                    match state.filter {
                        ChatFilter::All => "No conversations yet",
                        ChatFilter::Unread => "All caught up",
                        ChatFilter::Groups => "No group chats",
                        ChatFilter::Archived => "No archived chats",
                    }
                })
                .size(12.5)
                .role(Role::Text3),
            ]
            .spacing(8.0)
            .align(Align::Center),
        )
        .center()
        .width(Fill)
        .height(Fill)
        .into()
    } else {
        let rows: Vec<Element<Msg>> = visible.into_iter().map(|c| view_conversation_row(state, c)).collect();
        scroll(column(rows).spacing(1.0).padding([2.0, 4.0])).width(Fill).height(Fill).into()
    };

    container(column![header, search_box, filters, divider(), list_area].width(Fill).height(Fill))
        .fill(Tone::Sunk)
        .edges(Edge::Line, Sides::RIGHT)
        .width(Fill)
        .height(Fill)
        .into()
}

fn view_conversation_row(state: &AizuState, convo: &WireConversation) -> Element<Msg> {
    let selected = state.active_conversation_id.as_deref() == Some(convo.id.as_str());
    let unread = convo.has_unread();
    let time_str = format_sidebar_time(convo.sort_timestamp());

    let local_draft = state.drafts.get(&convo.id).and_then(|d| {
        if !d.text.trim().is_empty() {
            Some(d.text.as_str())
        } else if !d.attachments.is_empty() {
            Some("[Attachment]")
        } else {
            None
        }
    });
    let draft_text = local_draft.or(convo.draft.as_deref().filter(|d| !d.trim().is_empty()));

    let preview_line: Element<Msg> = if !convo.typing_users.is_empty() {
        text(format!("{} typing…", convo.typing_users.join(", ")))
            .size(12.0)
            .italic()
            .role(if selected { Role::OnSelection } else { Role::Accent })
            .into()
    } else if let Some(draft) = draft_text {
        rich_text([
            Span::new("Draft: ").role(if selected { Role::OnSelection } else { Role::Warning }).weight(600.0),
            Span::new(draft.replace('\n', " ")).role(if selected { Role::OnSelection } else { Role::Text2 }),
        ])
        .font(FontSpec::ui(12.0))
        .into()
    } else {
        let raw = convo.last_message.as_deref().unwrap_or("").replace('\n', " ");
        let prefix = if convo.kind == ConversationKind::Group {
            convo.last_message_author.as_deref().map(|a| format!("{a}: ")).unwrap_or_default()
        } else {
            String::new()
        };
        let status_prefix = match convo.last_message_status.as_deref() {
            Some("read") | Some("viewed") => "✓✓ ",
            Some("delivered") => "✓✓ ",
            Some("sent") => "✓ ",
            Some("sending") => "… ",
            _ => "",
        };
        let combined = format!("{status_prefix}{prefix}{raw}");
        text(if combined.is_empty() { "No messages yet".to_owned() } else { combined })
            .size(12.0)
            .role(if selected {
                Role::OnSelection
            } else if unread {
                Role::Text
            } else {
                Role::Text3
            })
            .into()
    };

    let mut meta_icons: Vec<Element<Msg>> = Vec::new();
    if convo.is_pinned {
        meta_icons.push(icon(Icon::Pin).size(11.0).role(if selected { Role::OnSelection } else { Role::Text3 }).into());
    }
    if convo.is_muted {
        meta_icons
            .push(icon(Icon::BellOff).size(11.0).role(if selected { Role::OnSelection } else { Role::Text3 }).into());
    }
    if convo.is_verified {
        meta_icons.push(
            icon(Icon::ShieldCheck).size(11.0).role(if selected { Role::OnSelection } else { Role::Success }).into(),
        );
    }
    if convo.unread_count > 0 {
        meta_icons.push(
            badge(convo.unread_count.to_string()).role(if selected { Role::Warning } else { Role::Accent }).into(),
        );
    } else if convo.marked_unread {
        meta_icons.push(badge("•").role(if selected { Role::Warning } else { Role::Accent }).into());
    }

    let title_role = if selected { Role::OnSelection } else { Role::Text };
    let title_el = if unread {
        text(convo.title.clone()).size(13.5).semibold().role(title_role).width(Fill)
    } else {
        text(convo.title.clone()).size(13.5).role(title_role).width(Fill)
    };

    let top_row = row![
        title_el,
        text(time_str).size(11.0).mono().tabular().role(if selected {
            Role::OnSelection
        } else if unread {
            Role::Accent
        } else {
            Role::Text3
        }),
    ]
    .spacing(6.0);

    let bottom_row = row![container(preview_line).width(Fill).clip(), row(meta_icons).spacing(4.0),].spacing(6.0);

    let card = container(
        row![avatar_tile(state, convo, 36.0), column![top_row, bottom_row].spacing(3.0).width(Fill),].spacing(10.0),
    )
    .padding([8.0, 10.0])
    .fill(if selected { Tone::Selection } else { Tone::Sunk })
    .left_bar(if selected { Edge::Focus } else { Edge::Line }, if selected { 3.0 } else { 0.0 })
    .width(Fill);

    let id = convo.id.clone();
    let menu = build_convo_context_menu(convo);
    context_menu(mouse_area(card).on_press(Msg::SelectConversation(id.clone())).key(format!("row-{id}")), menu)
        .key(format!("ctx-{id}"))
        .id(format!("convo-{id}"))
        .into()
}

fn build_convo_context_menu(c: &WireConversation) -> Menu<Msg> {
    let id = c.id.clone();
    let mut items = vec![
        MenuItem::new(if c.is_pinned { "Unpin Chat" } else { "Pin Chat" }, Msg::TogglePin(id.clone())),
        MenuItem::new(
            if c.has_unread() { "Mark as Read" } else { "Mark as Unread" },
            Msg::ToggleMarkUnread(id.clone()),
        ),
        MenuItem::separator(),
    ];
    if c.is_muted {
        items.push(MenuItem::new("Unmute Notifications", Msg::SetMute { conversation_id: id.clone(), mute_until: 0 }));
    } else {
        let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
        items.push(MenuItem::new(
            "Mute for 1 Hour",
            Msg::SetMute { conversation_id: id.clone(), mute_until: now_ms + 3_600_000 },
        ));
        items.push(MenuItem::new(
            "Mute for 8 Hours",
            Msg::SetMute { conversation_id: id.clone(), mute_until: now_ms + 28_800_000 },
        ));
        items.push(MenuItem::new(
            "Mute Forever",
            Msg::SetMute { conversation_id: id.clone(), mute_until: u64::MAX / 2 },
        ));
    }
    items.push(MenuItem::separator());
    items.push(MenuItem::new(
        if c.is_archived { "Move to Inbox" } else { "Archive Chat" },
        Msg::ToggleArchive(id.clone()),
    ));
    items.push(MenuItem::new("Show Details", Msg::ToggleInspector));
    Menu::new("Conversation").items(items)
}
