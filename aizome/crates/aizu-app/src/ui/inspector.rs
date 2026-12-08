//! Collapsible right-hand Conversation Inspector pane:
//! Contact/Group identity, quick mute & disappearing-timer controls,
//! 60-digit Safety Number verification, Group members, and shared Media / Files / Links.

use aizome_kit::{column, prelude::*, row};
use aizu_protocol::{ConversationKind, WireConversation};

use crate::format::{format_bytes, format_expire_timer, format_safety_number_rows, format_sidebar_time};
use crate::state::{AizuState, InspectorTab, Msg};
use crate::ui::sidebar::avatar_tile;

const EXPIRE_OPTIONS: [(u64, &str); 8] = [
    (0, "Off"),
    (30, "30 seconds"),
    (300, "5 minutes"),
    (3600, "1 hour"),
    (28800, "8 hours"),
    (86400, "1 day"),
    (604800, "1 week"),
    (2419200, "4 weeks"),
];

pub fn view_inspector(state: &AizuState, convo: &WireConversation) -> Element<Msg> {
    let header = container(
        row![
            text("Details").size(13.5).semibold(),
            spacer(),
            icon_button(Icon::X).compact().plain().tooltip("Close inspector (❖I)").on_press(Msg::ToggleInspector),
        ]
        .spacing(8.0),
    )
    .padding([8.0, 12.0])
    .fill(Tone::Chrome)
    .edges(Edge::BevelLo, Sides::BOTTOM)
    .width(Fill);

    let tab_idx = match state.inspector_tab {
        InspectorTab::Info => 0,
        InspectorTab::Media => 1,
        InspectorTab::Files => 2,
        InspectorTab::Links => 3,
    };
    let tabs = container(
        segmented(["Info", "Media", "Files", "Links"], tab_idx)
            .on_select(|i| {
                let tab = match i {
                    1 => InspectorTab::Media,
                    2 => InspectorTab::Files,
                    3 => InspectorTab::Links,
                    _ => InspectorTab::Info,
                };
                Msg::SetInspectorTab(tab)
            })
            .width(Fill),
    )
    .padding([8.0, 10.0])
    .width(Fill);

    let body: Element<Msg> = match state.inspector_tab {
        InspectorTab::Info => view_info_tab(state, convo),
        InspectorTab::Media | InspectorTab::Files | InspectorTab::Links => view_gallery_tab(state),
    };

    container(column![header, tabs, divider(), body].width(Fill).height(Fill))
        .fill(Tone::Sunk)
        .edges(Edge::Line, Sides::LEFT)
        .width(292.0)
        .height(Fill)
        .into()
}

fn view_info_tab(state: &AizuState, convo: &WireConversation) -> Element<Msg> {
    let mut items: Vec<Element<Msg>> = Vec::new();

    // Identity card
    let mut id_lines: Vec<Element<Msg>> =
        vec![avatar_tile(state, convo, 56.0), text(convo.title.clone()).size(16.0).semibold().into()];
    if let Some(u) = &convo.username {
        id_lines.push(text(format!("@{u}")).size(12.0).mono().role(Role::Accent).into());
    }
    if let Some(e164) = &convo.e164 {
        id_lines.push(text(e164.clone()).size(12.0).mono().role(Role::Text2).into());
    }
    if let Some(about) = &convo.about
        && !about.is_empty()
    {
        id_lines.push(text(about.clone()).size(12.0).role(Role::Text2).wrap().center().width(Fill).into());
    }
    items.push(
        container(column(id_lines).spacing(6.0).align(Align::Center).width(Fill))
            .padding(14.0)
            .fill(Tone::Chrome)
            .border(Edge::Line)
            .width(Fill)
            .into(),
    );

    // Quick toggles
    let cid = convo.id.clone();
    let cid_mute = convo.id.clone();
    let cid_arch = convo.id.clone();
    let cid_timer = convo.id.clone();
    let timer_idx = EXPIRE_OPTIONS.iter().position(|(s, _)| *s == convo.expire_timer);
    let timer_labels: Vec<String> = EXPIRE_OPTIONS.iter().map(|(_, l)| (*l).to_owned()).collect();

    items.push(form_section(
        "Conversation",
        vec![
            form_row("Pinned", toggle(convo.is_pinned).on_toggle(move |_| Msg::TogglePin(cid.clone()))).into(),
            form_row(
                "Muted",
                toggle(convo.is_muted).on_toggle(move |on| Msg::SetMute {
                    conversation_id: cid_mute.clone(),
                    mute_until: if on { u64::MAX / 2 } else { 0 },
                }),
            )
            .into(),
            form_row(
                "Disappearing",
                dropdown(timer_labels, timer_idx)
                    .placeholder(format_expire_timer(convo.expire_timer))
                    .compact()
                    .on_select(move |idx| Msg::SetExpireTimer {
                        conversation_id: cid_timer.clone(),
                        secs: EXPIRE_OPTIONS.get(idx).map_or(0, |(s, _)| *s),
                    }),
            )
            .into(),
            form_row("Archived", toggle(convo.is_archived).on_toggle(move |_| Msg::ToggleArchive(cid_arch.clone())))
                .into(),
        ],
    ));

    // Safety number verification (for 1:1 chats)
    if convo.kind == ConversationKind::Private && !convo.is_note_to_self {
        let mut sn_rows: Vec<Element<Msg>> = vec![
            row![
                icon(if convo.is_verified { Icon::ShieldCheck } else { Icon::Shield })
                    .size(14.0)
                    .role(if convo.is_verified { Role::Success } else { Role::Text2 }),
                text(if convo.is_verified { "Safety number verified" } else { "Not yet verified" })
                    .size(12.5)
                    .semibold()
                    .role(if convo.is_verified { Role::Success } else { Role::Text2 }),
            ]
            .spacing(6.0)
            .into(),
        ];

        if let Some(sn) = &state.safety_number
            && sn.conversation_id == convo.id
            && !sn.number.is_empty()
        {
            for r in format_safety_number_rows(&sn.number) {
                sn_rows.push(text(r).size(11.5).mono().tabular().selectable().into());
            }
            sn_rows.push(
                button(if sn.verified { "Clear Verification" } else { "Mark as Verified" })
                    .compact()
                    .on_press(Msg::SetVerified {
                        conversation_id: convo.id.clone(),
                        expected_safety_number: sn.number.clone(),
                        verified: !sn.verified,
                    })
                    .into(),
            );
        } else {
            sn_rows.push(
                button("View Safety Number")
                    .icon(Icon::ShieldCheck)
                    .compact()
                    .on_press(Msg::LoadSafetyNumber(convo.id.clone()))
                    .into(),
            );
        }

        items.push(
            column![
                caption("Safety Number"),
                container(column(sn_rows).spacing(8.0)).padding(10.0).fill(Tone::Chrome).border(Edge::Line).width(Fill),
            ]
            .spacing(6.0)
            .into(),
        );
    }

    // Group members
    if convo.kind == ConversationKind::Group
        && let Some(members) = &convo.members
    {
        let member_rows: Vec<Element<Msg>> = members
            .iter()
            .map(|m| {
                row![
                    icon(Icon::User).size(13.0).role(Role::Text2),
                    text(m.name.clone()).size(12.5).width(Fill),
                    if m.role == "admin" {
                        Element::<Msg>::from(badge("Admin").role(Role::Accent))
                    } else {
                        space(0.0)
                    },
                ]
                .spacing(6.0)
                .padding([4.0, 0.0])
                .into()
            })
            .collect();

        items.push(
            column![
                caption(format!("Members ({})", members.len())),
                container(column(member_rows).spacing(2.0))
                    .padding([6.0, 10.0])
                    .fill(Tone::Chrome)
                    .border(Edge::Line)
                    .width(Fill),
            ]
            .spacing(6.0)
            .into(),
        );
    }

    // Group management actions (Rename / Leave)
    if convo.kind == ConversationKind::Group {
        let mut grp_rows: Vec<Element<Msg>> = Vec::new();
        if let Some(draft) = &state.group_rename_draft {
            grp_rows.push(
                row![
                    text_field(draft)
                        .placeholder("Group name…")
                        .on_change(Msg::GroupRenameChanged)
                        .on_submit(Msg::CommitGroupRename(convo.id.clone()))
                        .on_escape(Msg::CancelGroupRename)
                        .width(Fill),
                    icon_button(Icon::Check)
                        .compact()
                        .tooltip("Save name")
                        .on_press(Msg::CommitGroupRename(convo.id.clone())),
                    icon_button(Icon::X)
                        .compact()
                        .plain()
                        .tooltip("Cancel")
                        .on_press(Msg::CancelGroupRename),
                ]
                .spacing(4.0)
                .width(Fill)
                .into(),
            );
        } else {
            grp_rows.push(
                button("Rename Group")
                    .icon(Icon::Pencil)
                    .compact()
                    .on_press(Msg::StartGroupRename)
                    .width(Fill)
                    .into(),
            );
        }
        grp_rows.push(
            button("Leave Group")
                .icon(Icon::LogOut)
                .destructive()
                .compact()
                .on_press(Msg::LeaveGroup(convo.id.clone()))
                .width(Fill)
                .into(),
        );
        items.push(
            column![
                caption("Group Actions"),
                container(column(grp_rows).spacing(6.0))
                    .padding(10.0)
                    .fill(Tone::Chrome)
                    .border(Edge::Line)
                    .width(Fill),
            ]
            .spacing(6.0)
            .into(),
        );
    }

    scroll(column(items).spacing(12.0).padding(10.0)).width(Fill).height(Fill).into()
}

fn view_gallery_tab(state: &AizuState) -> Element<Msg> {
    if state.gallery_items.is_empty() {
        return container(
            column![
                icon(Icon::Image).size(20.0).role(Role::Text3),
                text("Nothing shared here yet").size(12.0).role(Role::Text3),
            ]
            .spacing(6.0)
            .align(Align::Center),
        )
        .center()
        .width(Fill)
        .height(Fill)
        .into();
    }

    let cards: Vec<Element<Msg>> = state
        .gallery_items
        .iter()
        .map(|item| {
            if let Some(att) = &item.attachment {
                let name = att.file_name.clone().unwrap_or_else(|| att.content_type.clone());
                let icon_kind = if att.is_image() { Icon::Image } else { Icon::FileText };
                mouse_area(
                    container(
                        row![
                            icon(icon_kind).size(15.0).role(Role::Accent),
                            column![
                                text(name).size(12.0).semibold(),
                                text(format!(
                                    "{} · {} · {}",
                                    format_bytes(att.size),
                                    item.author_name,
                                    format_sidebar_time(item.timestamp)
                                ))
                                .size(10.5)
                                .mono()
                                .role(Role::Text3),
                            ]
                            .spacing(2.0)
                            .width(Fill),
                        ]
                        .spacing(8.0),
                    )
                    .padding([7.0, 9.0])
                    .fill(Tone::Chrome)
                    .border(Edge::Line)
                    .width(Fill),
                )
                .on_press(Msg::OpenAttachment { message_id: item.message_id.clone(), attachment_index: att.index })
                .into()
            } else if let Some(link) = &item.link {
                let url = link.url.clone();
                mouse_area(
                    container(
                        column![
                            text(link.title.clone().unwrap_or_else(|| link.url.clone())).size(12.0).semibold(),
                            text(link.url.clone()).size(10.5).mono().role(Role::Accent),
                        ]
                        .spacing(2.0),
                    )
                    .padding([7.0, 9.0])
                    .fill(Tone::Chrome)
                    .border(Edge::Line)
                    .width(Fill),
                )
                .on_press(Msg::OpenExternalUrl(url))
                .into()
            } else {
                space(0.0)
            }
        })
        .collect();

    scroll(column(cards).spacing(6.0).padding(10.0)).width(Fill).height(Fill).into()
}
