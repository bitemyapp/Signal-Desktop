//! Multi-line message composer using our extended `aizome-kit` `TextEditor`:
//! - Auto-growing height (1..6 visual lines)
//! - Plain Return sends; Shift+Return inserts newline
//! - ArrowUp while empty edits your last sent message
//! - Escape cancels Reply/Edit banner
//! - ❖V with an image in the Wayland clipboard attaches the screenshot
//! - Staged attachments chips, quick emoji popover, and per-conversation drafts

use aizome_kit::{column, prelude::*, row};
use aizu_protocol::{ConversationKind, WireConversation};

use crate::format::{format_bytes, format_duration_ms};
use crate::state::{AizuState, ComposerMode, Msg};

const EMOJI_PALETTE: [&str; 24] = [
    "👍", "❤️", "😂", "🔥", "🎉", "🙏", "👀", "🤔", "✅", "⚡", "🚀", "💯", "😮", "😢", "😅", "👏", "🤝", "✨", "💡",
    "📌", "🔒", "🛠️", "📷", "📎",
];

pub fn view_composer(state: &AizuState, convo: &WireConversation) -> Element<Msg> {
    let mut rows: Vec<Element<Msg>> = Vec::new();

    // Reply or Edit mode banner
    match &state.composer_mode {
        ComposerMode::Normal => {}
        ComposerMode::Reply { author_name, preview, .. } => {
            rows.push(
                container(
                    row![
                        icon(Icon::Reply).size(14.0).role(Role::Accent),
                        column![
                            text(format!("Replying to {author_name}")).size(11.5).semibold().role(Role::Accent),
                            text(preview.replace('\n', " ")).size(12.0).role(Role::Text2),
                        ]
                        .spacing(1.0)
                        .width(Fill),
                        icon_button(Icon::X).compact().plain().tooltip("Cancel (⎋)").on_press(Msg::CancelComposerMode),
                    ]
                    .spacing(8.0),
                )
                .padding([6.0, 10.0])
                .fill(Tone::Sunk)
                .border(Edge::Line)
                .left_bar(Edge::Focus, 3.0)
                .width(Fill)
                .into(),
            );
        }
        ComposerMode::Edit { original_body, .. } => {
            rows.push(
                container(
                    row![
                        icon(Icon::Pencil).size(14.0).role(Role::Warning),
                        column![
                            text("Editing message").size(11.5).semibold().role(Role::Warning),
                            text(original_body.replace('\n', " ")).size(12.0).role(Role::Text3),
                        ]
                        .spacing(1.0)
                        .width(Fill),
                        icon_button(Icon::X).compact().plain().tooltip("Cancel (⎋)").on_press(Msg::CancelComposerMode),
                    ]
                    .spacing(8.0),
                )
                .padding([6.0, 10.0])
                .fill(Tone::Sunk)
                .border(Edge::Line)
                .left_bar(Edge::Color(Color::rgb(0.86, 0.62, 0.22)), 3.0)
                .width(Fill)
                .into(),
            );
        }
    }

    // Staged attachments strip
    if !state.staged_attachments.is_empty() {
        let chips: Vec<Element<Msg>> = state
            .staged_attachments
            .iter()
            .enumerate()
            .map(|(idx, att)| {
                container(
                    row![
                        icon(if att.is_image { Icon::Image } else { Icon::Paperclip }).size(13.0).role(Role::Accent),
                        text(att.file_name.clone()).size(12.0),
                        text(format_bytes(att.size_bytes)).size(11.0).mono().role(Role::Text3),
                        icon_button(Icon::X).compact().plain().on_press(Msg::RemoveStagedAttachment(idx)),
                    ]
                    .spacing(6.0),
                )
                .padding([4.0, 8.0])
                .fill(Tone::Sunk)
                .border(Edge::Line)
                .into()
            })
            .collect();
        rows.push(scroll(row(chips).spacing(6.0)).horizontal().height(36.0).width(Fill).into());
    }

    let placeholder = match &state.composer_mode {
        ComposerMode::Edit { .. } => "Edit message… (↩ save · ⎋ cancel)".to_owned(),
        ComposerMode::Reply { author_name, .. } => format!("Reply to {author_name}… (↩ send · ⇧↩ newline)"),
        ComposerMode::Normal => format!("Message {}… (↩ send · ⇧↩ newline · ❖V paste image)", convo.title),
    };

    let editor = container(
        text_editor(&state.composer)
            .on_action(Msg::ComposerEdit)
            .submit_on_return(Msg::ComposerSubmit)
            .on_escape(Msg::ComposerEscape)
            .on_up_when_empty(Msg::ComposerUpWhenEmpty)
            .on_paste_non_text(Msg::ComposerPasteNonText)
            .auto_height(1, 6)
            .mono(false)
            .size(13.5)
            .current_line(false)
            .padding(8.0)
            .placeholder(placeholder)
            .id("composer-input")
            .width(Fill),
    )
    .fill(Tone::Sunk)
    .border(Edge::Line)
    .width(Fill);

    let emoji_grid = {
        let mut grid_rows: Vec<Element<Msg>> = Vec::new();
        for chunk in EMOJI_PALETTE.chunks(6) {
            let btns: Vec<Element<Msg>> = chunk
                .iter()
                .map(|&e| button(e).compact().plain().on_press(Msg::InsertEmoji(e.to_owned())).width(34.0).into())
                .collect();
            grid_rows.push(row(btns).spacing(2.0).into());
        }
        container(column(grid_rows).spacing(2.0)).padding(6.0)
    };

    let emoji_btn = popover(
        icon_button(Icon::Smile)
            .toolbar()
            .selected(state.emoji_popover_open)
            .tooltip("Insert emoji")
            .on_press(Msg::ToggleEmojiPopover),
        emoji_grid,
        state.emoji_popover_open,
    )
    .on_dismiss(Msg::ToggleEmojiPopover);

    // @mention autocomplete strip for Group v2 chats when text ends with `@<query>`
    if convo.kind == ConversationKind::Group
        && let Some(members) = &convo.members
        && let Some(mention_q) = active_mention_query(&state.composer.text())
    {
        let q_low = mention_q.to_ascii_lowercase();
        let matches: Vec<_> = members
            .iter()
            .filter(|m| {
                m.aci.is_some()
                    && (q_low.is_empty() || m.name.to_ascii_lowercase().contains(&q_low))
            })
            .take(6)
            .collect();
        if !matches.is_empty() {
            let mut chips: Vec<Element<Msg>> = vec![
                icon(Icon::AtSign).size(13.0).role(Role::Accent).into(),
                text("Mention:").size(11.5).role(Role::Text3).into(),
            ];
            for m in matches {
                let aci = m.aci.clone().unwrap_or_default();
                let name = m.name.clone();
                chips.push(
                    button(format!("@{name}"))
                        .compact()
                        .on_press(Msg::InsertMention { display_name: name, aci })
                        .into(),
                );
            }
            rows.push(
                container(scroll(row(chips).spacing(6.0)).horizontal().height(32.0).width(Fill))
                    .padding([4.0, 8.0])
                    .fill(Tone::Sunk)
                    .border(Edge::Line)
                    .width(Fill)
                    .into(),
            );
        }
    }

    let has_payload = !state.composer.text().trim().is_empty() || !state.staged_attachments.is_empty();
    let send_label = if matches!(state.composer_mode, ComposerMode::Edit { .. }) { "Save" } else { "Send" };

    if state.voice_recording.active {
        let dur_str = format_duration_ms(state.voice_recording.duration_ms);
        let bars: Vec<Element<Msg>> = {
            let lvls = &state.voice_recording.levels;
            let count = 20usize;
            (0..count)
                .map(|i| {
                    let lvl = lvls
                        .get(lvls.len().saturating_sub(count) + i)
                        .copied()
                        .unwrap_or(8);
                    let h = (4.0 + (f64::from(lvl) / 100.0) * 18.0).clamp(4.0, 22.0);
                    container(space(3.0))
                        .width(3.0)
                        .height(h)
                        .fill(Tone::Color(Color::rgb(0.88, 0.30, 0.34)))
                        .into()
                })
                .collect()
        };
        rows.push(
            container(
                row![
                    icon(Icon::Mic).size(15.0).role(Role::Danger),
                    text("Recording voice note").size(12.5).semibold().role(Role::Danger),
                    text(dur_str).size(12.5).mono().tabular(),
                    row(bars).spacing(2.0).align(Align::Center),
                    spacer(),
                    button("Cancel")
                        .icon(Icon::X)
                        .on_press(Msg::CancelVoiceRecording),
                    button("Send Voice")
                        .icon(Icon::Send)
                        .primary()
                        .on_press(Msg::FinishVoiceRecording),
                ]
                .spacing(10.0)
                .align(Align::Center)
                .width(Fill),
            )
            .padding([8.0, 12.0])
            .fill(Tone::Sunk)
            .border(Edge::Color(Color::rgb(0.84, 0.30, 0.34)))
            .width(Fill)
            .into(),
        );
    } else {
        let mut send_btn = button(send_label).icon(Icon::Send).enabled(has_payload).on_press(Msg::ComposerSubmit);
        if has_payload {
            send_btn = send_btn.primary();
        }

        let voice_or_send: Element<Msg> = if !has_payload && matches!(state.composer_mode, ComposerMode::Normal) {
            row![
                icon_button(Icon::Mic)
                    .toolbar()
                    .tooltip("Record voice message")
                    .on_press(Msg::StartVoiceRecording),
                send_btn,
            ]
            .spacing(6.0)
            .into()
        } else {
            send_btn.into()
        };

        rows.push(
            row![
                icon_button(Icon::Paperclip)
                    .toolbar()
                    .tooltip("Attach file (or drag & drop / ❖V screenshot)")
                    .on_press(Msg::PickAttachments),
                emoji_btn,
                editor,
                voice_or_send,
            ]
            .spacing(8.0)
            .align(Align::End)
            .width(Fill)
            .into(),
        );
    }

    container(column(rows).spacing(8.0))
        .padding([10.0, 14.0])
        .fill(Tone::Chrome)
        .edges(Edge::Line, Sides::TOP)
        .width(Fill)
        .into()
}

/// Extract trailing `@query` token when typing a mention in the composer.
pub fn active_mention_query(text: &str) -> Option<&str> {
    let at_idx = text.rfind('@')?;
    if at_idx > 0 {
        let prev = text[..at_idx].chars().next_back()?;
        if !prev.is_whitespace() && prev != '(' {
            return None;
        }
    }
    let query = &text[at_idx + 1..];
    if query.contains('\n') || query.len() > 32 {
        return None;
    }
    Some(query)
}
