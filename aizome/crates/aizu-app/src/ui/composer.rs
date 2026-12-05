//! Multi-line message composer using our extended `aizome-kit` `TextEditor`:
//! - Auto-growing height (1..6 visual lines)
//! - Plain Return sends; Shift+Return inserts newline
//! - ArrowUp while empty edits your last sent message
//! - Escape cancels Reply/Edit banner
//! - ❖V with an image in the Wayland clipboard attaches the screenshot
//! - Staged attachments chips, quick emoji popover, and per-conversation drafts

use aizome_kit::{column, prelude::*, row};
use aizu_protocol::WireConversation;

use crate::format::format_bytes;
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

    let has_payload = !state.composer.text().trim().is_empty() || !state.staged_attachments.is_empty();
    let send_label = if matches!(state.composer_mode, ComposerMode::Edit { .. }) { "Save" } else { "Send" };

    let mut send_btn = button(send_label).icon(Icon::Send).enabled(has_payload).on_press(Msg::ComposerSubmit);
    if has_payload {
        send_btn = send_btn.primary();
    }

    rows.push(
        row![
            icon_button(Icon::Paperclip)
                .toolbar()
                .tooltip("Attach file (or drag & drop / ❖V screenshot)")
                .on_press(Msg::PickAttachments),
            emoji_btn,
            editor,
            send_btn,
        ]
        .spacing(8.0)
        .align(Align::End)
        .width(Fill)
        .into(),
    );

    container(column(rows).spacing(8.0))
        .padding([10.0, 14.0])
        .fill(Tone::Chrome)
        .edges(Edge::Line, Sides::TOP)
        .width(Fill)
        .into()
}
