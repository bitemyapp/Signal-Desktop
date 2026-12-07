//! Smart multi-source Keyring & Profile Chooser, Unlocking, and QR Linking views.
//!
//! Never hangs on a blank window: clearly shows every discovered Signal profile,
//! every keyring source across Secret Service (GNOME Keyring, Qt Keychain / KWallet
//! schema, libsecret, native Aizu entry) and KWallet, with live cryptographic
//! verification badges and one-click unlock or profile selection.

use aizome_kit::{column, prelude::*, row};
use aizu_keyring::{CandidateStatus, ProfileKeyFormat};
use aizu_protocol::WireLinkingState;

use crate::format::format_bytes;
use crate::qr::qr_view;
use crate::state::{AizuState, Msg};

pub fn view_discovering() -> Element<Msg> {
    container(
        column![
            icon(Icon::KeyRound).size(28.0).role(Role::Accent),
            text("Aizu — Signal").size(20.0).semibold(),
            text("Inspecting Signal profiles and desktop keyrings…").role(Role::Text2),
            progress_indeterminate().width(240.0),
        ]
        .spacing(12.0)
        .align(Align::Center),
    )
    .fill(Tone::Surface)
    .center()
    .width(Fill)
    .height(Fill)
    .into()
}

pub fn view_unlocking(profile_label: &str, source_label: &str) -> Element<Msg> {
    container(
        column![
            icon(Icon::ShieldCheck).size(28.0).role(Role::Accent),
            text(format!("Opening {profile_label}")).size(18.0).semibold(),
            text(format!("Key source: {source_label}")).role(Role::Text2),
            text("Verifying SQLCipher database and connecting to Signal…").size(12.0).role(Role::Text3),
            progress_indeterminate().width(260.0),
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

pub fn view_linking(linking: &WireLinkingState) -> Element<Msg> {
    let step_label = match linking.step.as_str() {
        "waiting_scan" => "Waiting for phone to scan…",
        "authenticating" => "Authorizing linked device…",
        "syncing" => "Syncing contacts and groups…",
        "complete" => "Device linked!",
        other => other,
    };
    let body: Element<Msg> = if let Some(uri) = &linking.qr_code_uri {
        column![
            container(qr_view(uri, 240.0)).padding(8.0).fill(Tone::Raised).border(Edge::Line),
            text("On your phone, open Signal → Settings → Linked Devices → Link New Device")
                .role(Role::Text2)
                .wrap()
                .center(),
            text(step_label).size(12.0).role(Role::Text3).mono(),
        ]
        .spacing(12.0)
        .align(Align::Center)
        .into()
    } else if let Some(err) = &linking.error {
        column![
            icon(Icon::CircleX).size(24.0).role(Role::Danger),
            text("Linking failed").semibold().role(Role::Danger),
            text(err.clone()).role(Role::Text2).wrap(),
            button("Try Again").primary().on_press(Msg::StartLinkingNewDevice),
        ]
        .spacing(10.0)
        .align(Align::Center)
        .into()
    } else {
        column![text("Requesting Signal provisioning code…").role(Role::Text2), progress_indeterminate().width(220.0),]
            .spacing(10.0)
            .align(Align::Center)
            .into()
    };

    let link_committing = linking.error.is_none()
        && (linking.step.starts_with("Confirming")
            || linking.step.starts_with("Saving")
            || linking.step.starts_with("Connecting and")
            || linking.step.starts_with("Requesting"));
    let mut header = row![
        icon(Icon::QrCode).size(20.0).role(Role::Accent),
        text("Link Signal Account").size(18.0).semibold(),
        spacer(),
    ]
    .spacing(10.0);
    if !link_committing {
        header = header.push(button("Back").on_press(Msg::CancelLinking));
    }

    container(
        container(
            column![
                header,
                divider(),
                body,
            ]
            .spacing(16.0)
            .width(460.0),
        )
        .padding(24.0)
        .fill(Tone::Chrome)
        .border(Edge::Line)
        .bevel(),
    )
    .fill(Tone::Surface)
    .center()
    .width(Fill)
    .height(Fill)
    .into()
}

pub fn view_keyring_chooser(state: &AizuState, error: Option<&str>) -> Element<Msg> {
    let mut sections: Vec<Element<Msg>> = Vec::new();

    sections.push(
        row![
            icon(Icon::KeyRound).size(22.0).role(Role::Accent),
            column![
                text("Aizu — Signal Keyring & Profile").size(18.0).semibold(),
                text("Reuse an existing Signal Desktop session from any desktop keyring, or link a fresh device.")
                    .size(12.0)
                    .role(Role::Text2),
            ]
            .spacing(2.0),
            spacer(),
            button("Rescan").icon(Icon::Search).on_press(Msg::RescanKeyrings),
        ]
        .spacing(12.0)
        .into(),
    );

    if let Some(err) = error {
        sections.push(
            container(
                row![
                    icon(Icon::CircleX).size(16.0).role(Role::Danger),
                    text(err.to_owned()).role(Role::Danger).wrap().width(Fill),
                ]
                .spacing(8.0),
            )
            .padding(10.0)
            .fill(Tone::Chrome)
            .border(Edge::Line)
            .left_bar(Edge::Color(Color::rgb(0.84, 0.27, 0.32)), 3.0)
            .width(Fill)
            .into(),
        );
    }

    if let Some(report) = &state.discovery {
        // Keyring daemon diagnostics strip
        let ss_status = if report.secret_service_available {
            "Secret Service (org.freedesktop.secrets): Available"
        } else {
            "Secret Service (org.freedesktop.secrets): Unavailable"
        };
        let ss_role = if report.secret_service_available { Role::Success } else { Role::Warning };
        sections.push(
            container(
                row![
                    icon(if report.secret_service_available { Icon::LockOpen } else { Icon::Lock })
                        .size(14.0)
                        .role(ss_role),
                    text(ss_status).size(12.0).role(ss_role).mono(),
                    spacer(),
                    text(format!("{} profile(s) found", report.profiles.len())).size(12.0).role(Role::Text3).mono(),
                ]
                .spacing(8.0),
            )
            .padding([8.0, 12.0])
            .fill(Tone::Sunk)
            .border(Edge::Line)
            .width(Fill)
            .into(),
        );

        if report.profiles.is_empty() {
            sections.push(
                container(
                    column![
                        text("No existing Signal Desktop profiles found.").semibold(),
                        text("Choose an existing Signal folder or link a new standalone Aizu profile with your phone.")
                            .size(12.0)
                            .role(Role::Text2)
                            .wrap(),
                    ]
                    .spacing(6.0),
                )
                .padding(16.0)
                .fill(Tone::Chrome)
                .border(Edge::Line)
                .width(Fill)
                .into(),
            );
        }

        for (p_idx, pres) in report.profiles.iter().enumerate() {
            let p = &pres.profile;
            let db_summary = if p.has_db {
                format!("db.sqlite · {}", format_bytes(p.db_size_bytes))
            } else {
                "No database yet (unlinked)".to_owned()
            };
            let backend_meta =
                p.safe_storage_backend.as_deref().map(|b| format!("recorded backend: {b}")).unwrap_or_else(|| match &p
                    .key_format
                {
                    ProfileKeyFormat::Plaintext => "plaintext key".to_owned(),
                    ProfileKeyFormat::None => "fresh profile".to_owned(),
                    ProfileKeyFormat::Malformed(_) => "malformed config.json".to_owned(),
                    ProfileKeyFormat::Encrypted { .. } => "encrypted key".to_owned(),
                });

            let mut candidate_rows: Vec<Element<Msg>> = Vec::new();
            for (c_idx, cand) in pres.candidates.iter().enumerate() {
                let (badge_label, badge_role, action_btn): (&str, Role, Element<Msg>) = match cand.status {
                    CandidateStatus::Verified => (
                        "Verified",
                        Role::Success,
                        button("Use This Key")
                            .primary()
                            .compact()
                            .on_press(Msg::SelectProfileCandidate { profile_idx: p_idx, candidate_idx: c_idx })
                            .into(),
                    ),
                    CandidateStatus::Locked => (
                        "Locked",
                        Role::Warning,
                        button("Unlock…")
                            .compact()
                            .on_press_maybe(cand.collection_path.clone().map(Msg::UnlockCollection))
                            .into(),
                    ),
                    CandidateStatus::WrongKey => ("Different key", Role::Text3, space(0.0)),
                };

                candidate_rows.push(
                    container(
                        row![
                            column![
                                row![text(cand.label.clone()).semibold(), badge(badge_label).role(badge_role),]
                                    .spacing(8.0),
                                text(format!("{} — {}", cand.kind.display_name(), cand.detail))
                                    .size(11.5)
                                    .role(Role::Text3),
                            ]
                            .spacing(2.0)
                            .width(Fill),
                            action_btn,
                        ]
                        .spacing(12.0),
                    )
                    .padding([8.0, 10.0])
                    .fill(if cand.status == CandidateStatus::Verified { Tone::Raised } else { Tone::Sunk })
                    .border(Edge::Line)
                    .left_bar(
                        if cand.status == CandidateStatus::Verified { Edge::Focus } else { Edge::Line },
                        if cand.status == CandidateStatus::Verified { 3.0 } else { 0.0 },
                    )
                    .width(Fill)
                    .into(),
                );
            }

            if candidate_rows.is_empty() {
                candidate_rows.push(
                    text("No matching keyring entries found for this profile yet.").size(12.0).role(Role::Text3).into(),
                );
            }

            sections.push(
                container(
                    column![
                        row![
                            column![
                                text(p.label.clone()).size(15.0).semibold(),
                                text(p.path.display().to_string()).size(11.5).mono().role(Role::Text3),
                            ]
                            .spacing(2.0),
                            spacer(),
                            column![
                                text(db_summary).size(11.5).mono().role(Role::Text2),
                                text(backend_meta).size(11.0).mono().role(Role::Text3),
                            ]
                            .align(Align::End)
                            .spacing(2.0),
                        ]
                        .spacing(8.0),
                        divider(),
                        column(candidate_rows).spacing(6.0),
                    ]
                    .spacing(10.0),
                )
                .padding(14.0)
                .fill(Tone::Chrome)
                .border(Edge::Line)
                .bevel()
                .width(Fill)
                .into(),
            );
        }
    }

    sections.push(
        row![
            button("Open Profile Folder…").icon(Icon::FolderSearch).on_press(Msg::BrowseCustomProfile),
            button("Link New Device (QR)…").icon(Icon::QrCode).on_press(Msg::StartFreshStandaloneProfile),
            spacer(),
            button("Quit").on_press(Msg::QuitRequested),
        ]
        .spacing(10.0)
        .into(),
    );

    container(
        scroll(container(column(sections).spacing(14.0).width(680.0)).padding(28.0).center()).width(Fill).height(Fill),
    )
    .fill(Tone::Surface)
    .width(Fill)
    .height(Fill)
    .into()
}
