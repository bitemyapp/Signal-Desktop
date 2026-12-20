//! End-to-end integration tests, visual audit snapshots, and frame-budget
//! measurements for Aizu (`aizu-app`) driven through `aizome_kit::testing::Harness`.

use std::path::PathBuf;
use std::time::Instant;

use aizome_kit::prelude::*;
use aizome_kit::sidestep_ui::{Modifiers, NamedKey};
use aizome_kit::testing::Harness;
use aizome_kit::theme::{Appearance, ThemeChoice};
use aizu_app::app::AizuApp;
use aizu_app::state::{ChatFilter, ComposerMode, InspectorTab, LaunchOptions, Msg, Overlay, Phase, SettingsTab};
use aizu_keyring::os_crypt::{OsCryptVersion, SecretHexKey};
use aizu_keyring::secret_service::CollectionInfo;
use aizu_keyring::{
    CandidateStatus, DiscoveryReport, KeyCandidate, KeySourceKind, ProfileKeyFormat, ProfileResolution, SignalProfile,
};
use aizu_protocol::WireLinkingState;

fn demo_harness() -> (Harness<AizuApp>, WindowKey) {
    let opts = LaunchOptions { demo: true, offline_only: true, isolated_instance: true, ..LaunchOptions::default() };
    let mut h = Harness::new(AizuApp::new(opts));
    let w = h.window();
    h.resize(w, Size::new(1280.0, 800.0));
    h.render(w, 1.0);
    (h, w)
}

fn synthetic_discovery_report() -> DiscoveryReport {
    let fake_key = SecretHexKey::parse("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into());
    DiscoveryReport {
        profiles: vec![
            ProfileResolution {
                profile: SignalProfile {
                    id: "signal-desktop".into(),
                    label: "Signal Desktop (~/.config/Signal)".into(),
                    path: PathBuf::from("/home/demo/.config/Signal"),
                    has_db: true,
                    db_size_bytes: 10_584_064,
                    db_modified: None,
                    safe_storage_backend: Some("kwallet6".into()),
                    key_format: ProfileKeyFormat::Encrypted { version: OsCryptVersion::V11, ciphertext_len: 80 },
                },
                candidates: vec![
                    KeyCandidate {
                        id: "ss:login:qt-chromium".into(),
                        kind: KeySourceKind::SecretServiceQtKeychain,
                        label: "GNOME Keyring · login (Qt/KWallet)".into(),
                        detail: "org.qt.keychain · Chromium Keys / Chromium Safe Storage".into(),
                        collection_path: Some("/org/freedesktop/secrets/collection/login".into()),
                        status: CandidateStatus::Verified,
                        resolved_key: fake_key,
                    },
                    KeyCandidate {
                        id: "ss:login:chrome-v2".into(),
                        kind: KeySourceKind::SecretServiceLibsecret,
                        label: "GNOME Keyring · login (libsecret)".into(),
                        detail: "chrome_libsecret_os_crypt_password_v2 · chromium".into(),
                        collection_path: Some("/org/freedesktop/secrets/collection/login".into()),
                        status: CandidateStatus::WrongKey,
                        resolved_key: None,
                    },
                    KeyCandidate {
                        id: "ss:work:locked".into(),
                        kind: KeySourceKind::SecretServiceGeneric,
                        label: "GNOME Keyring · work".into(),
                        detail: "Locked collection — unlock to check for keys".into(),
                        collection_path: Some("/org/freedesktop/secrets/collection/work".into()),
                        status: CandidateStatus::Locked,
                        resolved_key: None,
                    },
                ],
                locked_collections: vec![CollectionInfo {
                    path: "/org/freedesktop/secrets/collection/work".into(),
                    label: "work".into(),
                    locked: true,
                    item_count: 1,
                }],
                secret_service_available: true,
                secret_service_error: None,
            },
            ProfileResolution {
                profile: SignalProfile {
                    id: "aizu-standalone".into(),
                    label: "Aizu Standalone (~/.local/share/aizu/profile)".into(),
                    path: PathBuf::from("/home/demo/.local/share/aizu/profile"),
                    has_db: false,
                    db_size_bytes: 0,
                    db_modified: None,
                    safe_storage_backend: None,
                    key_format: ProfileKeyFormat::None,
                },
                candidates: vec![],
                locked_collections: vec![],
                secret_service_available: true,
                secret_service_error: None,
            },
        ],
        secret_service_available: true,
        secret_service_error: None,
    }
}

#[test]
fn demo_workspace_full_messaging_workflow() {
    let (mut h, w) = demo_harness();

    // Starts in Ready phase with seeded conversations and active chat.
    assert!(matches!(h.program().state.phase, Phase::Ready));
    assert!(h.program().state.conversations.len() >= 5);
    let initial_cid = h.program().state.active_conversation_id.clone().expect("active chat");
    let initial_count = h.program().state.active_messages().len();
    assert!(initial_count >= 5);

    // Filter tabs work cleanly.
    h.send(Msg::SetFilter(ChatFilter::Unread));
    assert!(h.program().state.visible_conversations().iter().all(|c| c.unread_count > 0 && !c.is_archived));
    h.send(Msg::SetFilter(ChatFilter::Groups));
    assert!(h.program().state.visible_conversations().iter().all(|c| c.kind == aizu_protocol::ConversationKind::Group));
    h.send(Msg::SetFilter(ChatFilter::Archived));
    assert!(h.program().state.visible_conversations().iter().all(|c| c.is_archived));
    h.send(Msg::SetFilter(ChatFilter::All));

    // Sidebar search narrows visible conversations.
    h.send(Msg::SidebarQueryChanged("Sekka".into()));
    let filtered = h.program().state.visible_conversations();
    assert_eq!(filtered.len(), 1);
    assert!(filtered[0].title.contains("Sekka"));
    h.send(Msg::SidebarQueryChanged(String::new()));

    // Type a message into the composer and submit via Enter (our aizome-kit extension!).
    h.send(Msg::SelectConversation(initial_cid.clone()));
    let composer_rect = h.find_id(w, "composer-input").expect("composer-input mounted");
    h.click(w, composer_rect.center());
    h.type_text(w, "Native Wayland build looks crisp");
    // Shift+Enter inserts a newline without sending.
    h.named(w, NamedKey::Enter, Modifiers::SHIFT);
    h.type_text(w, "second line");
    assert_eq!(h.program().state.active_messages().len(), initial_count);
    assert!(h.program().state.composer.text().contains('\n'));

    // Bare Enter submits the message!
    h.named(w, NamedKey::Enter, Modifiers::NONE);
    let msgs = h.program().state.active_messages();
    assert_eq!(msgs.len(), initial_count + 1);
    let sent = msgs.last().expect("sent message");
    assert_eq!(sent.body, "Native Wayland build looks crisp\nsecond line");
    let sent_id = sent.id.clone();

    // Up arrow on an empty composer enters edit mode for the last outgoing message!
    assert!(h.program().state.composer.text().is_empty());
    h.named(w, NamedKey::ArrowUp, Modifiers::NONE);
    assert!(matches!(h.program().state.composer_mode, ComposerMode::Edit { .. }));
    assert!(h.program().state.composer.text().contains("Native Wayland"));

    // Escape cancels edit mode and clears the editor.
    h.named(w, NamedKey::Escape, Modifiers::NONE);
    assert!(matches!(h.program().state.composer_mode, ComposerMode::Normal));

    // Reply mode + send attaches quote to the new message.
    h.send(Msg::StartReply(sent_id.clone()));
    assert!(matches!(h.program().state.composer_mode, ComposerMode::Reply { .. }));
    h.type_text(w, "Confirmed on device");
    h.named(w, NamedKey::Enter, Modifiers::NONE);
    let latest = h.program().state.active_messages().last().expect("reply message");
    assert!(latest.quote.is_some());

    // Toggle a reaction on the sent message.
    h.send(Msg::ToggleReaction { message_id: sent_id.clone(), emoji: "🔥".into(), remove: false });
    let updated = h.program().state.active_messages().iter().find(|m| m.id == sent_id).unwrap();
    assert!(updated.reactions.iter().any(|r| r.emoji == "🔥"));

    // Quick Switcher opens with ❖K, filters, and switches conversation cleanly.
    h.command(w, 'k');
    assert!(matches!(h.program().state.overlay, Overlay::QuickSwitcher { .. }));
    h.send(Msg::QuickSwitcherQuery("Note to Self".into()));
    h.send(Msg::QuickSwitcherConfirm);
    assert!(matches!(h.program().state.overlay, Overlay::None));
    assert_eq!(h.program().state.active_conversation().unwrap().title, "Note to Self");

    // Global Search overlay works and finds messages across conversations.
    h.send(Msg::OpenGlobalSearch);
    h.send(Msg::GlobalSearchQuery("Night theme".into()));
    assert!(matches!(h.program().state.overlay, Overlay::GlobalSearch { ref results, .. } if !results.is_empty()));
    h.send(Msg::CloseOverlay);

    // Inspector opens and switches tabs cleanly.
    h.send(Msg::SelectConversation(initial_cid));
    h.send(Msg::ToggleInspector);
    assert!(h.program().state.inspector_open);
    for tab in [InspectorTab::Info, InspectorTab::Media, InspectorTab::Files, InspectorTab::Links] {
        h.send(Msg::SetInspectorTab(tab));
        h.render(w, 1.0);
    }

    // Settings tabs render cleanly.
    for tab in [SettingsTab::Keyring, SettingsTab::Appearance, SettingsTab::Shortcuts, SettingsTab::Diagnostics] {
        h.send(Msg::OpenSettings(tab));
        h.render(w, 1.0);
    }
    h.send(Msg::CloseOverlay);

    // Theme toggle works cleanly between Night and Day.
    h.send(Msg::ToggleTheme);
    assert!(!h.theme().is_dark());
    h.render(w, 1.0);
    h.send(Msg::ToggleTheme);
    assert!(h.theme().is_dark());
    h.render(w, 1.0);

    // 1:1 demo audio + video call lifecycle (start video, connect with remote+PiP frames, expand/dock, toggle camera, mute, hangup).
    h.send(Msg::SelectConversation("demo-hana".into()));
    h.send(Msg::StartVideoCall("demo-hana".into()));
    let demo_call_id = h.program().state.active_call.as_ref().expect("active video call started").call_id;
    assert!(h.program().state.local_video_frame.is_some());
    h.render(w, 1.0);
    h.send(Msg::DemoCallConnected(demo_call_id));
    assert_eq!(h.program().state.active_call.as_ref().unwrap().phase, aizu_protocol::CallPhase::Connected);
    assert!(h.program().state.remote_video_frame.is_some());
    h.render(w, 1.0);
    h.send(Msg::ToggleVideoCallExpanded);
    assert!(h.program().state.video_call_expanded);
    h.render(w, 1.0);
    h.send(Msg::ToggleVideoCallExpanded);
    assert!(!h.program().state.video_call_expanded);
    h.render(w, 1.0);
    h.send(Msg::ToggleCallVideo);
    assert!(!h.program().state.active_call.as_ref().unwrap().local_video_enabled);
    assert!(h.program().state.local_video_frame.is_none());
    h.render(w, 1.0);
    h.send(Msg::ToggleCallMute);
    assert!(h.program().state.active_call.as_ref().unwrap().muted);
    h.render(w, 1.0);
    h.send(Msg::HangupCall(demo_call_id));
    assert!(h.program().state.active_call.is_none());
    assert!(h.program().state.remote_video_frame.is_none());
    h.render(w, 1.0);

    // Exact incremental damage oracle matches full redraw!
    let check = h.check_frame_exact(w, 1.0);
    assert_eq!(check.differing_pixels, 0, "incremental damage diverged from full redraw: {check:?}");
}

#[test]
fn keyring_chooser_and_qr_linking_views_render_cleanly() {
    let (mut h, w) = demo_harness();

    h.program_mut().state.discovery = Some(synthetic_discovery_report());
    h.program_mut().state.selected_profile_idx = 0;
    h.program_mut().state.phase = Phase::ChooseKeyring { error: None };
    h.send(Msg::DismissBanner);

    let texts = h.texts(w);
    assert!(texts.iter().any(|t| t.contains("Signal Desktop")));
    assert!(texts.iter().any(|t| t.contains("Verified")));
    h.render(w, 1.0);

    // Exercise QR linking view too!
    h.program_mut().state.phase = Phase::Linking {
        state: WireLinkingState {
            step: "waiting_scan".into(),
            qr_code_uri: Some(
                "sgnl://linkdevice?uuid=4f2b8a9c-1e7d-4a5b-9c3f-8b1e2d4f6a0c&pub_key=BTestDemoPublicKeyForAizuLinkQrCode1234567890"
                    .into(),
            ),
            error: None,
        },
    };
    h.send(Msg::DismissBanner);
    let link_texts = h.texts(w);
    assert!(link_texts.iter().any(|t| t.contains("Link") || t.contains("Scan")));
    h.render(w, 1.0);
}

#[test]
fn render_visual_audit_snapshots_and_measure_frame_budget() {
    let snap_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/aizu-snapshots");
    std::fs::create_dir_all(&snap_dir).expect("create snapshot dir");

    let (mut h, w) = demo_harness();

    // 1. Main workspace — Night theme (default)
    h.save_png(w, snap_dir.join("01-main-night.png"), 1.0);

    // 2. Main workspace with Inspector open — Night theme
    h.send(Msg::ToggleInspector);
    h.save_png(w, snap_dir.join("02-inspector-night.png"), 1.0);

    // 2b. 1:1 conversation with quoted reply, outgoing messages, and Safety Number!
    let first_cid = h.program().state.conversations[0].id.clone();
    h.send(Msg::SelectConversation("demo-hana".into()));
    h.send(Msg::LoadSafetyNumber("demo-hana".into()));
    h.save_png(w, snap_dir.join("08-1on1-safety-night.png"), 1.0);
    h.send(Msg::SelectConversation(first_cid));
    h.send(Msg::ToggleInspector);

    // 3. Main workspace — Day theme
    h.set_appearance(Appearance { theme: ThemeChoice::Day, ..Appearance::default() });
    h.save_png(w, snap_dir.join("03-main-day.png"), 1.0);

    // 4. Quick Switcher overlay — Night theme
    h.set_appearance(Appearance { theme: ThemeChoice::Night, ..Appearance::default() });
    h.send(Msg::OpenQuickSwitcher);
    h.save_png(w, snap_dir.join("04-quick-switcher-night.png"), 1.0);
    h.send(Msg::CloseOverlay);

    // 5. Settings / Keyring tab — Night theme
    h.send(Msg::OpenSettings(SettingsTab::Keyring));
    h.save_png(w, snap_dir.join("05-settings-keyring-night.png"), 1.0);
    h.send(Msg::CloseOverlay);

    // 6. Multi-source Keyring Chooser — Night theme
    h.program_mut().state.discovery = Some(synthetic_discovery_report());
    h.program_mut().state.selected_profile_idx = 0;
    h.program_mut().state.phase = Phase::ChooseKeyring { error: None };
    h.send(Msg::DismissBanner);
    h.save_png(w, snap_dir.join("06-keyring-chooser-night.png"), 1.0);

    // 7. QR Device Linking — Night theme
    h.program_mut().state.phase = Phase::Linking {
        state: WireLinkingState {
            step: "waiting_scan".into(),
            qr_code_uri: Some(
                "sgnl://linkdevice?uuid=4f2b8a9c-1e7d-4a5b-9c3f-8b1e2d4f6a0c&pub_key=BTestDemoPublicKeyForAizuLinkQrCode1234567890"
                    .into(),
            ),
            error: None,
        },
    };
    h.send(Msg::DismissBanner);
    h.save_png(w, snap_dir.join("07-qr-linking-night.png"), 1.0);

    // 8. Frame-time benchmark on main workspace (switch back to Ready).
    h.program_mut().state.phase = Phase::Ready;
    h.send(Msg::DismissBanner);
    let cids: Vec<String> = h.program().state.conversations.iter().map(|c| c.id.clone()).collect();
    let mut times_us: Vec<u128> = Vec::with_capacity(40);
    for i in 0..40 {
        let cid = cids[i % cids.len()].clone();
        let t0 = Instant::now();
        h.send(Msg::SelectConversation(cid));
        let _ = h.take_damage(w);
        times_us.push(t0.elapsed().as_micros());
    }
    times_us.sort_unstable();
    let p50_ms = times_us[times_us.len() / 2] as f64 / 1000.0;
    let p95_ms = times_us[(times_us.len() * 95) / 100] as f64 / 1000.0;
    eprintln!("[aizu-bench] conversation-switch build+layout p50={p50_ms:.2}ms p95={p95_ms:.2}ms (n=40)");
    assert!(p95_ms < 50.0, "unexpectedly slow layout p95={p95_ms:.2}ms");
}

#[test]
fn quick_switcher_arrows_escape_and_window_activation() {
    let (mut h, w) = demo_harness();

    // Window focus tracks compositor activation (not just suspended).
    h.window_state(w, aizome_kit::WindowState { activated: false, suspended: false, ..Default::default() });
    assert!(!h.program().state.window_focused);
    h.window_state(w, aizome_kit::WindowState { activated: true, suspended: false, ..Default::default() });
    assert!(h.program().state.window_focused);

    // Quick switcher ArrowDown / ArrowUp work while search field is focused, and Escape closes it.
    h.send(Msg::OpenQuickSwitcher);
    assert!(matches!(h.program().state.overlay, Overlay::QuickSwitcher { selected: 0, .. }));
    let qs_input = h.find_id(w, "quick-switcher-input").expect("quick-switcher-input mounted");
    h.click(w, qs_input.center());
    h.named(w, NamedKey::ArrowDown, Modifiers::NONE);
    assert!(matches!(h.program().state.overlay, Overlay::QuickSwitcher { selected: 1, .. }));
    h.named(w, NamedKey::ArrowUp, Modifiers::NONE);
    assert!(matches!(h.program().state.overlay, Overlay::QuickSwitcher { selected: 0, .. }));
    h.named(w, NamedKey::Escape, Modifiers::NONE);
    assert!(matches!(h.program().state.overlay, Overlay::None));

    // Global Escape dismisses overlays even without a focused text field.
    h.send(Msg::OpenSettings(SettingsTab::Appearance));
    assert!(matches!(h.program().state.overlay, Overlay::Settings { .. }));
    h.named(w, NamedKey::Escape, Modifiers::NONE);
    assert!(matches!(h.program().state.overlay, Overlay::None));
}

#[test]
fn group_call_multi_participant_stage_and_active_banner() {
    let (mut h, w) = demo_harness();
    let group_id = h
        .program()
        .state
        .conversations
        .iter()
        .find(|c| c.kind == aizu_protocol::ConversationKind::Group)
        .expect("demo group conversation")
        .id
        .clone();

    h.send(Msg::SelectConversation(group_id.clone()));

    // Active group call banner renders when an active era is advertised.
    h.send(Msg::CoreEvent {
        core_gen: h.program().state.core_gen,
        event: aizu_protocol::CoreEvent::GroupCallActive {
            conversation_id: group_id.clone(),
            era_id: Some("era-demo-1".into()),
        },
    });
    assert!(h.texts(w).iter().any(|t| t.contains("Group call in progress")));

    // Joining/starting a group video call mounts the multi-participant stage.
    h.send(Msg::StartVideoCall(group_id.clone()));
    let call_id = h.program().state.active_call.as_ref().expect("active group call").call_id;
    assert!(h.program().state.active_call.as_ref().unwrap().is_group_call);
    assert_eq!(h.program().state.active_call.as_ref().unwrap().participants.len(), 3);

    h.send(Msg::DemoCallConnected(call_id));
    assert_eq!(h.program().state.active_call.as_ref().unwrap().phase, aizu_protocol::CallPhase::Connected);
    assert!(h.program().state.participant_video_frames.contains_key(&0x20));
    assert!(h.texts(w).iter().any(|t| t.contains("3 in call")));

    // Toggle expand, mute, and leave cleanly.
    h.send(Msg::ToggleVideoCallExpanded);
    assert!(h.program().state.video_call_expanded);
    h.send(Msg::ToggleCallMute);
    assert!(h.program().state.active_call.as_ref().unwrap().muted);

    // Screen sharing toggle & Call Devices picker work cleanly on active calls.
    h.send(Msg::ToggleCallScreenShare);
    assert!(h.program().state.active_call.as_ref().unwrap().screen_sharing);
    h.send(Msg::OpenCallDevices);
    assert!(matches!(h.program().state.overlay, Overlay::CallDevices { .. }));
    h.send(Msg::SelectMediaDevice {
        kind: aizu_protocol::MediaDeviceKind::AudioInput,
        device_id: Some("demo-mic-1".into()),
    });
    assert_eq!(
        h.program().state.media_devices.as_ref().unwrap().selected_audio_input.as_deref(),
        Some("demo-mic-1")
    );
    h.send(Msg::CloseOverlay);

    h.send(Msg::HangupCall(call_id));
    assert!(h.program().state.active_call.is_none());
    assert!(h.program().state.participant_video_frames.is_empty());
}

#[test]
fn new_chat_rich_text_mentions_forwarding_and_voice_notes() {
    let (mut h, w) = demo_harness();

    // 1. Create a new Group via New Chat modal
    let first_dm = h
        .program()
        .state
        .conversations
        .iter()
        .find(|c| c.kind == aizu_protocol::ConversationKind::Private && !c.is_note_to_self)
        .expect("demo private chat")
        .id
        .clone();
    h.send(Msg::OpenNewChat);
    h.send(Msg::NewChatTab(1));
    h.send(Msg::NewChatGroupNameChanged("Field Ops".into()));
    h.send(Msg::NewChatToggleMember(first_dm.clone()));
    h.send(Msg::NewChatSubmit);
    let grp_id = h.program().state.active_conversation_id.clone().expect("active group");
    assert_eq!(h.program().state.active_conversation().unwrap().title, "Field Ops");

    // 2. Rename group in Inspector
    h.send(Msg::StartGroupRename);
    h.send(Msg::GroupRenameChanged("Field Ops Alpha".into()));
    h.send(Msg::CommitGroupRename(grp_id));
    assert_eq!(h.program().state.active_conversation().unwrap().title, "Field Ops Alpha");

    // 3. Send message with @mention + bold + spoiler, then click to reveal spoiler
    h.send(Msg::InsertMention {
        display_name: "Elena Rostova".into(),
        aci: "demo-aci-elena".into(),
    });
    let current = h.program().state.composer.text().to_owned();
    h.program_mut()
        .state
        .composer
        .set_text(&format!("{current}**urgent** ||topsecret||"));
    h.send(Msg::ComposerSubmit);
    let sent = h.program().state.active_messages().last().expect("sent rich msg").clone();
    assert_eq!(sent.body_ranges.len(), 3);
    assert!(h.texts(w).iter().any(|t| t.contains("@Elena Rostova")));
    h.send(Msg::RevealSpoiler(sent.id.clone()));
    assert!(h.program().state.revealed_spoilers.contains(&sent.id));

    // 4. Forward message to another conversation
    h.send(Msg::OpenForwardMessage(sent.id.clone()));
    assert!(matches!(h.program().state.overlay, Overlay::ForwardMessage { .. }));
    h.send(Msg::ConfirmForwardMessage {
        message_id: sent.id,
        target_conversation_id: first_dm.clone(),
    });
    assert_eq!(h.program().state.active_conversation_id.as_deref(), Some(first_dm.as_str()));

    // 5. Record and send a voice note, then toggle inline playback
    h.send(Msg::StartVoiceRecording);
    assert!(h.program().state.voice_recording.active);
    h.send(Msg::FinishVoiceRecording);
    assert!(!h.program().state.voice_recording.active);
    let vn = h.program().state.active_messages().last().expect("voice note msg").clone();
    assert!(vn.attachments.first().is_some_and(|a| a.is_voice_note));
    h.send(Msg::ToggleVoicePlayback { message_id: vn.id.clone(), attachment_index: 0 });
    assert!(h.program().state.voice_playback.as_ref().is_some_and(|p| p.playing));
    h.send(Msg::ToggleVoicePlayback { message_id: vn.id, attachment_index: 0 });
    assert!(h.program().state.voice_playback.as_ref().is_some_and(|p| !p.playing));

    // 6. Conversation switch clears composer mentions & group rename draft, while
    // an in-progress voice recording still delivers to the chat where it started.
    let other_cid = h
        .program()
        .state
        .conversations
        .iter()
        .find(|c| c.id != first_dm)
        .expect("second demo chat")
        .id
        .clone();
    h.send(Msg::InsertMention {
        display_name: "Elena Rostova".into(),
        aci: "demo-aci-elena".into(),
    });
    h.send(Msg::StartGroupRename);
    h.send(Msg::StartVoiceRecording);
    assert!(!h.program().state.active_mentions.is_empty());
    assert!(h.program().state.group_rename_draft.is_some());

    h.send(Msg::SelectConversation(other_cid.clone()));
    assert!(h.program().state.active_mentions.is_empty());
    assert!(h.program().state.group_rename_draft.is_none());

    let before_first = h.program().state.messages.get(&first_dm).map_or(0, Vec::len);
    let before_other = h.program().state.messages.get(&other_cid).map_or(0, Vec::len);
    h.send(Msg::FinishVoiceRecording);
    assert_eq!(h.program().state.messages.get(&first_dm).map_or(0, Vec::len), before_first + 1);
    assert_eq!(h.program().state.messages.get(&other_cid).map_or(0, Vec::len), before_other);

    // 7. A spoiler covering an @mention produces both Mention + Spoiler ranges and renders cleanly!
    h.send(Msg::InsertMention {
        display_name: "SecretPerson".into(),
        aci: "demo-aci-secret".into(),
    });
    h.program_mut()
        .state
        .composer
        .set_text("||@SecretPerson||");
    h.send(Msg::ComposerSubmit);
    let spoiler_mention = h.program().state.active_messages().last().expect("spoiler mention").clone();
    assert!(spoiler_mention.body_ranges.iter().any(|r| r.kind == aizu_protocol::BodyRangeKind::Mention));
    assert!(spoiler_mention.body_ranges.iter().any(|r| r.kind == aizu_protocol::BodyRangeKind::Spoiler));
    assert!(!h.texts(w).iter().any(|t| t.contains("SecretPerson")));
    h.render(w, 1.0);
    h.send(Msg::RevealSpoiler(spoiler_mention.id.clone()));
    assert!(h.program().state.revealed_spoilers.contains(&spoiler_mention.id));
    h.render(w, 1.0);
}

#[test]
fn timeline_scroll_wheel_moves_up_and_preserves_position_across_banners_and_overlays() {
    let (mut h, w) = demo_harness();
    let cid = h.program().state.active_conversation_id.clone().expect("active demo convo");
    // Append enough messages so the timeline overflows vertically well past one viewport.
    for i in 0..30 {
        h.program_mut().state.composer.set_text(&format!("Scroll history message #{i:02}"));
        h.send(Msg::ComposerSubmit);
    }
    h.render(w, 1.0);
    assert!(
        h.program().state.scroll_edges.overflow_y,
        "timeline must overflow vertically with 30+ messages"
    );
    assert!(
        h.program().state.scroll_edges.at_bottom,
        "timeline should start pinned at bottom"
    );

    let timeline_rect = h.find_id(w, "timeline").expect("timeline scroll view rect");
    let center = Point::new(
        (timeline_rect.x0 + timeline_rect.x1) * 0.5,
        (timeline_rect.y0 + timeline_rect.y1) * 0.5,
    );
    let newest_id = h.program().state.active_messages().last().expect("newest msg").id.clone();
    let newest_before = h.find_id(w, &format!("msg-{newest_id}")).expect("newest msg rect");

    // Scroll UP with the mouse wheel (negative y delta moves viewport up toward older messages).
    for _ in 0..5 {
        h.scroll(w, center, Vec2::new(0.0, -120.0));
    }
    h.render(w, 1.0);

    assert!(
        !h.program().state.scroll_edges.at_bottom,
        "scrolling up with mouse wheel must NOT snap back to bottom"
    );
    assert!(
        h.find(w, "Latest").is_some(),
        "floating Latest jump pill should appear while scrolled up"
    );
    let newest_after_scroll = h.find_id(w, &format!("msg-{newest_id}")).expect("newest msg rect after scroll");
    assert!(
        newest_after_scroll.y0 > newest_before.y0 + 100.0,
        "newest message must move downward as viewport scrolls up (before={}, after={})",
        newest_before.y0,
        newest_after_scroll.y0
    );

    // Continued upward mouse wheel scrolling while the floating Latest jump pill is mounted
    // must keep moving upward toward earlier messages (overlay container must not swallow scroll).
    for _ in 0..4 {
        h.scroll(w, center, Vec2::new(0.0, -120.0));
    }
    h.render(w, 1.0);
    let newest_after_more = h.find_id(w, &format!("msg-{newest_id}")).expect("newest msg rect after more scroll");
    assert!(
        newest_after_more.y0 > newest_after_scroll.y0 + 100.0,
        "scrolling further up while Latest pill is visible must continue scrolling (prev={}, next={})",
        newest_after_scroll.y0,
        newest_after_more.y0
    );

    // Showing/dismissing a status banner, toggling inspector, and opening/closing overlays
    // must NOT remount the timeline scroll view or snap back to the bottom!
    h.send(Msg::CopyMessageText("Copied!".into()));
    h.render(w, 1.0);
    assert!(!h.program().state.scroll_edges.at_bottom, "status banner must preserve scroll position");
    h.send(Msg::DismissBanner);
    h.render(w, 1.0);
    assert!(!h.program().state.scroll_edges.at_bottom, "dismissing banner must preserve scroll position");

    h.send(Msg::ToggleInspector);
    h.render(w, 1.0);
    assert!(!h.program().state.scroll_edges.at_bottom, "opening inspector must preserve scroll position");
    h.send(Msg::ToggleInspector);
    h.render(w, 1.0);
    assert!(!h.program().state.scroll_edges.at_bottom, "closing inspector must preserve scroll position");

    h.send(Msg::OpenGlobalSearch);
    h.render(w, 1.0);
    h.send(Msg::CloseOverlay);
    h.render(w, 1.0);
    assert!(!h.program().state.scroll_edges.at_bottom, "closing overlay must preserve scroll position");

    // Clicking the floating Latest pill snaps cleanly back to the bottom.
    assert!(h.click_text(w, "Latest"), "floating Latest pill must be clickable");
    h.render(w, 1.0);
    assert!(h.program().state.scroll_edges.at_bottom, "clicking Latest must return to bottom");
    let _ = cid;
}

#[test]
fn addresses_in_messages_open_in_the_browser_from_any_of_their_lines() {
    const URL: &str = "https://x.com/_Sentrytower/status/2131099205452153120?a=sBI0jnA7nVT8ffcw2CA&s=20";
    let (mut h, w) = demo_harness();
    let cid = h.program().state.active_conversation_id.clone().expect("active chat");
    // An incoming message and one with formatting of its own.
    let messages = h.program_mut().state.messages.get_mut(&cid).expect("messages");
    let incoming = |m: &&aizu_protocol::WireMessage| m.kind == aizu_protocol::MessageKind::Incoming;
    let mut msg = messages.iter().find(incoming).expect("an incoming message").clone();
    (msg.quote, msg.attachments, msg.link_previews) = (None, vec![], vec![]);
    msg.id = "link-plain".into();
    msg.body = format!("the thing I've been working on: {URL}");
    messages.push(msg.clone());
    msg.id = "link-bold".into();
    msg.body_ranges = vec![aizu_protocol::WireBodyRange {
        start: 0,
        length: 9,
        kind: aizu_protocol::BodyRangeKind::Bold,
        mention_aci: None,
        mention_name: None,
    }];
    messages.push(msg);
    h.send(Msg::JumpToBottom);
    h.render(w, 1.0);

    for id in ["link-plain", "link-bold"] {
        let bubble = h.find_id(w, &format!("msg-{id}")).expect("the message");
        let lines: Vec<Rect> = h
            .inspected(w)
            .iter()
            .flat_map(|e| e["parts"].as_array().cloned().unwrap_or_default())
            .filter(|part| part["name"] == URL)
            .map(|part| {
                let r: Vec<f64> = part["rect"].as_array().unwrap().iter().map(|v| v.as_f64().unwrap()).collect();
                Rect::from_origin_size((r[0], r[1]), (r[2], r[3]))
            })
            .filter(|r| bubble.contains(r.center()))
            .collect();
        assert!(lines.len() >= 2, "the address wraps in {id}: {lines:?}");
        for line in lines {
            h.platform.opened_urls.clear();
            h.click(w, line.center());
            assert_eq!(h.platform.opened_urls, [URL], "{id} at {line:?}");
        }
    }
    let snap_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/aizu-snapshots");
    std::fs::create_dir_all(&snap_dir).expect("create snapshot dir");
    h.save_png(w, snap_dir.join("09-links-night.png"), 2.0);
}

#[test]
fn caption_links_open_and_copy_link_updates_clipboard() {
    let (mut h, w) = demo_harness();
    let cid = h.program().state.active_conversation_id.clone().expect("active chat");
    let messages = h.program_mut().state.messages.get_mut(&cid).expect("messages");
    let mut msg = messages.last().expect("msg").clone();
    msg.id = "caption-link-msg".into();
    msg.body = String::new();
    msg.body_ranges.clear();
    msg.quote = None;
    msg.link_previews.clear();
    msg.attachments = vec![aizu_protocol::WireAttachment {
        index: 0,
        content_type: "image/png".into(),
        file_name: Some("shot.png".into()),
        size: 1024,
        width: Some(120),
        height: Some(80),
        caption: Some("Released at https://sekka.computer/ and https://aizome.computer/".into()),
        is_voice_note: false,
        duration_ms: None,
        path: None,
        thumbnail_path: None,
        local_key: None,
        version: None,
        pending: false,
        blur_hash: None,
    }];
    messages.push(msg);
    h.send(Msg::JumpToBottom);
    h.render(w, 1.0);
    assert_eq!(h.check_frame_exact(w, 1.0).differing_pixels, 0);

    let bubble = h.find_id(w, "msg-caption-link-msg").expect("caption bubble");
    for url in ["https://sekka.computer/", "https://aizome.computer/"] {
        let rect = h
            .inspected(w)
            .iter()
            .flat_map(|e| e["parts"].as_array().cloned().unwrap_or_default())
            .filter(|part| part["name"] == url)
            .map(|part| {
                let r: Vec<f64> = part["rect"].as_array().unwrap().iter().map(|v| v.as_f64().unwrap()).collect();
                Rect::from_origin_size((r[0], r[1]), (r[2], r[3]))
            })
            .find(|r| bubble.contains(r.center()))
            .unwrap_or_else(|| panic!("caption link rect for {url}"));
        h.move_to(w, rect.center());
        assert_eq!(h.check_frame_exact(w, 1.0).differing_pixels, 0);
        h.platform.opened_urls.clear();
        h.click(w, rect.center());
        assert_eq!(h.platform.opened_urls, [url]);
    }

    h.send(Msg::CopyLink("https://sekka.computer/".into()));
    assert_eq!(h.platform.clipboard.as_deref(), Some("https://sekka.computer/"));
    assert!(
        h.program()
            .state
            .status_banner
            .as_ref()
            .is_some_and(|(txt, is_err)| !is_err && txt.contains("link"))
    );
}
