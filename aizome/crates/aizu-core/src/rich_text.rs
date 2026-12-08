//! Pure-Rust Signal rich text (`BodyRange` formatting + `@mention` U+FFFC UTF-16 offsets)
//! and `SyncMessage::Contacts` length-delimited stream parser.

use aizu_protocol::{BodyRangeKind, WireBodyRange};
use prost::Message as _;
use serde_json::{Value, json};

use crate::proto::signalservice::{self, BodyRange, ContactDetails};

/// Signal's mention placeholder character (`U+FFFC`, Object Replacement Character).
pub const MENTION_PLACEHOLDER: char = '\u{FFFC}';

/// One parsed contact entry from a `SyncMessage::Contacts` binary stream.
#[derive(Debug, Clone)]
pub struct SyncedContactEntry {
    pub details: ContactDetails,
    pub avatar_bytes: Option<Vec<u8>>,
}

/// Read an unsigned base-128 protobuf varint from `buf[pos..]`.
fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        if shift == 63 && b > 1 {
            return None;
        }
        *pos += 1;
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

/// Parse Signal's length-delimited `SyncMessage::Contacts` blob into `ContactDetails` + optional inline avatar bytes.
/// Wire format (per Signal-Desktop `ContactBuffer` / `DelimitedStream.node.ts:129`):
/// Repeated `[varint(contact_len)][ContactDetails bytes][optional avatar_len bytes if avatar.length > 0]`.
/// Returns `Err` on any truncated frame, corrupt protobuf, or truncated inline avatar so callers
/// NEVER treat a partial prefix as a complete contacts sync (Round 21 M7).
pub fn parse_contacts_sync_stream(bytes: &[u8]) -> Result<Vec<SyncedContactEntry>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let len_u64 = read_varint(bytes, &mut pos)
            .ok_or_else(|| format!("truncated contact frame length varint at byte {pos}"))?;
        let len = usize::try_from(len_u64)
            .map_err(|_| format!("contact frame length overflow ({len_u64}) at byte {pos}"))?;
        if len == 0 || pos.checked_add(len).is_none_or(|end| end > bytes.len()) {
            return Err(format!(
                "invalid or truncated contact frame length {len} at byte {pos} (total {} bytes)",
                bytes.len()
            ));
        }
        let details = ContactDetails::decode(&bytes[pos..pos + len])
            .map_err(|e| format!("corrupt ContactDetails frame at byte {pos}: {e}"))?;
        pos += len;

        let avatar_bytes = if let Some(av) = &details.avatar
            && let Some(av_len) = av.length
            && av_len > 0
        {
            let av_len = av_len as usize;
            if pos.checked_add(av_len).is_some_and(|end| end <= bytes.len()) {
                let slice = bytes[pos..pos + av_len].to_vec();
                pos += av_len;
                Some(slice)
            } else {
                return Err(format!(
                    "truncated contact avatar ({av_len} bytes needed at byte {pos}, total {} bytes)",
                    bytes.len()
                ));
            }
        } else {
            None
        };
        out.push(SyncedContactEntry {
            details,
            avatar_bytes,
        });
    }
    Ok(out)
}

/// Convert incoming protobuf `BodyRange` entries into Signal-Desktop-compatible JSON objects.
/// Matches Desktop `processDataMessage.preload.ts:781`: an omitted `start` defaults to UTF-16 offset `0`.
pub fn proto_body_ranges_to_json(ranges: &[BodyRange]) -> Vec<Value> {
    ranges
        .iter()
        .filter_map(|r| {
            let start = r.start.unwrap_or(0);
            let length = r.length.filter(|&l| l > 0)?;
            match &r.associated_value {
                Some(signalservice::body_range::AssociatedValue::MentionAci(aci)) => Some(json!({
                    "start": start,
                    "length": length,
                    "mentionAci": aci.to_lowercase(),
                })),
                Some(signalservice::body_range::AssociatedValue::MentionAciBinary(bin))
                    if bin.len() == 16 =>
                {
                    uuid::Uuid::from_slice(bin).ok().map(|u| {
                        json!({
                            "start": start,
                            "length": length,
                            "mentionAci": u.hyphenated().to_string(),
                        })
                    })
                }
                Some(signalservice::body_range::AssociatedValue::Style(style)) if *style > 0 => {
                    Some(json!({
                        "start": start,
                        "length": length,
                        "style": style,
                    }))
                }
                _ => None,
            }
        })
        .collect()
}

/// Build Signal wire body + `Vec<BodyRange>` + DB JSON `bodyRanges` from composer text and
/// selected `(display_name, aci)` mentions.
///
/// Supports lightweight inline style syntax:
/// - `**bold**` -> `Bold`
/// - `~~strike~~` -> `Strikethrough`
/// - `||spoiler||` -> `Spoiler`
/// - `` `code` `` -> `Monospace`
/// - `*italic*` -> `Italic`
///
/// And replaces each `@DisplayName` matching `mentions` with `U+FFFC` + a `MentionAci` `BodyRange`
/// using exact UTF-16 code-unit offsets (matching Signal iOS/Android/Desktop).
fn is_style_delim_byte(b: u8) -> bool {
    matches!(b, b'|' | b'*' | b'~' | b'`')
}

/// Find the byte offset of the matching closing `delim` in `s`:
/// - When `delim != "`"`, skips over backslash-escaped delimiter characters (odd run of `\` before
///   `|`, `*`, `~`, or `` ` ``) so literal delimiters inside a styled span (e.g. `||A\|\|secret||`,
///   Round 21 H7) NEVER prematurely close the enclosing spoiler/bold/italic/strikethrough span!
/// - When `delim != "`"`, also skips over unescaped paired backtick code spans (`` `...` ``) so
///   literal delimiters inside monospace code (e.g. `` ||`a || b`|| ``) NEVER prematurely close an
///   outer span (Round 20 H11)!
/// - When `delim == "*"`, also skips nested `**` bold delimiters.
fn find_closing_delim(s: &str, delim: &str) -> Option<usize> {
    if delim == "`" {
        return s.find('`');
    }
    let bytes = s.as_bytes();
    let dbytes = delim.as_bytes();
    let mut j = 0usize;
    while j + dbytes.len() <= bytes.len() {
        if bytes[j] == b'\\' {
            let mut bs = 0usize;
            while j + bs < bytes.len() && bytes[j + bs] == b'\\' {
                bs += 1;
            }
            if j + bs < bytes.len() && is_style_delim_byte(bytes[j + bs]) {
                if bs % 2 == 1 {
                    // Odd run of backslashes escapes the following delimiter byte.
                    j += bs + 1;
                } else {
                    // Even run of backslashes leaves the following delimiter byte active.
                    j += bs;
                }
                continue;
            }
            j += bs;
            continue;
        }
        if bytes[j] == b'`' {
            // Skip over paired inline code span `` `...` `` if a closing backtick exists.
            if let Some(rel_close) = s[j + 1..].find('`') {
                j = j + 1 + rel_close + 1;
                continue;
            }
            j += 1;
            continue;
        }
        if delim == "*" && bytes[j] == b'*' {
            if j + 1 < bytes.len() && bytes[j + 1] == b'*' {
                j += 2;
                continue;
            }
            return Some(j);
        }
        if delim == "**"
            && j + 2 < bytes.len()
            && bytes[j] == b'*'
            && bytes[j + 1] == b'*'
            && bytes[j + 2] == b'*'
            && s.starts_with('*')
            && !s.starts_with("**")
        {
            j += 1;
            continue;
        }
        if &bytes[j..j + dbytes.len()] == dbytes {
            return Some(j);
        }
        j += 1;
    }
    None
}

/// Render a privacy-safe OS notification preview from a message's `body` + UTF-16 `body_ranges`,
/// matching Signal-Desktop `getNotificationTextForMessage.preload.ts:71` + `BodyRange.std.ts:631`:
/// - Replaces every `BodyRangeKind::Spoiler` span with `"■■■■"` so OS notifications NEVER disclose
///   hidden spoiler text (Round 20 H9).
/// - Outside spoiler spans, replaces `U+FFFC` mention placeholders with `@DisplayName`.
pub fn format_notification_body(body: &str, ranges: &[WireBodyRange]) -> String {
    if body.is_empty() || ranges.is_empty() {
        return body.to_owned();
    }
    let total_u16 = body.encode_utf16().count() as u32;
    let mut spoilers: Vec<(u32, u32)> = Vec::new();
    let mut mentions: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    for r in ranges {
        if r.length == 0 || r.start >= total_u16 {
            continue;
        }
        let end = r.start.saturating_add(r.length).min(total_u16);
        match r.kind {
            BodyRangeKind::Spoiler => spoilers.push((r.start, end)),
            BodyRangeKind::Mention => {
                if let Some(name) = r
                    .mention_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                {
                    let clean = name.trim_start_matches('@');
                    mentions.insert(r.start, format!("@{clean}"));
                }
            }
            _ => {}
        }
    }
    if spoilers.is_empty() && mentions.is_empty() {
        return body.to_owned();
    }
    spoilers.sort_unstable();
    let mut merged_spoilers: Vec<(u32, u32)> = Vec::with_capacity(spoilers.len());
    for (s, e) in spoilers {
        if let Some(last) = merged_spoilers.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged_spoilers.push((s, e));
        }
    }
    let mut out = String::with_capacity(body.len());
    let mut u16_pos = 0u32;
    let mut sp_idx = 0usize;
    let mut in_spoiler = false;
    for ch in body.chars() {
        let ch_len = ch.len_utf16() as u32;
        while sp_idx < merged_spoilers.len() && merged_spoilers[sp_idx].1 <= u16_pos {
            sp_idx += 1;
            in_spoiler = false;
        }
        if sp_idx < merged_spoilers.len()
            && u16_pos >= merged_spoilers[sp_idx].0
            && u16_pos < merged_spoilers[sp_idx].1
        {
            if !in_spoiler {
                out.push_str("■■■■");
                in_spoiler = true;
            }
        } else {
            in_spoiler = false;
            if ch == MENTION_PLACEHOLDER
                && let Some(m) = mentions.get(&u16_pos)
            {
                out.push_str(m);
            } else {
                out.push(ch);
            }
        }
        u16_pos += ch_len;
    }
    out
}

/// Recursively encode `input` into `out` + UTF-16 `BodyRange`s, supporting nested styles (e.g.
/// `**bold ||spoiler||**`), backslash-escaped literal delimiters (e.g. `||A\|\|secret||`), and
/// `@DisplayName` mentions.
fn encode_rich_text_into(
    input: &str,
    sorted_mentions: &[(&str, &str)],
    out: &mut String,
    ranges: &mut Vec<BodyRange>,
    utf16_pos: &mut u32,
    depth: u8,
    followed_by_delim: bool,
) {
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let rest = &input[i..];

        // 0. Backslash runs immediately preceding a style delimiter byte (`|`, `*`, `~`, `` ` ``)
        //    or immediately preceding this span's closing delimiter (`followed_by_delim`):
        //    - Odd run (2q + 1) before a delimiter byte escapes that delimiter byte as literal text
        //      and emits q literal backslashes + the delimiter byte.
        //    - Even run (2q) before a delimiter byte (or at the end of a styled span) emits q
        //      literal backslashes and leaves the following delimiter active.
        //    - Any backslash run NOT before a delimiter byte is left 100% untouched (`C:\Users\name`).
        if bytes[i] == b'\\' {
            let mut bs = 0usize;
            while i + bs < bytes.len() && bytes[i + bs] == b'\\' {
                bs += 1;
            }
            if i + bs < bytes.len() && is_style_delim_byte(bytes[i + bs]) {
                let emit_bs = bs / 2;
                for _ in 0..emit_bs {
                    out.push('\\');
                }
                *utf16_pos += emit_bs as u32;
                if bs % 2 == 1 {
                    let delim_ch = bytes[i + bs] as char;
                    out.push(delim_ch);
                    *utf16_pos += 1;
                    i += bs + 1;
                } else {
                    i += bs;
                }
                continue;
            }
            if followed_by_delim && i + bs == bytes.len() && bs % 2 == 0 {
                let emit_bs = bs / 2;
                for _ in 0..emit_bs {
                    out.push('\\');
                }
                *utf16_pos += emit_bs as u32;
                i += bs;
                continue;
            }
            for _ in 0..bs {
                out.push('\\');
            }
            *utf16_pos += bs as u32;
            i += bs;
            continue;
        }

        // 1. Check for @Mention token.
        if rest.starts_with('@') {
            let after_at = &rest[1..];
            if let Some((name, aci)) = sorted_mentions.iter().find(|(n, _)| {
                if !after_at.starts_with(*n) {
                    return false;
                }
                let next_ch = after_at[n.len()..].chars().next();
                next_ch.is_none_or(|c| !c.is_alphanumeric() && c != '_')
            }) {
                out.push(MENTION_PLACEHOLDER);
                ranges.push(BodyRange {
                    start: Some(*utf16_pos),
                    length: Some(1),
                    associated_value: Some(signalservice::body_range::AssociatedValue::MentionAci(
                        aci.to_lowercase(),
                    )),
                });
                *utf16_pos += 1;
                i += 1 + name.len();
                continue;
            }
        }

        // 2. Check for inline style delimiters: **, ~~, ||, `, *
        let prev_char = input[..i].chars().next_back();
        let style_match: Option<(&str, i32)> = if depth >= 6 {
            None
        } else if rest.starts_with("**") {
            Some(("**", signalservice::body_range::Style::Bold as i32))
        } else if rest.starts_with("~~") {
            Some(("~~", signalservice::body_range::Style::Strikethrough as i32))
        } else if rest.starts_with("||") {
            Some(("||", signalservice::body_range::Style::Spoiler as i32))
        } else if rest.starts_with('`') {
            Some(("`", signalservice::body_range::Style::Monospace as i32))
        } else if rest.starts_with('*') && prev_char.is_none_or(|c| !c.is_alphanumeric()) {
            Some(("*", signalservice::body_range::Style::Italic as i32))
        } else {
            None
        };

        if let Some((delim, style_val)) = style_match {
            let inner_start = i + delim.len();
            if inner_start < input.len()
                && let Some(rel_end) = find_closing_delim(&input[inner_start..], delim)
                && rel_end > 0
            {
                let inner = &input[inner_start..inner_start + rel_end];
                let after_close = input[inner_start + rel_end + delim.len()..].chars().next();
                // Keep delimiter matching conservative so plain expressions like
                // `2*3 + 4*5` or `a || b || c` are never corrupted.
                let valid = if delim == "*" {
                    !inner.starts_with(char::is_whitespace)
                        && !inner.ends_with(char::is_whitespace)
                        && !inner.contains('\n')
                        && after_close.is_none_or(|c| !c.is_alphanumeric())
                } else if delim == "`" {
                    !inner.contains("\n\n")
                } else {
                    !inner.starts_with(char::is_whitespace)
                        && !inner.ends_with(char::is_whitespace)
                        && !inner.contains("\n\n")
                };
                if valid {
                    let start_u16 = *utf16_pos;
                    if delim == "`" {
                        let len_u16 = inner.encode_utf16().count() as u32;
                        out.push_str(inner);
                        *utf16_pos += len_u16;
                    } else {
                        encode_rich_text_into(
                            inner,
                            sorted_mentions,
                            out,
                            ranges,
                            utf16_pos,
                            depth + 1,
                            true,
                        );
                    }
                    let len_u16 = utf16_pos.saturating_sub(start_u16);
                    if len_u16 > 0 {
                        ranges.push(BodyRange {
                            start: Some(start_u16),
                            length: Some(len_u16),
                            associated_value: Some(signalservice::body_range::AssociatedValue::Style(
                                style_val,
                            )),
                        });
                    }
                    i = inner_start + rel_end + delim.len();
                    continue;
                }
            }
        }

        // 3. Regular UTF-8 char.
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        *utf16_pos += ch.len_utf16() as u32;
        i += ch.len_utf8();
    }
}

pub fn encode_outbound_rich_text(
    input: &str,
    mentions: &[(String, String)],
) -> (String, Vec<BodyRange>, Vec<Value>) {
    let mut out = String::with_capacity(input.len());
    let mut ranges: Vec<BodyRange> = Vec::new();
    let mut utf16_pos: u32 = 0;

    // Sort mentions longest-first so `@Alice Smith` wins over `@Alice`.
    let mut sorted_mentions: Vec<(&str, &str)> = mentions
        .iter()
        .filter(|(name, aci)| !name.is_empty() && !aci.is_empty())
        .map(|(n, a)| (n.as_str(), a.as_str()))
        .collect();
    sorted_mentions.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

    encode_rich_text_into(
        input,
        &sorted_mentions,
        &mut out,
        &mut ranges,
        &mut utf16_pos,
        0,
        false,
    );

    // Coalesce immediately adjacent/overlapping `Monospace` ranges (e.g. produced when decoding a
    // spoiler/bold span inside a monospace run as `` `code `||`secret`||` end` ``) so round-trip
    // editing emits a single clean `Monospace` span matching Desktop, while NEVER coalescing
    // separate `Spoiler` spans (which carry distinct reveal IDs).
    let mono_val = Some(signalservice::body_range::AssociatedValue::Style(
        signalservice::body_range::Style::Monospace as i32,
    ));
    let mut coalesced: Vec<BodyRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if r.associated_value == mono_val
            && let (Some(rs), Some(rl)) = (r.start, r.length)
            && let Some(prev) = coalesced.iter_mut().rev().find(|p| {
                p.associated_value == mono_val
                    && p.start.zip(p.length).is_some_and(|(ps, pl)| {
                        let pe = ps.saturating_add(pl);
                        rs <= pe && ps <= rs.saturating_add(rl)
                    })
            })
        {
            let ps = prev.start.unwrap_or(0);
            let pe = ps.saturating_add(prev.length.unwrap_or(0));
            let new_start = ps.min(rs);
            let new_end = pe.max(rs.saturating_add(rl));
            prev.start = Some(new_start);
            prev.length = Some(new_end.saturating_sub(new_start));
            continue;
        }
        coalesced.push(r);
    }

    let db_json = proto_body_ranges_to_json(&coalesced);
    (out, coalesced, db_json)
}

/// Reconstruct editable inline-markdown + `@DisplayName` composer text and `(display_name, aci)`
/// mention mappings from a message's stored `body` + UTF-16 `body_ranges` so editing a single word
/// preserves untouched `@mentions` (disambiguating colliding display names across distinct ACIs!)
/// and nested/overlapping inline formatting (`**bold**`, `*italic*`, `~~strike~~`, `||spoiler||`,
/// `` `code` ``) across the revision!
pub fn decode_rich_text_for_editing(
    body: &str,
    ranges: &[WireBodyRange],
) -> (String, Vec<(String, String)>) {
    // Do NOT short-circuit when `ranges.is_empty()` (Round 22 M3): even plain Desktop messages
    // containing literal delimiters like `**/src/**` or `||raw||` MUST escape those delimiters
    // before editing so re-encoding does not strip them or manufacture unintended formatting!
    let mut raw_mentions: Vec<(u32, String, String)> = Vec::new();
    let mut style_spans: Vec<(u32, u32, &'static str)> = Vec::new();
    let total_u16 = body.encode_utf16().count() as u32;

    for r in ranges {
        let start = r.start;
        let end = start.saturating_add(r.length);
        if r.length == 0 || start >= total_u16 || end > total_u16 {
            continue;
        }
        match r.kind {
            BodyRangeKind::Mention => {
                if let Some(ref aci) = r.mention_aci
                    && !aci.is_empty()
                {
                    let raw_name = r
                        .mention_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|n| !n.is_empty())
                        .unwrap_or(aci.as_str());
                    let display = raw_name.trim_start_matches('@').to_owned();
                    let aci_low = aci.to_lowercase();
                    raw_mentions.push((start, display, aci_low));
                }
            }
            BodyRangeKind::Bold => style_spans.push((start, end, "**")),
            BodyRangeKind::Italic => style_spans.push((start, end, "*")),
            BodyRangeKind::Spoiler => style_spans.push((start, end, "||")),
            BodyRangeKind::Strikethrough => style_spans.push((start, end, "~~")),
            BodyRangeKind::Monospace => style_spans.push((start, end, "`")),
        }
    }

    // Disambiguate colliding display names targeting distinct ACIs (e.g. two different `@Alex`
    // members in one group message) so re-encoding NEVER redirects one person's mention to the other!
    let mut acis_by_name: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for (_, display, aci_low) in &raw_mentions {
        let list = acis_by_name.entry(display.clone()).or_default();
        if !list.iter().any(|a| a == aci_low) {
            list.push(aci_low.clone());
        }
    }
    let mut mention_at_u16: std::collections::HashMap<u32, (String, String)> =
        std::collections::HashMap::new();
    let mut mentions_out: Vec<(String, String)> = Vec::new();
    for (start, display, aci_low) in raw_mentions {
        let effective_display = match acis_by_name.get(&display) {
            Some(acis) if acis.len() > 1 => {
                let short4: String = aci_low.chars().take(4).collect();
                let short4_collides = acis
                    .iter()
                    .filter(|a| a.chars().take(4).collect::<String>() == short4)
                    .count()
                    > 1;
                let tag: String = if short4_collides {
                    aci_low.chars().take(8).collect()
                } else {
                    short4
                };
                format!("{display} ({tag})")
            }
            _ => display,
        };
        if !mentions_out
            .iter()
            .any(|(n, a)| n == &effective_display && a == &aci_low)
        {
            mentions_out.push((effective_display.clone(), aci_low.clone()));
        }
        mention_at_u16.insert(start, (effective_display, aci_low));
    }

    let mut u16_chars: Vec<(u32, u32, char)> = Vec::new();
    {
        let mut pos = 0u32;
        for ch in body.chars() {
            let len = ch.len_utf16() as u32;
            u16_chars.push((pos, pos + len, ch));
            pos += len;
        }
    }
    let trim_ws = |spans: &mut Vec<(u32, u32, &'static str)>| {
        for sp in spans.iter_mut() {
            if sp.2 == "`" {
                continue;
            }
            while let Some(&(_, next_pos, ch)) = u16_chars.iter().find(|&&(s, _, _)| s == sp.0) {
                if sp.0 < sp.1 && ch.is_whitespace() {
                    sp.0 = next_pos;
                } else {
                    break;
                }
            }
            while let Some(&(prev_pos, _, ch)) = u16_chars.iter().find(|&&(_, e, _)| e == sp.1) {
                if sp.0 < sp.1 && ch.is_whitespace() {
                    sp.1 = prev_pos;
                } else {
                    break;
                }
            }
        }
        spans.retain(|sp| sp.0 < sp.1);
    };

    // Split any partially crossing style spans (`a.0 < b.0 < a.1 < b.1`) into strictly nested /
    // disjoint spans so nested spoilers inside bold AND partially overlapping spans all survive!
    // CRITICAL (M9 / Desktop `BodyRange.std.ts:288,295`): `Monospace` is encoded as a verbatim
    // leaf (`` `...` ``), so any non-monospace style (especially `Spoiler`) inside or crossing a
    // `Monospace` span MUST slice the `Monospace` span at its boundaries so `Spoiler`/`Bold`/etc.
    // wraps the inner `` `...` `` segment (e.g. `` `code `||`secret`||` end` ``) instead of being
    // dropped and revealing hidden spoilers on edit! Likewise slice `Monospace` around `Mention`
    // placeholders so `@Mention` tokens inside monospace are never silently dropped on edit.
    // Split any Desktop style span crossing a blank line (`\n\n`, or `\n` for `*` italic,
    // Round 22 H9) into per-paragraph segments BEFORE nesting/encoding so `encode_rich_text_into`'s
    // `!inner.contains("\n\n")` / `!inner.contains('\n')` guards NEVER drop a multi-paragraph
    // spoiler and publish concealed text on edit!
    if !style_spans.is_empty() {
        let mut blank_line_breaks: Vec<(u32, u32)> = Vec::new();
        let mut single_line_breaks: Vec<(u32, u32)> = Vec::new();
        for idx in 0..u16_chars.len() {
            let (s, e, ch) = u16_chars[idx];
            if ch == '\n' {
                single_line_breaks.push((s, e));
                if let Some(&(_, e2, '\n')) = u16_chars.get(idx + 1) {
                    blank_line_breaks.push((s, e2));
                }
            }
        }
        if !single_line_breaks.is_empty() {
            let mut split_paras = Vec::with_capacity(style_spans.len());
            for (s, e, d) in style_spans {
                let breaks = if d == "*" {
                    &single_line_breaks
                } else {
                    &blank_line_breaks
                };
                if breaks.is_empty() {
                    split_paras.push((s, e, d));
                    continue;
                }
                let mut cur = s;
                for &(bs, be) in breaks {
                    if be <= cur {
                        continue;
                    }
                    if bs >= e {
                        break;
                    }
                    if bs > cur {
                        split_paras.push((cur, bs, d));
                    }
                    cur = cur.max(be);
                }
                if cur < e {
                    split_paras.push((cur, e, d));
                }
            }
            style_spans = split_paras;
        }
    }
    trim_ws(&mut style_spans);
    {
        let mut mono_cuts: Vec<u32> = Vec::new();
        for &(s, e, d) in &style_spans {
            if d != "`" {
                mono_cuts.push(s);
                mono_cuts.push(e);
            }
        }
        for &m_start in mention_at_u16.keys() {
            mono_cuts.push(m_start);
            mono_cuts.push(m_start.saturating_add(1));
        }
        // Also exclude literal backticks from verbatim Monospace segments so a Desktop monospace
        // span containing `` ` `` never breaks backtick pairing or leaks an enclosing Spoiler.
        let mut literal_backtick_u16s: std::collections::HashSet<u32> =
            std::collections::HashSet::new();
        for &(s, e, ch) in &u16_chars {
            if ch == '`' {
                literal_backtick_u16s.insert(s);
                mono_cuts.push(s);
                mono_cuts.push(e);
            }
        }
        mono_cuts.sort_unstable();
        mono_cuts.dedup();
        if !mono_cuts.is_empty() {
            let mut sliced = Vec::with_capacity(style_spans.len() + mono_cuts.len());
            for (s, e, d) in style_spans {
                if d != "`" {
                    sliced.push((s, e, d));
                    continue;
                }
                let mut cur = s;
                for &cut in &mono_cuts {
                    if cut > cur && cut < e {
                        let skip_single = (mention_at_u16.contains_key(&cur)
                            || literal_backtick_u16s.contains(&cur))
                            && cut <= cur + 1;
                        if !skip_single {
                            sliced.push((cur, cut, "`"));
                        }
                        cur = cut;
                    }
                }
                let skip_tail = (mention_at_u16.contains_key(&cur)
                    || literal_backtick_u16s.contains(&cur))
                    && e <= cur + 1;
                if cur < e && !skip_tail {
                    sliced.push((cur, e, "`"));
                }
            }
            style_spans = sliced;
        }
    }
    style_spans.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)).then_with(|| a.2.cmp(b.2)));
    style_spans.dedup();

    let mut nested_styles: Vec<(u32, u32, &'static str)> = Vec::new();
    let mut work: std::collections::VecDeque<(u32, u32, &'static str)> = style_spans.into();
    let mut split_guard = 0usize;
    while let Some((s, e, delim)) = work.pop_front() {
        if s >= e {
            continue;
        }
        // Check if this span crosses any already-accepted span.
        let mut split_at: Option<u32> = None;
        for &(as_, ae, ad) in &nested_styles {
            if delim == ad && s < ae && as_ < e {
                // Identical style overlapping an existing one — clip to uncovered tail.
                if s >= as_ && e <= ae {
                    split_at = Some(u32::MAX); // fully redundant
                    break;
                }
                if s < ae && e > ae {
                    split_at = Some(ae);
                    break;
                }
            } else if (as_ < s && s < ae && ae < e) || (s < as_ && as_ < e && e < ae) {
                split_at = Some(if as_ < s { ae } else { as_ });
                break;
            }
        }
        if split_at == Some(u32::MAX) {
            continue;
        }
        if let Some(cut) = split_at
            && split_guard < 128
        {
            split_guard += 1;
            if s < cut {
                work.push_front((s, cut, delim));
            }
            if cut < e {
                work.push_front((cut, e, delim));
            }
        } else {
            nested_styles.push((s, e, delim));
        }
    }
    trim_ws(&mut nested_styles);
    // Drop `*` (Italic) spans whose opening or closing boundary would sit adjacent to an
    // alphanumeric character without an outer non-star delimiter separating them, because
    // `encode_rich_text_into` rejects intra-word `*` to preserve arithmetic like `2*3`
    // (Round 23 L1). Dropping un-representable intra-word italic markers prevents unrelated
    // edits from publishing literal `*` characters into the message body.
    {
        let outer_delims: Vec<(u32, u32)> = nested_styles
            .iter()
            .filter(|&&(_, _, d)| matches!(d, "||" | "~~"))
            .map(|&(s, e, _)| (s, e))
            .collect();
        nested_styles.retain(|&(s, e, delim)| {
            if delim != "*" {
                return true;
            }
            let has_outer_start = outer_delims.iter().any(|&(as_, ae)| as_ == s && ae >= e);
            let has_outer_end = outer_delims.iter().any(|&(as_, ae)| as_ <= s && ae == e);
            let prev_alnum = !has_outer_start
                && u16_chars.iter().find(|&&(_, end, _)| end == s).is_some_and(|&(ps, _, ch)| {
                    if ch == MENTION_PLACEHOLDER
                        && let Some((display, _)) = mention_at_u16.get(&ps)
                    {
                        display.chars().next_back().is_some_and(char::is_alphanumeric)
                    } else {
                        ch.is_alphanumeric()
                    }
                });
            let next_alnum = !has_outer_end
                && u16_chars.iter().find(|&&(pos, _, _)| pos == e).is_some_and(|&(ns, _, ch)| {
                    if ch == MENTION_PLACEHOLDER && mention_at_u16.contains_key(&ns) {
                        false
                    } else {
                        ch.is_alphanumeric()
                    }
                });
            !prev_alnum && !next_alnum
        });
    }
    // Order outer spans first (`start ASC, end DESC`, longer delimiter before shorter so `**`
    // wraps `*` as `***word***`, monospace innermost when bounds match).
    nested_styles.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| (a.2 == "`").cmp(&(b.2 == "`")))
            .then_with(|| b.2.len().cmp(&a.2.len()))
    });

    let mut out = String::with_capacity(body.len() + nested_styles.len() * 4);
    let mut style_idx = 0usize;
    let mut active_stack: Vec<(u32, &'static str)> = Vec::new();
    let double_trailing_backslashes = |buf: &mut String| {
        let bs = buf.bytes().rev().take_while(|&b| b == b'\\').count();
        for _ in 0..bs {
            buf.push('\\');
        }
    };
    let touches_structural_delim = |u16_start: u32, u16_end: u32, target: &str| -> bool {
        nested_styles.iter().any(|&(s, e, d)| {
            d == target && (s == u16_start || s == u16_end || e == u16_start || e == u16_end)
        })
    };

    for idx in 0..u16_chars.len() {
        let (u16_pos, u16_end, ch) = u16_chars[idx];
        while let Some(&(end_u16, delim)) = active_stack.last() {
            if u16_pos >= end_u16 {
                if delim != "`" {
                    double_trailing_backslashes(&mut out);
                }
                out.push_str(delim);
                active_stack.pop();
            } else {
                break;
            }
        }
        while style_idx < nested_styles.len() {
            let (s, e, delim) = nested_styles[style_idx];
            if s == u16_pos {
                // Skip opening nested styles inside an active monospace span (verbatim leaf).
                let inside_mono = active_stack.iter().any(|&(_, d)| d == "`");
                let already_open = active_stack.iter().any(|&(_, d)| d == delim);
                if !inside_mono && !already_open {
                    double_trailing_backslashes(&mut out);
                    out.push_str(delim);
                    active_stack.push((e, delim));
                }
                style_idx += 1;
            } else if s < u16_pos {
                style_idx += 1;
            } else {
                break;
            }
        }
        if ch == MENTION_PLACEHOLDER
            && let Some((display, _)) = mention_at_u16.get(&u16_pos)
        {
            out.push('@');
            out.push_str(display);
        } else {
            let inside_mono = active_stack.iter().any(|&(_, d)| d == "`");
            if !inside_mono && matches!(ch, '|' | '*' | '~' | '`') {
                let prev_ch = idx.checked_sub(1).map(|p| u16_chars[p].2);
                let next_ch = u16_chars.get(idx + 1).map(|t| t.2);
                let needs_escape = match ch {
                    '|' => {
                        prev_ch == Some('|')
                            || next_ch == Some('|')
                            || touches_structural_delim(u16_pos, u16_end, "||")
                    }
                    '~' => {
                        prev_ch == Some('~')
                            || next_ch == Some('~')
                            || touches_structural_delim(u16_pos, u16_end, "~~")
                    }
                    '*' => {
                        let between_alnum = prev_ch.is_some_and(char::is_alphanumeric)
                            && next_ch.is_some_and(char::is_alphanumeric);
                        !between_alnum
                            || touches_structural_delim(u16_pos, u16_end, "*")
                            || touches_structural_delim(u16_pos, u16_end, "**")
                    }
                    '`' => true,
                    _ => false,
                };
                if needs_escape {
                    double_trailing_backslashes(&mut out);
                    out.push('\\');
                    out.push(ch);
                } else {
                    if out.ends_with('\\') {
                        double_trailing_backslashes(&mut out);
                    }
                    out.push(ch);
                }
            } else {
                out.push(ch);
            }
        }
    }
    while let Some((_, delim)) = active_stack.pop() {
        if delim != "`" {
            double_trailing_backslashes(&mut out);
        }
        out.push_str(delim);
    }

    (out, mentions_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_rich_text_handles_styles_mentions_and_utf16_emoji_offsets() {
        let mentions = vec![("Alice Smith".into(), "11111111-1111-4111-8111-111111111111".into())];
        // "🎉 " is 2 UTF-16 code units + 1 space = 3 UTF-16 units before "**hi**"
        let (body, ranges, json_ranges) =
            encode_outbound_rich_text("🎉 **hi** @Alice Smith `code` ||secret||", &mentions);
        assert_eq!(body, format!("🎉 hi {MENTION_PLACEHOLDER} code secret"));
        assert_eq!(ranges.len(), 4);
        assert_eq!(ranges[0].start, Some(3)); // after "🎉 " (2+1)
        assert_eq!(ranges[0].length, Some(2)); // "hi"
        assert_eq!(ranges[1].start, Some(6)); // U+FFFC
        assert_eq!(ranges[1].length, Some(1));
        assert_eq!(json_ranges[1]["mentionAci"], "11111111-1111-4111-8111-111111111111");
        assert_eq!(ranges[2].start, Some(8)); // "code"
        assert_eq!(ranges[2].length, Some(4));
        assert_eq!(ranges[3].start, Some(13)); // "secret"
        assert_eq!(ranges[3].length, Some(6));
    }

    #[test]
    fn outbound_rich_text_preserves_math_logical_or_and_mentions_inside_styles() {
        let (b1, r1, _) = encode_outbound_rich_text("2*3 + 4*5", &[]);
        assert_eq!(b1, "2*3 + 4*5");
        assert!(r1.is_empty());

        let (b2, r2, _) = encode_outbound_rich_text("a || b || c", &[]);
        assert_eq!(b2, "a || b || c");
        assert!(r2.is_empty());

        let mentions = vec![("Alice".into(), "11111111-1111-4111-8111-111111111111".into())];
        let (b3, r3, _) = encode_outbound_rich_text("**hello @Alice**", &mentions);
        assert_eq!(b3, format!("hello {MENTION_PLACEHOLDER}"));
        assert_eq!(r3.len(), 2);
        // Mention at UTF-16 offset 6, len 1; Bold covering the entire span [0..7).
        assert!(r3.iter().any(|r| {
            r.start == Some(6)
                && r.length == Some(1)
                && matches!(
                    r.associated_value,
                    Some(signalservice::body_range::AssociatedValue::MentionAci(_))
                )
        }));
        assert!(r3.iter().any(|r| {
            r.start == Some(0)
                && r.length == Some(7)
                && r.associated_value
                    == Some(signalservice::body_range::AssociatedValue::Style(
                        signalservice::body_range::Style::Bold as i32,
                    ))
        }));
    }

    #[test]
    fn contacts_sync_stream_parses_multiple_contacts_with_inline_avatar() {
        fn push_varint(out: &mut Vec<u8>, mut v: u64) {
            loop {
                let mut b = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    break;
                }
            }
        }

        let c1 = ContactDetails {
            aci: Some("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into()),
            number: Some("+15550001111".into()),
            name: Some("Alice".into()),
            avatar: Some(signalservice::contact_details::Avatar {
                content_type: Some("image/jpeg".into()),
                length: Some(4),
            }),
            expire_timer: Some(3600),
            ..Default::default()
        };
        let c2 = ContactDetails {
            aci: Some("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into()),
            name: Some("Bob".into()),
            ..Default::default()
        };

        let mut stream = Vec::new();
        let b1 = c1.encode_to_vec();
        push_varint(&mut stream, b1.len() as u64);
        stream.extend_from_slice(&b1);
        stream.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]); // 4-byte avatar
        let b2 = c2.encode_to_vec();
        push_varint(&mut stream, b2.len() as u64);
        stream.extend_from_slice(&b2);

        let parsed = parse_contacts_sync_stream(&stream).expect("valid contacts sync stream");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].details.name.as_deref(), Some("Alice"));
        assert_eq!(parsed[0].details.expire_timer, Some(3600));
        assert_eq!(parsed[0].avatar_bytes.as_deref(), Some(&[0xFF, 0xD8, 0xFF, 0xE0][..]));
        assert_eq!(parsed[1].details.name.as_deref(), Some("Bob"));
        assert!(parsed[1].avatar_bytes.is_none());

        // Round 21 M7: truncated contact frame, truncated avatar, and truncated varint MUST err
        // instead of returning a partial prefix that triggers omitted-contact cleanup!
        assert!(parse_contacts_sync_stream(&stream[..stream.len() - 1]).is_err());
        let after_c1_frame = 1 + b1.len();
        assert!(parse_contacts_sync_stream(&stream[..after_c1_frame + 2]).is_err());
        let mut bad_varint = stream.clone();
        bad_varint.push(0x80);
        assert!(parse_contacts_sync_stream(&bad_varint).is_err());
    }

    #[test]
    fn decode_rich_text_for_editing_roundtrips_mentions_and_styles() {
        let alice_aci = "11111111-1111-4111-8111-111111111111";
        let mentions = vec![("Alice Smith".to_owned(), alice_aci.to_owned())];
        let (wire_body, proto_ranges, _) =
            encode_outbound_rich_text("Hello @Alice Smith check ||secret|| and **bold**!", &mentions);
        let wire_ranges: Vec<WireBodyRange> = proto_ranges
            .iter()
            .filter_map(|r| {
                let start = r.start?;
                let length = r.length?;
                match r.associated_value.as_ref()? {
                    signalservice::body_range::AssociatedValue::MentionAci(aci) => {
                        Some(WireBodyRange {
                            start,
                            length,
                            kind: BodyRangeKind::Mention,
                            mention_aci: Some(aci.clone()),
                            mention_name: Some("Alice Smith".into()),
                        })
                    }
                    signalservice::body_range::AssociatedValue::Style(s) => {
                        let kind = match s {
                            1 => BodyRangeKind::Bold,
                            2 => BodyRangeKind::Italic,
                            3 => BodyRangeKind::Spoiler,
                            4 => BodyRangeKind::Strikethrough,
                            5 => BodyRangeKind::Monospace,
                            _ => return None,
                        };
                        Some(WireBodyRange {
                            start,
                            length,
                            kind,
                            mention_aci: None,
                            mention_name: None,
                        })
                    }
                    _ => None,
                }
            })
            .collect();
        let (editable, edit_mentions) = decode_rich_text_for_editing(&wire_body, &wire_ranges);
        assert_eq!(editable, "Hello @Alice Smith check ||secret|| and **bold**!");
        assert_eq!(edit_mentions, vec![("Alice Smith".to_owned(), alice_aci.to_owned())]);
        let edited = editable.replace("Hello", "Hi");
        let (re_body, re_ranges, _) = encode_outbound_rich_text(&edited, &edit_mentions);
        assert!(re_body.contains(MENTION_PLACEHOLDER));
        assert_eq!(re_ranges.len(), 3);
    }

    #[test]
    fn decode_rich_text_preserves_nested_overlapping_styles_and_duplicate_mention_names() {
        let alex1 = "11111111-1111-4111-8111-111111111111";
        let alex2 = "22222222-2222-4222-8222-222222222222";
        // Body: "\u{FFFC} and \u{FFFC} secret message"
        // Bold covers "secret message" (8..22), Spoiler overlaps/nests on "secret" (8..14),
        // Italic crosses Bold boundary from "and " into "secret" (2..14)!
        let body = format!("{MENTION_PLACEHOLDER} and {MENTION_PLACEHOLDER} secret message");
        let ranges = vec![
            WireBodyRange {
                start: 0,
                length: 1,
                kind: BodyRangeKind::Mention,
                mention_aci: Some(alex1.into()),
                mention_name: Some("Alex".into()),
            },
            WireBodyRange {
                start: 6,
                length: 1,
                kind: BodyRangeKind::Mention,
                mention_aci: Some(alex2.into()),
                mention_name: Some("Alex".into()),
            },
            WireBodyRange {
                start: 8,
                length: 14,
                kind: BodyRangeKind::Bold,
                mention_aci: None,
                mention_name: None,
            },
            WireBodyRange {
                start: 8,
                length: 6,
                kind: BodyRangeKind::Spoiler,
                mention_aci: None,
                mention_name: None,
            },
        ];
        let (editable, edit_mentions) = decode_rich_text_for_editing(&body, &ranges);
        assert_eq!(edit_mentions.len(), 2);
        let edited = editable.replace("message", "note");
        let (re_body, re_ranges, _) = encode_outbound_rich_text(&edited, &edit_mentions);
        let mention_acis: Vec<&str> = re_ranges
            .iter()
            .filter_map(|r| match r.associated_value.as_ref()? {
                signalservice::body_range::AssociatedValue::MentionAci(a) => Some(a.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(mention_acis, vec![alex1, alex2], "distinct @Alex mentions must keep distinct ACIs");
        assert!(
            re_ranges.iter().any(|r| matches!(
                r.associated_value,
                Some(signalservice::body_range::AssociatedValue::Style(3))
            )),
            "nested spoiler inside bold must survive edit (editable={editable:?}, re_body={re_body:?}, re_ranges={re_ranges:?})"
        );
        assert!(
            re_ranges.iter().any(|r| matches!(
                r.associated_value,
                Some(signalservice::body_range::AssociatedValue::Style(1))
            )),
            "outer bold span must survive edit"
        );
    }

    #[test]
    fn decode_rich_text_preserves_spoiler_inside_monospace_on_edit() {
        // Round 19 M9: Desktop allows a Spoiler range inside (or crossing) a Monospace range.
        // Editing an unrelated word MUST keep both the Spoiler and Monospace spans intact!
        let body = "run token123 now";
        let ranges = vec![
            WireBodyRange {
                start: 0,
                length: 12, // "run token123"
                kind: BodyRangeKind::Monospace,
                mention_aci: None,
                mention_name: None,
            },
            WireBodyRange {
                start: 4,
                length: 8, // "token123"
                kind: BodyRangeKind::Spoiler,
                mention_aci: None,
                mention_name: None,
            },
        ];
        let (editable, edit_mentions) = decode_rich_text_for_editing(body, &ranges);
        let edited = editable.replace("now", "today");
        let (re_body, re_ranges, _) = encode_outbound_rich_text(&edited, &edit_mentions);
        assert_eq!(re_body, "run token123 today");
        let spoiler = re_ranges
            .iter()
            .find(|r| matches!(r.associated_value, Some(signalservice::body_range::AssociatedValue::Style(3))));
        assert_eq!(
            spoiler.map(|r| (r.start, r.length)),
            Some((Some(4), Some(8))),
            "spoiler inside monospace must survive edit verbatim (editable={editable:?}, re_ranges={re_ranges:?})"
        );
        let mono = re_ranges
            .iter()
            .find(|r| matches!(r.associated_value, Some(signalservice::body_range::AssociatedValue::Style(5))));
        assert_eq!(
            mono.map(|r| (r.start, r.length)),
            Some((Some(0), Some(12))),
            "coalesced monospace span must preserve exact original bounds (editable={editable:?}, re_ranges={re_ranges:?})"
        );
    }

    #[test]
    fn round20_rich_text_omitted_start_zero_monospace_or_spoiler_and_notification_masking() {
        // 1. Round 20 H10: proto BodyRange omitting `start` MUST default to offset 0!
        let wire_ranges = vec![BodyRange {
            start: None,
            length: Some(6),
            associated_value: Some(signalservice::body_range::AssociatedValue::Style(
                signalservice::body_range::Style::Spoiler as i32,
            )),
        }];
        let json_ranges = proto_body_ranges_to_json(&wire_ranges);
        assert_eq!(json_ranges.len(), 1, "BodyRange with omitted start must not be dropped");
        assert_eq!(json_ranges[0]["start"], 0);
        assert_eq!(json_ranges[0]["length"], 6);

        // 2. Round 20 H11: Desktop message with `a || b` marked BOTH Monospace & Spoiler MUST
        //    keep its Spoiler range when editing an unrelated trailing word!
        let body = "a || b trailing";
        let ranges = vec![
            WireBodyRange {
                start: 0,
                length: 6, // "a || b"
                kind: BodyRangeKind::Monospace,
                mention_aci: None,
                mention_name: None,
            },
            WireBodyRange {
                start: 0,
                length: 6, // "a || b"
                kind: BodyRangeKind::Spoiler,
                mention_aci: None,
                mention_name: None,
            },
        ];
        let (editable, edit_mentions) = decode_rich_text_for_editing(body, &ranges);
        let edited = editable.replace("trailing", "updated");
        let (re_body, re_ranges, _) = encode_outbound_rich_text(&edited, &edit_mentions);
        assert_eq!(re_body, "a || b updated");
        assert!(
            re_ranges.iter().any(|r| {
                r.start == Some(0)
                    && r.length == Some(6)
                    && matches!(
                        r.associated_value,
                        Some(signalservice::body_range::AssociatedValue::Style(3))
                    )
            }),
            "spoiler over monospace `a || b` must survive edit (editable={editable:?}, re_ranges={re_ranges:?})"
        );

        // 3. Round 20 H9: OS notification text MUST mask spoilers with "■■■■" and expand mentions!
        let notif_body = format!("hey {MENTION_PLACEHOLDER} secret123 ok");
        let notif_ranges = vec![
            WireBodyRange {
                start: 4,
                length: 1,
                kind: BodyRangeKind::Mention,
                mention_aci: Some("11111111-1111-4111-8111-111111111111".into()),
                mention_name: Some("Alice".into()),
            },
            WireBodyRange {
                start: 6,
                length: 9,
                kind: BodyRangeKind::Spoiler,
                mention_aci: None,
                mention_name: None,
            },
        ];
        let rendered = format_notification_body(&notif_body, &notif_ranges);
        assert_eq!(rendered, "hey @Alice ■■■■ ok");
        assert!(!rendered.contains("secret123"));
    }

    #[test]
    fn round21_spoiler_edit_roundtrip_with_literal_delimiters_and_backslashes() {
        // Round 21 H7: Desktop-authored spoilers containing literal `||`, trailing `|`, `\` or
        // backticks MUST round-trip through `decode_rich_text_for_editing` + `encode_outbound_rich_text`
        // without splitting or exposing concealed text!
        let cases: &[(&str, u32, u32)] = &[
            ("A||secret suffix", 0, 9),        // Spoiler("A||secret")
            ("A\\||secret suffix", 0, 10),     // Spoiler("A\||secret")
            ("A\\ suffix", 0, 2),              // Spoiler("A\")
            ("A| suffix", 0, 2),               // Spoiler("A|")
            ("A\\|B suffix", 0, 4),            // Spoiler("A\|B")
            ("C:\\Users\\name suffix", 0, 13), // Spoiler("C:\Users\name")
            ("a||b secret suffix", 5, 6),      // plain "a||b " + Spoiler("secret")
            ("foo`bar`baz suffix", 0, 11),     // Spoiler("foo`bar`baz")
        ];
        for &(orig_body, sp_start, sp_len) in cases {
            let ranges = vec![WireBodyRange {
                start: sp_start,
                length: sp_len,
                kind: BodyRangeKind::Spoiler,
                mention_aci: None,
                mention_name: None,
            }];
            let (editable, edit_mentions) = decode_rich_text_for_editing(orig_body, &ranges);
            let edited = editable.replace("suffix", "edited");
            let expected_body = orig_body.replace("suffix", "edited");
            let (re_body, re_ranges, _) = encode_outbound_rich_text(&edited, &edit_mentions);
            assert_eq!(
                re_body, expected_body,
                "body mismatch for {orig_body:?} (editable={editable:?})"
            );
            assert!(
                re_ranges.iter().any(|r| {
                    r.start == Some(sp_start)
                        && r.length == Some(sp_len)
                        && matches!(
                            r.associated_value,
                            Some(signalservice::body_range::AssociatedValue::Style(3))
                        )
                }),
                "spoiler ({sp_start}..+{sp_len}) broken for {orig_body:?}: editable={editable:?}, re_ranges={re_ranges:?}"
            );
        }

        // Plain Windows paths & UNC shares outside spoilers must remain completely untouched.
        let (p_body, p_ranges, _) = encode_outbound_rich_text(r"C:\Users\name \\server\share", &[]);
        assert_eq!(p_body, r"C:\Users\name \\server\share");
        assert!(p_ranges.is_empty());
    }

    #[test]
    fn round22_multiparagraph_spoiler_and_plain_literal_delimiters_roundtrip() {
        // Round 22 H9: A Desktop-authored Spoiler spanning `\n\n` (blank line) MUST keep every
        // paragraph concealed as a Spoiler after editing an unrelated word!
        let orig = "secret para 1\n\nsecret para 2\ntail";
        let ranges = vec![WireBodyRange {
            start: 0,
            length: 28, // "secret para 1\n\nsecret para 2"
            kind: BodyRangeKind::Spoiler,
            mention_aci: None,
            mention_name: None,
        }];
        let (editable, edit_mentions) = decode_rich_text_for_editing(orig, &ranges);
        let edited = editable.replace("tail", "updated");
        let (re_body, re_ranges, _) = encode_outbound_rich_text(&edited, &edit_mentions);
        assert_eq!(re_body, "secret para 1\n\nsecret para 2\nupdated");
        let spoilers: Vec<(u32, u32)> = re_ranges
            .iter()
            .filter_map(|r| match r.associated_value {
                Some(signalservice::body_range::AssociatedValue::Style(3)) => {
                    Some((r.start.unwrap_or(0), r.length.unwrap_or(0)))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            spoilers,
            vec![(0, 13), (15, 13)],
            "both paragraphs of multi-paragraph spoiler must stay concealed (editable={editable:?})"
        );

        // Round 22 M3: Editing a plain message (ranges=[]) containing literal `**/src/**` or
        // `||literal||` MUST preserve those literal delimiters verbatim without converting to styles!
        let plain = "glob **/src/** and ||raw|| end";
        let (ed_plain, ed_mentions) = decode_rich_text_for_editing(plain, &[]);
        let edited_plain = ed_plain.replace("end", "done");
        let (re_plain, re_plain_ranges, _) = encode_outbound_rich_text(&edited_plain, &ed_mentions);
        assert_eq!(re_plain, "glob **/src/** and ||raw|| done");
        assert!(
            re_plain_ranges.is_empty(),
            "plain literal delimiters must not become formatting ranges on edit (ed_plain={ed_plain:?})"
        );

        // Plain arithmetic like `2*3 + 4*5` stays clean without unnecessary backslashes!
        let (ed_math, _) = decode_rich_text_for_editing("2*3 + 4*5", &[]);
        assert_eq!(ed_math, "2*3 + 4*5");
    }

    #[test]
    fn round23_intra_word_italic_and_bold_italic_edit_roundtrip() {
        // Round 23 L1: Editing a Desktop message with italics starting/ending inside a word
        // (e.g. `preview` with `view` italicized) MUST NOT emit literal `*` characters!
        let body = "check preview tail";
        let ranges = vec![WireBodyRange {
            start: 9,  // "view" inside "preview"
            length: 4,
            kind: BodyRangeKind::Italic,
            mention_aci: None,
            mention_name: None,
        }];
        let (editable, edit_mentions) = decode_rich_text_for_editing(body, &ranges);
        assert_eq!(editable, "check preview tail");
        let edited = editable.replace("tail", "end");
        let (re_body, _, _) = encode_outbound_rich_text(&edited, &edit_mentions);
        assert_eq!(re_body, "check preview end");
        assert!(!re_body.contains('*'), "intra-word italic must not publish literal asterisks");

        // Bold + Italic on the same whole word (`***word***`) round-trips both styles cleanly!
        let bi_body = "hi word!";
        let bi_ranges = vec![
            WireBodyRange {
                start: 3,
                length: 4,
                kind: BodyRangeKind::Bold,
                mention_aci: None,
                mention_name: None,
            },
            WireBodyRange {
                start: 3,
                length: 4,
                kind: BodyRangeKind::Italic,
                mention_aci: None,
                mention_name: None,
            },
        ];
        let (bi_ed, bi_m) = decode_rich_text_for_editing(bi_body, &bi_ranges);
        assert_eq!(bi_ed, "hi ***word***!");
        let (bi_re, bi_re_ranges, _) = encode_outbound_rich_text(&bi_ed, &bi_m);
        assert_eq!(bi_re, "hi word!");
        assert_eq!(bi_re_ranges.len(), 2);
    }
}
