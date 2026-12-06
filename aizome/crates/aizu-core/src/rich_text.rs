//! Pure-Rust Signal rich text (`BodyRange` formatting + `@mention` U+FFFC UTF-16 offsets)
//! and `SyncMessage::Contacts` length-delimited stream parser.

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
/// Wire format (per Signal-Desktop `ContactBuffer`):
/// Repeated `[varint(contact_len)][ContactDetails bytes][optional avatar_len bytes if avatar.length > 0]`.
pub fn parse_contacts_sync_stream(bytes: &[u8]) -> Vec<SyncedContactEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(len_u64) = read_varint(bytes, &mut pos) else {
            break;
        };
        let Ok(len) = usize::try_from(len_u64) else {
            break;
        };
        if len == 0 || pos.saturating_add(len) > bytes.len() {
            break;
        }
        let Ok(details) = ContactDetails::decode(&bytes[pos..pos + len]) else {
            break;
        };
        pos += len;

        let avatar_bytes = if let Some(av) = &details.avatar
            && let Some(av_len) = av.length
            && av_len > 0
        {
            let av_len = av_len as usize;
            if pos.saturating_add(av_len) <= bytes.len() {
                let slice = bytes[pos..pos + av_len].to_vec();
                pos += av_len;
                Some(slice)
            } else {
                break;
            }
        } else {
            None
        };
        out.push(SyncedContactEntry {
            details,
            avatar_bytes,
        });
    }
    out
}

/// Convert incoming protobuf `BodyRange` entries into Signal-Desktop-compatible JSON objects.
pub fn proto_body_ranges_to_json(ranges: &[BodyRange]) -> Vec<Value> {
    ranges
        .iter()
        .filter_map(|r| {
            let start = r.start?;
            let length = r.length?;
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
/// Append `text` to `out`, substituting `@DisplayName` tokens matching `sorted_mentions`
/// with `U+FFFC` + `MentionAci` `BodyRange`s using UTF-16 code-unit offsets.
fn append_text_with_mentions(
    text: &str,
    sorted_mentions: &[(&str, &str)],
    out: &mut String,
    ranges: &mut Vec<BodyRange>,
    utf16_pos: &mut u32,
) {
    let mut i = 0usize;
    while i < text.len() {
        let rest = &text[i..];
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

    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let rest = &input[i..];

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
                    start: Some(utf16_pos),
                    length: Some(1),
                    associated_value: Some(signalservice::body_range::AssociatedValue::MentionAci(
                        aci.to_lowercase(),
                    )),
                });
                utf16_pos += 1;
                i += 1 + name.len();
                continue;
            }
        }

        // 2. Check for inline style delimiters: **, ~~, ||, `, *
        let prev_char = input[..i].chars().next_back();
        let style_match: Option<(&str, i32)> = if rest.starts_with("**") {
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
                && let Some(rel_end) = input[inner_start..].find(delim)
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
                    let start_u16 = utf16_pos;
                    if delim == "`" {
                        let len_u16 = inner.encode_utf16().count() as u32;
                        out.push_str(inner);
                        utf16_pos += len_u16;
                    } else {
                        append_text_with_mentions(
                            inner,
                            &sorted_mentions,
                            &mut out,
                            &mut ranges,
                            &mut utf16_pos,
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
        utf16_pos += ch.len_utf16() as u32;
        i += ch.len_utf8();
    }

    let db_json = proto_body_ranges_to_json(&ranges);
    (out, ranges, db_json)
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

        let parsed = parse_contacts_sync_stream(&stream);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].details.name.as_deref(), Some("Alice"));
        assert_eq!(parsed[0].details.expire_timer, Some(3600));
        assert_eq!(parsed[0].avatar_bytes.as_deref(), Some(&[0xFF, 0xD8, 0xFF, 0xE0][..]));
        assert_eq!(parsed[1].details.name.as_deref(), Some("Bob"));
        assert!(parsed[1].avatar_bytes.is_none());
    }
}
