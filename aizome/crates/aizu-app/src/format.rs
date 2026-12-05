//! Human-friendly timestamps, date dividers, file sizes, and Signal color accents.

use aizome_kit::Color;
use chrono::{Datelike, Local, TimeZone};

/// Maps Signal Desktop's conversation color names to crisp sRGB accent colors.
pub fn signal_accent_color(name: &str) -> Color {
    match name.to_ascii_lowercase().as_str() {
        "crimson" | "red" => Color::rgb(0.84, 0.27, 0.32),
        "vermilion" | "deep_orange" | "orange" => Color::rgb(0.88, 0.45, 0.22),
        "burlap" | "brown" => Color::rgb(0.62, 0.47, 0.34),
        "forest" | "green" | "light_green" => Color::rgb(0.24, 0.64, 0.40),
        "wintergreen" | "teal" => Color::rgb(0.18, 0.62, 0.58),
        "cinnamon" | "amber" => Color::rgb(0.80, 0.56, 0.20),
        "indigo" | "blue" | "ultramarine" => Color::rgb(0.28, 0.47, 0.86),
        "violet" | "purple" | "deep_purple" => Color::rgb(0.56, 0.38, 0.84),
        "plum" | "pink" => Color::rgb(0.76, 0.34, 0.62),
        "taupe" | "grey" | "steel" => Color::rgb(0.45, 0.50, 0.58),
        _ => Color::rgb(0.28, 0.47, 0.86),
    }
}

/// Compact timestamp for conversation list rows (`14:32`, `Yesterday`, `Tue`, `Nov 28`).
pub fn format_sidebar_time(ms: u64) -> String {
    if ms == 0 {
        return String::new();
    }
    let Some(dt) = Local.timestamp_millis_opt(ms as i64).single() else {
        return String::new();
    };
    let now = Local::now();
    let today = now.date_naive();
    let msg_date = dt.date_naive();
    let days = (today - msg_date).num_days();

    if days == 0 {
        dt.format("%H:%M").to_string()
    } else if days == 1 {
        "Yesterday".to_owned()
    } else if (2..7).contains(&days) {
        dt.format("%a").to_string()
    } else if dt.year() == now.year() {
        dt.format("%b %d").to_string()
    } else {
        dt.format("%Y-%m-%d").to_string()
    }
}

/// Time-of-day stamp shown beside each message (`14:32`).
pub fn format_message_time(ms: u64) -> String {
    if ms == 0 {
        return String::new();
    }
    Local.timestamp_millis_opt(ms as i64).single().map_or_else(String::new, |dt| dt.format("%H:%M").to_string())
}

/// Day key `(year, ordinal)` for grouping date dividers in the timeline.
pub fn day_key(ms: u64) -> (i32, u32) {
    Local.timestamp_millis_opt(ms as i64).single().map_or((0, 0), |dt| (dt.year(), dt.ordinal()))
}

/// Full date divider heading (`Today`, `Yesterday`, `Thursday, Dec 3`).
pub fn format_date_divider(ms: u64) -> String {
    let Some(dt) = Local.timestamp_millis_opt(ms as i64).single() else {
        return String::new();
    };
    let now = Local::now();
    let days = (now.date_naive() - dt.date_naive()).num_days();
    if days == 0 {
        "Today".to_owned()
    } else if days == 1 {
        "Yesterday".to_owned()
    } else if dt.year() == now.year() {
        dt.format("%A, %b %-d").to_string()
    } else {
        dt.format("%A, %b %-d, %Y").to_string()
    }
}

/// Human-readable file size (`14.2 KB`, `3.8 MB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else {
        format!("{:.2} GB", b / GB)
    }
}

/// Formats a disappearing-message duration in seconds into crisp text.
pub fn format_expire_timer(secs: u64) -> String {
    match secs {
        0 => "Off".to_owned(),
        30 => "30 seconds".to_owned(),
        300 => "5 minutes".to_owned(),
        3600 => "1 hour".to_owned(),
        28800 => "8 hours".to_owned(),
        86400 => "1 day".to_owned(),
        604800 => "1 week".to_owned(),
        2419200 => "4 weeks".to_owned(),
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 86400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86400),
    }
}

/// Formats Signal's 60-digit safety number as 12 groups of 5 digits across 3 rows.
pub fn format_safety_number_rows(raw: &str) -> Vec<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    let groups: Vec<&str> = digits.as_bytes().chunks(5).filter_map(|c| std::str::from_utf8(c).ok()).collect();
    groups.chunks(4).map(|row| row.join("  ")).collect()
}

/// Formats voice-note duration in ms as `0:14`.
pub fn format_duration_ms(ms: u64) -> String {
    let total_secs = ms / 1000;
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    format!("{mins}:{secs:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_and_timers() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MB");
        assert_eq!(format_expire_timer(0), "Off");
        assert_eq!(format_expire_timer(604800), "1 week");
        assert_eq!(format_duration_ms(74_000), "1:14");
    }

    #[test]
    fn formats_safety_number_into_three_rows() {
        let raw = "123456789012345678901234567890123456789012345678901234567890";
        let rows = format_safety_number_rows(raw);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], "12345  67890  12345  67890");
    }
}
