//! Process-wide stdout logging, configured by the binary at startup.

use std::{
    fmt::{self, Write as _},
    io::{self, Write as _},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogFormat {
    Text,
    Json,
}

static JSON: AtomicBool = AtomicBool::new(false);
static DEBUG: AtomicBool = AtomicBool::new(false);
pub const PLUGIN_METADATA: &str = "logging/plugin";
/// Marks an Error already logged by the errors Plugin.
pub const ERROR_LOGGED_METADATA: &str = "logging/errors-logged";

/// Select the format used by subsequent log entries.
pub fn init(format: LogFormat) {
    JSON.store(format == LogFormat::Json, Ordering::Relaxed);
}

/// Enable or disable process-wide debug logging.
pub fn set_debug_enabled(enabled: bool) {
    DEBUG.store(enabled, Ordering::Relaxed);
}

/// Return whether debug entries should be emitted.
#[must_use]
pub fn debug_enabled() -> bool {
    DEBUG.load(Ordering::Relaxed)
}

/// Write one entry to stdout.
pub fn log(level: &str, plugin: &str, message: &str) {
    if level == "DEBUG" && !debug_enabled() {
        return;
    }
    let format = if JSON.load(Ordering::Relaxed) {
        LogFormat::Json
    } else {
        LogFormat::Text
    };
    let line = format_line(format, SystemTime::now(), level, plugin, message);
    let _ = io::stdout().lock().write_all(line.as_bytes());
}

/// Write a bounded entry without allocating on the Query path.
pub fn log_debug(plugin: &str, message: fmt::Arguments<'_>) {
    log_bounded("DEBUG", plugin, message);
}

/// Write a bounded log entry without allocating.
pub fn log_bounded(level: &str, plugin: &str, message: fmt::Arguments<'_>) {
    if level == "DEBUG" && !debug_enabled() {
        return;
    }
    let text = bounded_text(message);
    let mut line = StackText::<16384>::new();
    let format = if JSON.load(Ordering::Relaxed) {
        LogFormat::Json
    } else {
        LogFormat::Text
    };
    write_line(
        &mut line,
        format,
        SystemTime::now(),
        level,
        plugin,
        text.as_str(),
    );
    let _ = io::stdout().lock().write_all(line.as_str().as_bytes());
}

// An over-long entry is cut at 2048 octets rather than lost, so the operator still sees its start.
fn bounded_text(message: fmt::Arguments<'_>) -> StackText<2048> {
    let mut text = StackText::new();
    let _ = text.write_fmt(message);
    text
}

struct StackText<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> StackText<N> {
    fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).expect("formatted UTF-8")
    }
}

impl<const N: usize> fmt::Write for StackText<N> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let room = N - self.len;
        let mut take = value.len().min(room);
        // Cut on a character boundary so the entry stays valid UTF-8.
        while !value.is_char_boundary(take) {
            take -= 1;
        }
        self.bytes[self.len..self.len + take].copy_from_slice(&value.as_bytes()[..take]);
        self.len += take;
        if take < value.len() {
            return Err(fmt::Error);
        }
        Ok(())
    }
}

/// Format one entry with a supplied timestamp.
pub fn format_line(
    format: LogFormat,
    time: SystemTime,
    level: &str,
    plugin: &str,
    message: &str,
) -> String {
    let mut line = String::with_capacity(128 + 6 * (level.len() + plugin.len() + message.len()));
    write_line(&mut line, format, time, level, plugin, message);
    line
}

fn write_line(
    line: &mut impl fmt::Write,
    format: LogFormat,
    time: SystemTime,
    level: &str,
    plugin: &str,
    message: &str,
) {
    match format {
        LogFormat::Text => {
            write_timestamp(line, time);
            let _ = write!(line, " {level} ");
            if !plugin.is_empty() {
                let _ = write!(line, "{plugin}: ");
            }
            let _ = writeln!(line, "{message}");
        }
        LogFormat::Json => {
            // RFC 8259 §4: Each JSON log line is one object with its members.
            let _ = line.write_str("{\"timestamp\":\"");
            write_timestamp(line, time);
            let _ = line.write_str("\",\"level\":");
            json_string(line, level);
            let _ = line.write_str(",\"plugin\":");
            json_string(line, plugin);
            let _ = line.write_str(",\"message\":");
            json_string(line, message);
            let _ = line.write_str("}\n");
        }
    }
}

// RFC 8259 §7: JSON strings escape quotation marks, reverse solidus, and control characters.
fn json_string(out: &mut impl fmt::Write, value: &str) {
    let _ = out.write_char('"');
    for c in value.chars() {
        match c {
            '"' => {
                let _ = out.write_str("\\\"");
            }
            '\\' => {
                let _ = out.write_str("\\\\");
            }
            '\n' => {
                let _ = out.write_str("\\n");
            }
            '\r' => {
                let _ = out.write_str("\\r");
            }
            '\t' => {
                let _ = out.write_str("\\t");
            }
            c if c <= '\u{1f}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = out.write_char(c);
            }
        }
    }
    let _ = out.write_char('"');
}

// RFC 3339 §5.3: Omit fractional seconds, a rarely used option.
fn write_timestamp(out: &mut impl fmt::Write, time: SystemTime) {
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => signed_seconds(duration, false),
        Err(error) => signed_seconds(error.duration(), true),
    };
    // RFC 3339 §5.7: Convert Unix days into a valid Gregorian date.
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    // Gregorian civil date from days since 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    // RFC 3339 §3: Generate a four-digit year; saturate out-of-range years.
    let (year, month, day, day_seconds) = if year > 9999 {
        (9999, 12, 31, 86_399)
    } else if year < 0 {
        (0, 1, 1, 0)
    } else {
        (year, month, day, day_seconds)
    };
    // RFC 3339 §4.1: Emit timestamps in UTC to avoid local time-zone rules.
    // RFC 3339 §5.7: Emit ordinary UTC seconds and hours from 00 through 23.
    // RFC 3339 §5.6: Generate timestamps with uppercase T and Z.
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3600,
        day_seconds % 3600 / 60,
        day_seconds % 60
    );
}

fn signed_seconds(duration: Duration, before_epoch: bool) -> i64 {
    // RFC 3339 §5.6: Bound conversion before formatting four-digit date-fullyear.
    let seconds = duration.as_secs().min(i64::MAX as u64) as i64;
    if before_epoch {
        -seconds - i64::from(duration.subsec_nanos() != 0)
    } else {
        seconds
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_clamp_four_digit_years_and_saturate_far_future_seconds() {
        let before_year_zero = UNIX_EPOCH - std::time::Duration::from_secs(62_167_219_201);
        let after_year_9999 = UNIX_EPOCH + std::time::Duration::from_secs(253_402_300_800);
        let far_future = UNIX_EPOCH
            .checked_add(Duration::from_secs(i64::MAX as u64))
            .expect("platform supports its maximum signed timestamp");

        assert!(
            format_line(LogFormat::Text, before_year_zero, "INFO", "", "")
                .starts_with("0000-01-01T00:00:00Z")
        );
        assert!([after_year_9999, far_future].into_iter().all(|time| {
            format_line(LogFormat::Text, time, "INFO", "", "").starts_with("9999-12-31T23:59:59Z")
        }));
        assert_eq!(
            signed_seconds(Duration::from_secs(u64::MAX), false),
            i64::MAX
        );
    }

    #[test]
    fn over_long_entry_is_truncated_on_a_character_boundary() {
        let long = "é".repeat(3000);
        let text = bounded_text(format_args!("{long}"));
        assert_eq!(text.as_str().len(), 2048);
        assert!(text.as_str().chars().all(|c| c == 'é'));
    }

    #[test]
    fn short_entry_is_kept_whole() {
        assert_eq!(bounded_text(format_args!("a {}", 1)).as_str(), "a 1");
    }
}
