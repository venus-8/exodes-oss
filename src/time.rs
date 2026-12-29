//! The clock of the server and the RFC 3339 times of the API. Times are Unix milliseconds.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The value of `fixed` while the system clock is read.
const SYSTEM: i64 = i64::MIN;

const DAY_SECONDS: i64 = 86_400;

/// Every time the server compares or records comes from `now_ms`.
pub struct Clock {
    fixed: AtomicI64,
}

impl Clock {
    pub fn system() -> Self {
        Self { fixed: AtomicI64::new(SYSTEM) }
    }

    pub fn now_ms(&self) -> i64 {
        let fixed = self.fixed.load(Ordering::SeqCst);
        if fixed != SYSTEM {
            return fixed;
        }
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(since) => i64::try_from(since.as_millis()).unwrap_or(i64::MAX),
            // A clock before 1970 is broken: a token with an expiry is then refused.
            Err(_) => i64::MAX,
        }
    }

    #[cfg(test)]
    pub fn set(&self, ms: i64) {
        self.fixed.store(ms, Ordering::SeqCst);
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ`, to the second.
pub fn format(ms: i64) -> String {
    let seconds = ms.div_euclid(1000);
    let (year, month, day) = date(seconds.div_euclid(DAY_SECONDS));
    let time = seconds.rem_euclid(DAY_SECONDS);
    let (hour, minute, second) = (time / 3600, time / 60 % 60, time % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// A UTC time of RFC 3339: the zone is `Z` or `+00:00`. A fraction of a second is checked and
/// dropped, so that what is stored is what `format` shows.
pub fn parse(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = digits(bytes, 0, 4)?;
    let month = digits(bytes, 5, 7)?;
    let day = digits(bytes, 8, 10)?;
    let hour = digits(bytes, 11, 13)?;
    let minute = digits(bytes, 14, 16)?;
    let second = digits(bytes, 17, 19)?;
    let mut at = 19;
    if bytes[at] == b'.' {
        at += 1;
        let start = at;
        while at < bytes.len() && bytes[at].is_ascii_digit() {
            at += 1;
        }
        if at == start {
            return None;
        }
    }
    let zone = &bytes[at..];
    if zone != &b"Z"[..] && zone != &b"+00:00"[..] {
        return None;
    }
    if month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days(year, month, day);
    // A day that its month does not have comes back as another date.
    if date(days) != (year, month, day) {
        return None;
    }
    Some((days * DAY_SECONDS + hour * 3600 + minute * 60 + second) * 1000)
}

fn digits(bytes: &[u8], from: usize, to: usize) -> Option<i64> {
    let mut number = 0;
    for at in from..to {
        if !bytes[at].is_ascii_digit() {
            return None;
        }
        number = number * 10 + i64::from(bytes[at] - b'0');
    }
    Some(number)
}

/// Days since 1970-01-01 of a date of the Gregorian calendar. The years of the computation start
/// in March, so that the leap day is the last day of one; 400 of them have 146097 days.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// The date that is `days` after 1970-01-01.
fn date(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let of_era = days.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = era * 400 + year + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_times_are_read_and_written() {
        for (text, ms) in [
            ("1970-01-01T00:00:00Z", 0),
            ("1969-12-31T23:59:59Z", -1000),
            ("2000-02-29T12:30:45Z", 951_827_445_000),
            ("2030-01-01T12:00:00Z", 1_893_499_200_000),
            ("9999-12-31T23:59:59Z", 253_402_300_799_000),
        ] {
            assert_eq!(parse(text), Some(ms), "{text}");
            assert_eq!(format(ms), text);
        }
        assert_eq!(parse("1970-01-01T00:00:01.999999Z"), Some(1000));
        assert_eq!(parse("1970-01-01T00:00:01+00:00"), Some(1000));
    }

    #[test]
    fn what_is_not_a_utc_time_is_refused() {
        for text in [
            "",
            "2030-01-01",
            "2030-01-01T12:00:00",
            "2030-01-01 12:00:00Z",
            "2030-01-01t12:00:00z",
            "2030-01-01T12:00:00+01:00",
            "2030-01-01T12:00:00.Z",
            "2030-01-01T12:00:00Zx",
            "2030-00-01T12:00:00Z",
            "2030-13-01T12:00:00Z",
            "2030-01-00T12:00:00Z",
            "2030-02-29T12:00:00Z",
            "2100-02-29T12:00:00Z",
            "2030-04-31T12:00:00Z",
            "2030-01-01T24:00:00Z",
            "2030-01-01T12:60:00Z",
            "2030-01-01T12:00:60Z",
            "+030-01-01T12:00:00Z",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
    }

    #[test]
    fn the_clock_can_be_set() {
        let clock = Clock::system();
        assert!(clock.now_ms() > 1_700_000_000_000);
        clock.set(5);
        assert_eq!(clock.now_ms(), 5);
    }
}
