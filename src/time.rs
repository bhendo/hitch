//! Wall-clock time for credential expiry, in one fixed format (ADR-003).
//!
//! AWS reports when tokens and credentials expire, and `credential_process`
//! output gives `Expiration` as an RFC 3339 time. The standard library can't
//! format or parse dates, so this module handles the one format hitch writes:
//! `YYYY-MM-DDTHH:MM:SSZ`, in UTC, from 1970 to 9999. It also reads the wider
//! RFC 3339 forms the AWS CLI writes, with a numeric offset or a fraction of a
//! second.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// A point in time, in whole seconds since the Unix epoch, no later than
/// 9999-12-31T23:59:59Z.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Timestamp(u64);

/// A string that isn't a time in hitch's RFC 3339 format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidTimestamp;

impl fmt::Display for InvalidTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a time like 2026-12-11T18:00:00Z")
    }
}

impl std::error::Error for InvalidTimestamp {}

const SECONDS_PER_DAY: u64 = 86_400;
const FIRST_YEAR: u64 = 1970;
const LAST_YEAR: u64 = 9999;

impl Timestamp {
    /// The latest time hitch represents: 9999-12-31T23:59:59Z.
    pub const MAX: Self = Self(253_402_300_799);

    /// The time `seconds` after the Unix epoch, capped at [`Timestamp::MAX`].
    pub fn from_unix_seconds(seconds: u64) -> Self {
        Self(seconds.min(Self::MAX.0))
    }

    /// The time `seconds` after the Unix epoch, or `None` if that is before
    /// the epoch or after [`Timestamp::MAX`]. For times from outside hitch,
    /// where capping would hide a mistake such as milliseconds read as
    /// seconds.
    pub fn checked_from_unix_seconds(seconds: i64) -> Option<Self> {
        u64::try_from(seconds)
            .ok()
            .filter(|&seconds| seconds <= Self::MAX.0)
            .map(Self)
    }

    /// This time plus `duration`, rounded down to whole seconds and capped at
    /// [`Timestamp::MAX`].
    pub fn saturating_add(self, duration: Duration) -> Self {
        Self::from_unix_seconds(self.0.saturating_add(duration.as_secs()))
    }

    /// Parses a time in exactly the format [`Display`](fmt::Display) writes.
    pub fn parse(text: &str) -> Result<Self, InvalidTimestamp> {
        let date_time = text.strip_suffix('Z').ok_or(InvalidTimestamp)?;
        date_time_seconds(date_time).map(Self)
    }

    /// Parses an RFC 3339 time written by something other than hitch, such
    /// as the AWS CLI: the format above, optionally with a fraction of a
    /// second, which is dropped, and with `Z` or a numeric offset such as
    /// `+00:00`.
    pub fn parse_rfc3339(text: &str) -> Result<Self, InvalidTimestamp> {
        let (date_time, rest) = text
            .split_at_checked(PATTERN.len())
            .ok_or(InvalidTimestamp)?;
        let local = date_time_seconds(date_time)?;
        let zone = match rest.strip_prefix('.') {
            Some(fraction) => {
                let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
                // Digits are one byte each, so this can't split a character.
                fraction
                    .get(digits..)
                    .filter(|_| digits > 0)
                    .ok_or(InvalidTimestamp)?
            }
            None => rest,
        };
        let seconds = match *zone.as_bytes() {
            [b'Z'] => Some(local),
            [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2]
                if [h1, h2, m1, m2].iter().all(u8::is_ascii_digit) =>
            {
                let number = |tens: u8, ones: u8| u64::from((tens - b'0') * 10 + (ones - b'0'));
                let (hours, minutes) = (number(h1, h2), number(m1, m2));
                let offset = hours * 3600 + minutes * 60;
                // A time written with a positive offset is ahead of UTC.
                match sign {
                    _ if hours > 23 || minutes > 59 => None,
                    b'+' => local.checked_sub(offset),
                    _ => local.checked_add(offset),
                }
            }
            _ => None,
        };
        seconds
            .filter(|&seconds| seconds <= Self::MAX.0)
            .map(Self)
            .ok_or(InvalidTimestamp)
    }
}

/// `YYYY-MM-DDTHH:MM:SS`, with `d` for a digit.
const PATTERN: &[u8] = b"dddd-dd-ddTdd:dd:dd";

/// The seconds from the Unix epoch to `text`, a UTC time written as
/// `YYYY-MM-DDTHH:MM:SS`, from 1970 to 9999.
fn date_time_seconds(text: &str) -> Result<u64, InvalidTimestamp> {
    // Every byte is checked against the pattern, so `get` below can't split
    // a character and the numbers are plain ASCII digits.
    let bytes = text.as_bytes();
    let matches = bytes.len() == PATTERN.len()
        && bytes.iter().zip(PATTERN).all(|(&byte, &expected)| {
            if expected == b'd' {
                byte.is_ascii_digit()
            } else {
                byte == expected
            }
        });
    if !matches {
        return Err(InvalidTimestamp);
    }
    let number = |range: std::ops::Range<usize>| {
        text.get(range)
            .and_then(|digits| digits.parse::<u64>().ok())
            .ok_or(InvalidTimestamp)
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let valid = year >= FIRST_YEAR
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !valid {
        return Err(InvalidTimestamp);
    }
    let days = (FIRST_YEAR..year).map(days_in_year).sum::<u64>()
        + (1..month).map(|m| days_in_month(year, m)).sum::<u64>()
        + (day - 1);
    Ok(days * SECONDS_PER_DAY + hour * 3600 + minute * 60 + second)
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut days = self.0 / SECONDS_PER_DAY;
        let time_of_day = self.0 % SECONDS_PER_DAY;
        let mut year = FIRST_YEAR;
        // At most 8030 steps, since times are capped in the year 9999.
        while year < LAST_YEAR && days >= days_in_year(year) {
            days -= days_in_year(year);
            year += 1;
        }
        let mut month = 1;
        while month < 12 && days >= days_in_month(year, month) {
            days -= days_in_month(year, month);
            month += 1;
        }
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z",
            day = days + 1,
            hour = time_of_day / 3600,
            minute = time_of_day % 3600 / 60,
            second = time_of_day % 60,
        )
    }
}

fn is_leap_year(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_in_year(year: u64) -> u64 {
    if is_leap_year(year) { 366 } else { 365 }
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if is_leap_year(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl From<Timestamp> for String {
    fn from(timestamp: Timestamp) -> Self {
        timestamp.to_string()
    }
}

impl TryFrom<String> for Timestamp {
    type Error = InvalidTimestamp;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

/// The current time. Passed in so tests control time.
pub trait Clock {
    /// The current time.
    fn now(&self) -> Timestamp;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        // A clock set before 1970 reads as the epoch, so everything looks
        // expired rather than valid.
        let since_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Timestamp::from_unix_seconds(since_epoch.as_secs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Times and their Unix seconds, from `date -u -j -f`.
    const VECTORS: &[(&str, u64)] = &[
        ("1970-01-01T00:00:00Z", 0),
        ("2000-02-29T00:00:00Z", 951_782_400),
        ("2024-02-29T12:34:56Z", 1_709_210_096),
        ("2025-12-31T23:59:59Z", 1_767_225_599),
        ("2026-12-11T18:00:00Z", 1_797_012_000),
        ("2100-03-01T00:00:00Z", 4_107_542_400),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
    ];

    #[test]
    fn formats_known_times() {
        for &(text, seconds) in VECTORS {
            assert_eq!(Timestamp::from_unix_seconds(seconds).to_string(), text);
        }
    }

    #[test]
    fn parses_known_times() {
        for &(text, seconds) in VECTORS {
            assert_eq!(
                Timestamp::parse(text),
                Ok(Timestamp::from_unix_seconds(seconds)),
                "{text}"
            );
        }
    }

    #[test]
    fn formatting_and_parsing_round_trip() {
        // Strides that aren't a multiple of a day, hour or minute visit many
        // different dates and times of day: sparsely over the whole range
        // (dates far from 1970 are slow to convert in debug builds), densely
        // around the present (2024 to 2028).
        let sweeps = [
            (0, Timestamp::MAX.0, 777_777_777),
            (1_704_067_200, 1_830_297_600, 9_999),
        ];
        for (start, end, stride) in sweeps {
            for seconds in (start..=end).step_by(stride) {
                let timestamp = Timestamp::from_unix_seconds(seconds);
                assert_eq!(
                    Timestamp::parse(&timestamp.to_string()),
                    Ok(timestamp),
                    "{timestamp}"
                );
            }
        }
    }

    #[test]
    fn rejects_anything_but_the_exact_format() {
        for text in [
            "",
            "2026-12-11T18:00:00",
            "2026-12-11 18:00:00Z",
            "2026-12-11t18:00:00z",
            "2026-12-11T18:00:00.000Z",
            "2026-12-11T18:00:00+00:00",
            "+2026-12-11T18:00:00Z",
            " 2026-12-11T18:00:00Z",
            "2026-12-11T18:00:00Z ",
            "2026-1-11T18:00:00Z",
            "2026-12-11T18:0:00Z",
            "20261211T180000Z",
            "2026-12-11T18:00:0aZ",
            "2026-12-11T18:00:-1Z",
            "2026-12-11T18:00:+1Z",
            "２０２６-12-11T18:00:00Z",
            "1797012000",
        ] {
            assert_eq!(Timestamp::parse(text), Err(InvalidTimestamp), "{text:?}");
        }
    }

    #[test]
    fn rejects_impossible_dates_and_times() {
        for text in [
            "1969-12-31T23:59:59Z",
            "2026-00-11T18:00:00Z",
            "2026-13-11T18:00:00Z",
            "2026-12-00T18:00:00Z",
            "2026-12-32T18:00:00Z",
            "2026-04-31T18:00:00Z",
            "2026-02-29T18:00:00Z",
            "2100-02-29T18:00:00Z",
            "2026-12-11T24:00:00Z",
            "2026-12-11T18:60:00Z",
            "2026-12-11T18:00:60Z",
        ] {
            assert_eq!(Timestamp::parse(text), Err(InvalidTimestamp), "{text:?}");
        }
        assert!(Timestamp::parse("2000-02-29T18:00:00Z").is_ok());
    }

    #[test]
    fn rfc3339_times_may_have_an_offset_and_a_fraction() {
        let expected = Ok(Timestamp::from_unix_seconds(1_797_012_000));
        for text in [
            "2026-12-11T18:00:00Z",
            // What `aws configure export-credentials` prints.
            "2026-12-11T18:00:00+00:00",
            "2026-12-11T18:00:00-00:00",
            "2026-12-11T19:30:00+01:30",
            "2026-12-11T10:00:00-08:00",
            "2026-12-12T02:00:00+08:00",
            "2026-12-11T18:00:00.9Z",
            "2026-12-11T18:00:00.123456+00:00",
        ] {
            assert_eq!(Timestamp::parse_rfc3339(text), expected, "{text}");
        }
        for &(text, seconds) in VECTORS {
            assert_eq!(
                Timestamp::parse_rfc3339(text),
                Ok(Timestamp::from_unix_seconds(seconds)),
                "{text}"
            );
        }
    }

    #[test]
    fn rfc3339_times_outside_hitchs_range_or_malformed_are_rejected() {
        for text in [
            "",
            "2026-12-11T18:00:00",
            "2026-12-11 18:00:00Z",
            "2026-12-11t18:00:00z",
            "2026-12-11T18:00:00.Z",
            "2026-12-11T18:00:00.12a+00:00",
            "2026-12-11T18:00:00+0000",
            "2026-12-11T18:00:00+00",
            "2026-12-11T18:00:00+24:00",
            "2026-12-11T18:00:00+00:60",
            "2026-12-11T18:00:00+00:00 ",
            "2026-12-11T18:00:00ZZ",
            "2026-02-29T18:00:00+00:00",
            "2026-12-11T24:00:00+00:00",
            // Before 1970 or after 9999 once the offset is applied.
            "1970-01-01T00:00:00+00:01",
            "9999-12-31T23:59:59-00:01",
            "1797012000",
        ] {
            assert_eq!(
                Timestamp::parse_rfc3339(text),
                Err(InvalidTimestamp),
                "{text:?}"
            );
        }
        // The edges of the range, reached through an offset.
        assert_eq!(
            Timestamp::parse_rfc3339("1970-01-01T01:00:00+01:00"),
            Ok(Timestamp::from_unix_seconds(0))
        );
        assert_eq!(
            Timestamp::parse_rfc3339("9999-12-31T22:59:59-01:00"),
            Ok(Timestamp::MAX)
        );
    }

    #[test]
    fn times_after_the_year_9999_are_capped() {
        assert_eq!(Timestamp::MAX.to_string(), "9999-12-31T23:59:59Z");
        assert_eq!(Timestamp::from_unix_seconds(u64::MAX), Timestamp::MAX);
        assert_eq!(
            Timestamp::MAX.saturating_add(Duration::from_secs(1)),
            Timestamp::MAX
        );
    }

    #[test]
    fn checked_conversion_refuses_times_before_1970_or_after_9999() {
        assert_eq!(
            Timestamp::checked_from_unix_seconds(1_797_012_000),
            Some(Timestamp::from_unix_seconds(1_797_012_000))
        );
        assert_eq!(
            Timestamp::checked_from_unix_seconds(0),
            Some(Timestamp::from_unix_seconds(0))
        );
        assert_eq!(
            Timestamp::checked_from_unix_seconds(253_402_300_799),
            Some(Timestamp::MAX)
        );
        for seconds in [-1, 253_402_300_800, i64::MAX, i64::MIN] {
            assert_eq!(
                Timestamp::checked_from_unix_seconds(seconds),
                None,
                "{seconds}"
            );
        }
    }

    #[test]
    fn adding_a_duration_drops_fractions_of_a_second() {
        let start = Timestamp::from_unix_seconds(100);
        assert_eq!(
            start.saturating_add(Duration::from_millis(60_999)),
            Timestamp::from_unix_seconds(160)
        );
    }

    #[test]
    fn serializes_as_a_string() {
        let timestamp = Timestamp::from_unix_seconds(1_797_012_000);
        let json = serde_json::to_string(&timestamp).unwrap();
        assert_eq!(json, "\"2026-12-11T18:00:00Z\"");
        assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), timestamp);
        assert!(serde_json::from_str::<Timestamp>("\"2026-12-11\"").is_err());
        assert!(serde_json::from_str::<Timestamp>("1797012000").is_err());
    }

    #[test]
    fn the_system_clock_reads_the_current_time() {
        // 2026-12-11T00:00:00Z, the day this was written.
        assert!(SystemClock.now() >= Timestamp::from_unix_seconds(1_796_947_200));
    }
}
