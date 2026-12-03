//! Weekly time windows of a rule. Pure.
//!
//! A schedule carries its own offset from UTC, fixed when it is made: a standard user may change
//! the time zone of a Windows machine, which must not move a rule's hours. The price: daylight
//! saving time is not followed.

use serde::{Deserialize, Serialize};
use std::fmt;

/// All seven days.
pub const ALL_DAYS: u8 = 0b111_1111;
const MINUTES_PER_DAY: u16 = 24 * 60;
/// Offsets run from UTC-14 to UTC+14.
const MAX_OFFSET: i16 = 14 * 60;
const DAY_NAMES: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// Bit 0 = Monday ... bit 6 = Sunday: the days on which the window *starts*.
    pub days: u8,
    /// Minute of the day the window starts (0..1440).
    pub start: u16,
    /// Minute of the day it ends, not included (1..=1440). Not above `start` = the next day.
    pub end: u16,
    /// Minutes the local time of the window is ahead of UTC.
    pub utc_offset: i16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ScheduleError {
    Days,
    Time,
    Empty,
    Offset,
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Days => write!(f, "days must be names such as mon-fri,sun"),
            Self::Time => write!(f, "hours must look like 08:00-17:30"),
            Self::Empty => write!(f, "the window starts when it ends"),
            Self::Offset => write!(f, "the offset from UTC must be within 14 hours"),
        }
    }
}

impl std::error::Error for ScheduleError {}

impl Schedule {
    pub fn validate(&self) -> Result<(), ScheduleError> {
        if self.days == 0 || self.days > ALL_DAYS {
            return Err(ScheduleError::Days);
        }
        if self.start >= MINUTES_PER_DAY || self.end == 0 || self.end > MINUTES_PER_DAY {
            return Err(ScheduleError::Time);
        }
        if self.start == self.end {
            return Err(ScheduleError::Empty);
        }
        if self.utc_offset.unsigned_abs() > MAX_OFFSET.unsigned_abs() {
            return Err(ScheduleError::Offset);
        }
        Ok(())
    }

    /// Whether the window is open at `unix` seconds (UTC).
    pub fn active_at(&self, unix: u64) -> bool {
        let local = i64::try_from(unix)
            .unwrap_or(i64::MAX)
            .saturating_add(i64::from(self.utc_offset) * 60);
        let day = local.div_euclid(86_400);
        let minute = local.rem_euclid(86_400) / 60;
        // 1 January 1970 was a Thursday (3 with Monday = 0).
        let weekday = (day.rem_euclid(7) + 3) % 7;
        let on = |d: i64| self.days & (1u8 << d) != 0;
        let (start, end) = (i64::from(self.start), i64::from(self.end));
        if start < end {
            on(weekday) && minute >= start && minute < end
        } else {
            // Over midnight: the evening of a chosen day and the morning after it.
            (on(weekday) && minute >= start) || (on((weekday + 6) % 7) && minute < end)
        }
    }

    /// `mon-fri,sun` (or `all`).
    pub fn parse_days(text: &str) -> Result<u8, ScheduleError> {
        let text = text.trim().to_ascii_lowercase();
        if text == "all" {
            return Ok(ALL_DAYS);
        }
        let day = |s: &str| {
            DAY_NAMES
                .iter()
                .position(|n| *n == s.trim())
                .ok_or(ScheduleError::Days)
        };
        let mut mask = 0u8;
        for part in text.split(',') {
            let (a, b) = match part.split_once('-') {
                Some((a, b)) => (day(a)?, day(b)?),
                None => {
                    let d = day(part)?;
                    (d, d)
                }
            };
            // `fri-mon` runs over the weekend.
            let mut d = a;
            loop {
                mask |= 1 << d;
                if d == b {
                    break;
                }
                d = (d + 1) % 7;
            }
        }
        Ok(mask)
    }

    /// `HH:MM-HH:MM`; `24:00` is allowed as an end.
    pub fn parse_hours(text: &str) -> Result<(u16, u16), ScheduleError> {
        let time = |s: &str| {
            let (h, m) = s.trim().split_once(':').ok_or(ScheduleError::Time)?;
            let num = |v: &str| {
                if v.is_empty() || v.len() > 2 || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ScheduleError::Time);
                }
                v.parse::<u16>().map_err(|_| ScheduleError::Time)
            };
            let (h, m) = (num(h)?, num(m)?);
            if m > 59 || h > 24 || (h == 24 && m != 0) {
                return Err(ScheduleError::Time);
            }
            Ok(h * 60 + m)
        };
        let (a, b) = text.split_once('-').ok_or(ScheduleError::Time)?;
        Ok((time(a)?, time(b)?))
    }

    pub fn days_text(&self) -> String {
        if self.days == ALL_DAYS {
            return "all".into();
        }
        let mut parts = Vec::new();
        let mut d = 0;
        while d < 7 {
            if self.days & (1 << d) == 0 {
                d += 1;
                continue;
            }
            let from = d;
            while d + 1 < 7 && self.days & (1 << (d + 1)) != 0 {
                d += 1;
            }
            parts.push(match d - from {
                0 => DAY_NAMES[from].to_string(),
                1 => format!("{},{}", DAY_NAMES[from], DAY_NAMES[d]),
                _ => format!("{}-{}", DAY_NAMES[from], DAY_NAMES[d]),
            });
            d += 1;
        }
        parts.join(",")
    }
}

impl fmt::Display for Schedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.utc_offset < 0 { '-' } else { '+' };
        let off = self.utc_offset.unsigned_abs();
        write!(
            f,
            "{} {:02}:{:02}-{:02}:{:02} UTC{sign}{:02}:{:02}",
            self.days_text(),
            self.start / 60,
            self.start % 60,
            self.end / 60,
            self.end % 60,
            off / 60,
            off % 60
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Monday 2026-11-30 00:00 UTC.
    const MONDAY: u64 = 1_795_996_800;

    fn at(day: u64, h: u64, m: u64) -> u64 {
        MONDAY + day * 86_400 + h * 3600 + m * 60
    }

    fn window(days: &str, hours: &str, utc_offset: i16) -> Schedule {
        let (start, end) = Schedule::parse_hours(hours).unwrap();
        let s = Schedule {
            days: Schedule::parse_days(days).unwrap(),
            start,
            end,
            utc_offset,
        };
        s.validate().unwrap();
        s
    }

    #[test]
    fn monday_is_a_monday() {
        // Thursday 1 January 1970 plus whole weeks and four days.
        assert_eq!((MONDAY / 86_400) % 7, 4);
    }

    #[test]
    fn a_day_window_includes_its_start_and_not_its_end() {
        let s = window("mon-fri", "08:00-17:30", 0);
        assert!(!s.active_at(at(0, 7, 59)));
        assert!(s.active_at(at(0, 8, 0)));
        assert!(s.active_at(at(4, 17, 29)));
        assert!(!s.active_at(at(4, 17, 30)));
        assert!(!s.active_at(at(5, 12, 0)), "Saturday");
    }

    #[test]
    fn a_window_over_midnight_belongs_to_the_day_it_starts() {
        let s = window("fri", "22:00-06:00", 0);
        assert!(s.active_at(at(4, 23, 0)));
        assert!(s.active_at(at(5, 5, 59)), "Saturday morning");
        assert!(!s.active_at(at(4, 5, 0)), "Friday morning is Thursday's");
        assert!(!s.active_at(at(5, 23, 0)));
        let sunday = window("sun", "22:00-06:00", 0);
        assert!(sunday.active_at(at(7, 1, 0)), "Monday after a Sunday");
    }

    #[test]
    fn the_offset_moves_the_window() {
        let s = window("mon", "08:00-09:00", 7 * 60);
        assert!(s.active_at(at(0, 1, 30)));
        assert!(!s.active_at(at(0, 8, 30)));
        let west = window("mon", "23:00-24:00", -5 * 60);
        assert!(west.active_at(at(1, 4, 30)), "Tuesday 04:30 UTC");
    }

    #[test]
    fn texts_parse_and_print() {
        assert_eq!(Schedule::parse_days("all"), Ok(ALL_DAYS));
        assert_eq!(Schedule::parse_days("Fri-Mon"), Ok(0b111_0001));
        assert_eq!(
            window("mon,wed-fri", "0:00-24:00", 0).days_text(),
            "mon,wed-fri"
        );
        assert_eq!(
            window("sat,sun", "9:05-10:00", -330).to_string(),
            "sat,sun 09:05-10:00 UTC-05:30"
        );
        for bad in ["", "monday", "mon-", "mon,,tue"] {
            assert!(Schedule::parse_days(bad).is_err(), "{bad:?}");
        }
        for bad in [
            "",
            "8-9",
            "08:00",
            "08:60-09:00",
            "24:01-25:00",
            "+1:00-2:00",
        ] {
            assert!(Schedule::parse_hours(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn validate_refuses_empty_and_out_of_range() {
        let ok = window("mon", "01:00-02:00", 0);
        for bad in [
            Schedule { days: 0, ..ok },
            Schedule { days: 128, ..ok },
            Schedule { start: 1440, ..ok },
            Schedule { end: 0, ..ok },
            Schedule { end: 1441, ..ok },
            Schedule {
                end: ok.start,
                ..ok
            },
            Schedule {
                utc_offset: 841,
                ..ok
            },
            Schedule {
                utc_offset: i16::MIN,
                ..ok
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn extreme_times_do_not_overflow() {
        let s = window("all", "00:00-24:00", 840);
        assert!(s.active_at(u64::MAX));
        assert!(s.active_at(0));
    }
}
