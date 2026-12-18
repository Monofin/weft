//! Matter epoch-s (seconds since 2000-01-01T00:00:00Z) and the X.509 Time
//! forms it maps to (6.5.7).

use crate::der::{self, DerError, tag};

/// Seconds from the Unix epoch to the Matter epoch, 2000-01-01T00:00:00Z.
pub const MATTER_EPOCH_UNIX: u64 = 946_684_800;

/// The not-after value meaning "no well-defined expiration date",
/// X.509 99991231235959Z (6.5.7).
pub const NO_EXPIRY: u32 = 0;

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp as i64 + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day count since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A UTC calendar time. Ordering is chronological.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Civil {
    /// Year.
    pub year: i64,
    /// Month, 1 to 12.
    pub month: u32,
    /// Day, 1 to 31.
    pub day: u32,
    /// Hour.
    pub hour: u32,
    /// Minute.
    pub minute: u32,
    /// Second.
    pub second: u32,
}

impl Civil {
    /// From Matter epoch-s.
    pub fn from_epoch_s(s: u32) -> Self {
        let unix = MATTER_EPOCH_UNIX as i64 + s as i64;
        let (year, month, day) = civil_from_days(unix.div_euclid(86_400));
        let r = unix.rem_euclid(86_400) as u32;
        Self {
            year,
            month,
            day,
            hour: r / 3600,
            minute: r / 60 % 60,
            second: r % 60,
        }
    }

    /// To Matter epoch-s, if it fits.
    pub fn to_epoch_s(&self) -> Option<u32> {
        let unix = days_from_civil(self.year, self.month, self.day) * 86_400
            + (self.hour * 3600 + self.minute * 60 + self.second) as i64;
        u32::try_from(unix - MATTER_EPOCH_UNIX as i64).ok()
    }
}

/// The X.509 Time of a not-before or not-after value: UTCTime through
/// 2049, GeneralizedTime from 2050 (RFC 5280 4.1.2.5); not-after 0 is
/// 99991231235959Z.
pub fn to_der(epoch_s: u32, is_not_after: bool) -> Vec<u8> {
    if is_not_after && epoch_s == NO_EXPIRY {
        return der::wrap(tag::GENERALIZED_TIME, b"99991231235959Z");
    }
    let c = Civil::from_epoch_s(epoch_s);
    let hms = format!(
        "{:02}{:02}{:02}{:02}{:02}Z",
        c.month, c.day, c.hour, c.minute, c.second
    );
    if c.year < 2050 {
        der::wrap(
            tag::UTC_TIME,
            format!("{:02}{hms}", c.year % 100).as_bytes(),
        )
    } else {
        der::wrap(
            tag::GENERALIZED_TIME,
            format!("{:04}{hms}", c.year).as_bytes(),
        )
    }
}

fn digits(s: &[u8]) -> Result<u32, DerError> {
    s.iter().try_fold(0u32, |acc, b| {
        if b.is_ascii_digit() {
            Ok(acc * 10 + u32::from(b - b'0'))
        } else {
            Err(DerError)
        }
    })
}

/// An X.509 Time as a calendar time. `None` for 99991231235959Z.
pub fn parse(t: &der::Tlv<'_>) -> Result<Option<Civil>, DerError> {
    let (year, rest) = match (t.tag, t.contents.len()) {
        (tag::UTC_TIME, 13) => {
            let yy = digits(&t.contents[..2])? as i64;
            (
                if yy >= 50 { 1900 + yy } else { 2000 + yy },
                &t.contents[2..],
            )
        }
        (tag::GENERALIZED_TIME, 15) => (digits(&t.contents[..4])? as i64, &t.contents[4..]),
        _ => return Err(DerError),
    };
    if rest[10] != b'Z' {
        return Err(DerError);
    }
    let c = Civil {
        year,
        month: digits(&rest[0..2])?,
        day: digits(&rest[2..4])?,
        hour: digits(&rest[4..6])?,
        minute: digits(&rest[6..8])?,
        second: digits(&rest[8..10])?,
    };
    if t.tag == tag::GENERALIZED_TIME && t.contents == b"99991231235959Z" {
        return Ok(None);
    }
    if !(1..=12).contains(&c.month)
        || !(1..=31).contains(&c.day)
        || c.hour > 23
        || c.minute > 59
        || c.second > 59
    {
        return Err(DerError);
    }
    Ok(Some(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_round_trip() {
        // The RCAC example of 6.5.15.1: Oct 15 14:23:43 2020 GMT.
        let c = Civil::from_epoch_s(0x271B_17EF);
        assert_eq!(
            (c.year, c.month, c.day, c.hour, c.minute, c.second),
            (2020, 10, 15, 14, 23, 43)
        );
        assert_eq!(c.to_epoch_s(), Some(0x271B_17EF));
        assert_eq!(
            to_der(0x271B_17EF, false),
            der::wrap(tag::UTC_TIME, b"201015142343Z")
        );
        assert_eq!(
            to_der(0, true),
            der::wrap(tag::GENERALIZED_TIME, b"99991231235959Z")
        );
        assert_eq!(to_der(0, false), der::wrap(tag::UTC_TIME, b"000101000000Z"));
        let y2050 = Civil {
            year: 2050,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        };
        let s = y2050.to_epoch_s().unwrap();
        assert_eq!(
            to_der(s, false),
            der::wrap(tag::GENERALIZED_TIME, b"20500101000000Z")
        );
        assert_eq!(
            to_der(s - 1, false),
            der::wrap(tag::UTC_TIME, b"491231235959Z")
        );
        for v in [0u32, 1, 86_399, 86_400, 0x271B_17EF, u32::MAX] {
            assert_eq!(Civil::from_epoch_s(v).to_epoch_s(), Some(v));
            let d = to_der(v, false);
            let t = der::single(&d, d[0]).unwrap();
            assert_eq!(parse(&t).unwrap().unwrap().to_epoch_s(), Some(v));
        }
    }
}
