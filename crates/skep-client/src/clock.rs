//! A time of the board's, as a person reads it: its day, and its minute, in UTC.

/// Returns the day of `time`, milliseconds since the Unix epoch, as
/// `2026-12-24`, in UTC.
pub(crate) fn day(time: u64) -> String {
    // Howard Hinnant's `civil_from_days`, over the days since 0000-03-01.
    let days = time / 86_400_000 + 719_468;
    let (era, of_era) = (days / 146_097, days % 146_097);
    let year = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let shifted = (5 * of_year + 2) / 153;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    format!("{:04}-{month:02}-{:02}", year + era * 400 + u64::from(month <= 2), of_year - (153 * shifted + 2) / 5 + 1)
}

/// Returns `time` as `2026-12-24 at 17:31 UTC`.
pub fn clock(time: u64) -> String {
    let minutes = time / 60_000 % 1_440;
    format!("{} at {:02}:{:02} UTC", day(time), minutes / 60, minutes % 60)
}
