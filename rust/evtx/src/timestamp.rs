//! UTC presentation of EVTX timestamps. Keep the integer nanoseconds intact.
use pyo3::prelude::*;

#[pyfunction]
pub fn format_filetime(ns: i128) -> Option<String> {
    // Limit acceleration to the portable datetime.fromtimestamp range
    // (1970 through 3000). Python retains platform-specific error handling.
    if !(0..32_535_216_000_000_000_000).contains(&ns) {
        return None;
    }
    let seconds = (ns / 1_000_000_000) as u64;
    let nanos = ns % 1_000_000_000;
    // 134774 days from 1601-01-01 to the Unix epoch. This origin starts
    // a Gregorian 400-year cycle. Keep the final leap day within its cycle.
    let mut days = seconds / 86_400 + 134_774;
    let mut year = 1601 + 400 * (days / 146_097);
    days %= 146_097;
    let centuries = (days / 36_524).min(3);
    days -= centuries * 36_524;
    year += centuries * 100 + 4 * (days / 1461);
    days %= 1461;
    let years = (days / 365).min(3);
    year += years;
    days -= years * 365;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        28 + u64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    for (index, length) in lengths.into_iter().enumerate() {
        if days < length {
            let month = index + 1;
            let day = days + 1;
            let hour = seconds / 3600 % 24;
            let minute = seconds / 60 % 60;
            let second = seconds % 60;
            return Some(format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z"
            ));
        }
        days -= length;
    }
    None
}
