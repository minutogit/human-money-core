//! # `src/services/utils.rs`
//!
//! General, stateless helpers for canonical JSON (RFC 8785) and UTC timestamp
//! arithmetic. Private helpers handle leap-year clamping and period rounding;
//! public API is pure and `wasm32`-compatible (no file I/O, no network).

use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};
use serde::Serialize;
use serde_json_canonicalizer::to_string;

// ---------------------------------------------------------------------------
// Private helpers — date arithmetic & formatting boilerplate
// ---------------------------------------------------------------------------

/// Returns `true` if `year` is a proleptic Gregorian leap year.
fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0) && (year % 100 != 0 || year % 400 == 0)
}

/// Returns the number of days in a given month/year using pure Gregorian arithmetic.
fn days_in_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Tries to construct a `DateTime<Utc>` from components and re-applies `nanos`.
///
/// Returns `None` if the local result is not `Single` (e.g. invalid Feb 29).
fn try_ymd_hms_with_nanos(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    nanos: u32,
) -> Option<DateTime<Utc>> {
    match Utc.with_ymd_and_hms(year, month, day, hour, minute, second) {
        chrono::LocalResult::Single(dt) => Some(dt.with_nanosecond(nanos).unwrap_or(dt)),
        _ => None,
    }
}

/// Adds `years` to `dt` while clamping an invalid day (e.g. Feb 29 → Feb 28)
/// and preserving the original nanoseconds.
///
/// SECURITY (AUDIT-00-WILDCARD-14): Fails closed with `InvalidValidityDuration` on year/chrono
/// overflow instead of falling back to `Utc::now` which would distort validity/firewall checks.
fn try_add_years_clamped(
    dt: DateTime<Utc>,
    years: i32,
) -> Result<DateTime<Utc>, crate::error::VoucherCoreError> {
    if years == 0 {
        return Ok(dt);
    }
    let new_year = dt.year().checked_add(years).ok_or_else(|| {
        crate::error::VoucherCoreError::InvalidValidityDuration("Year overflow".to_string())
    })?;
    let nanos = dt.nanosecond();

    if let Some(candidate) = try_ymd_hms_with_nanos(
        new_year,
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        nanos,
    ) {
        return Ok(candidate);
    }

    let last_day = days_in_month(new_year, dt.month()).ok_or_else(|| {
        crate::error::VoucherCoreError::InvalidValidityDuration("Date out of range".to_string())
    })?;
    let valid_day = dt.day().min(last_day);
    try_ymd_hms_with_nanos(
        new_year,
        dt.month(),
        valid_day,
        dt.hour(),
        dt.minute(),
        dt.second(),
        nanos,
    )
    .ok_or_else(|| {
        crate::error::VoucherCoreError::InvalidValidityDuration("Date out of range".to_string())
    })
}

/// Parses an RFC 3339 string into `DateTime<Utc>`.
fn parse_rfc3339_utc(s: &str) -> Result<DateTime<Utc>, crate::error::VoucherCoreError> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| {
            crate::Error::Wallet(crate::error::WalletError::InvalidTimestamp {
                reason: format!("Failed to parse timestamp: {}", e),
            })
        })
}

/// Formats a duration in seconds as `"Xh Ym Zs"`.
fn format_wait_duration(total_seconds: i64) -> String {
    let s = total_seconds.max(0);
    format!("{}h {}m {}s", s / 3600, (s % 3600) / 60, s % 60)
}

// ---------------------------------------------------------------------------
// Public API — must preserve canonical JSON and date/time semantics
// ---------------------------------------------------------------------------

/// Serializes any `Serialize`-able struct into a canonical JSON string
/// according to RFC 8785 (JCS - JSON Canonicalization Scheme).
///
/// This ensures deterministic output:
/// - Keys in objects are sorted lexicographically.
/// - No superfluous whitespace.
///
/// This function is essential for cryptographic signatures and verification,
/// as it guarantees that the same logical content always produces the exact same hash.
///
/// # Arguments
/// * `value` - A value that implements `serde::Serialize`.
///
/// # Returns
/// A `Result` containing either the compact, canonical JSON string or a `serde_json::Error`.
pub fn to_canonical_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    to_string(value)
}

/// Returns the current timestamp in ISO 8601 format in UTC with microsecond precision.
/// Optionally adds a number of years to the current timestamp.
/// If end_of_year is true, sets the time to the end of that year (last microsecond of the last second).
///
/// # Arguments
///
/// * `years_to_add` - Optional number of years to add to the current date. Defaults to 0.
/// * `end_of_year` - If true, return the last moment of the current or future year. Defaults to false.
///
/// # Returns
///
/// A string representing the timestamp in ISO 8601 format (YYYY-MM-DDTHH:MM:SS.ffffffZ).
pub fn get_timestamp(years_to_add: i32, end_of_year: bool) -> String {
    let mut dt = Utc::now();

    if years_to_add != 0 {
        if let Ok(new_dt) = try_add_years_clamped(dt, years_to_add) {
            dt = new_dt;
        }
    }

    if end_of_year {
        dt = Utc
            .with_ymd_and_hms(dt.year(), 12, 31, 23, 59, 59)
            .single()
            .expect("Dec 31 is always valid")
            .with_nanosecond(999_999_000)
            .unwrap_or(dt);
    }

    // Format with microsecond precision and Z suffix for UTC
    dt.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// Returns the current UTC timestamp as an RFC 3339 string with microsecond precision.
///
/// In production (`not(any(test, feature = "test-utils"))`) this is a thin
/// wrapper around [`get_timestamp`] with `years_to_add = 0` and `end_of_year = false`.
/// With `test` or `test-utils` enabled it returns the thread-local mock time
/// if set (see [`set_mock_time`]), otherwise falls back to the real clock.
/// This indirection keeps time-dependent validation deterministic in tests
/// without affecting cryptographic stability.
#[cfg(not(any(test, feature = "test-utils")))]
pub fn get_current_timestamp() -> String {
    get_timestamp(0, false)
}

/// Returns the current UTC timestamp as an RFC 3339 string with microsecond precision.
///
/// Thread-local mock aware: when a mock is set via [`set_mock_time`] the
/// mocked value is returned, otherwise the live clock (`get_timestamp(0, false)`)
/// is used. Production builds use the non-mock overload above.
#[cfg(any(test, feature = "test-utils"))]
pub fn get_current_timestamp() -> String {
    MOCK_TIME.with(|time| {
        if let Some(t) = time.borrow().as_ref() {
            t.clone()
        } else {
            get_timestamp(0, false)
        }
    })
}

#[cfg(any(test, feature = "test-utils"))]
thread_local! {
    /// Thread-local override for [`get_current_timestamp`] in tests.
    static MOCK_TIME: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Overrides the thread-local time returned by [`get_current_timestamp`] in tests.
///
/// Pass `Some(rfc3339)` to freeze time for the current thread, or `None` to
/// restore the live clock. Only available with `test` or `feature = "test-utils"`.
#[cfg(any(test, feature = "test-utils"))]
pub fn set_mock_time(time: Option<String>) {
    MOCK_TIME.with(|t| *t.borrow_mut() = time);
}

/// Parses an RFC 3339 formatted UTC timestamp string (with or without fractional seconds)
/// into milliseconds since the UNIX epoch (`u64`).
///
/// # Arguments
/// * `t_time` - The timestamp string (e.g. `"2026-10-18T10:15:00Z"` or `"2026-10-18T10:15:00.123456Z"`).
///
/// # Errors
/// Returns [`VoucherCoreError`] if parsing fails or if the timestamp predates the UNIX epoch.
pub fn parse_timestamp_ms(t_time: &str) -> Result<u64, crate::error::VoucherCoreError> {
    let dt = parse_rfc3339_utc(t_time)?;
    let ms = dt.timestamp_millis();
    if ms < 0 {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::InvalidTimestamp {
                reason: format!("Timestamp cannot be before UNIX epoch: {}", t_time),
            },
        ));
    }
    Ok(ms as u64)
}

/// Returns the current UNIX timestamp in milliseconds (`u64`).
///
/// Uses `chrono::Utc::now()` for `wasm32-unknown-unknown` portability.
#[cfg(not(any(test, feature = "test-utils")))]
pub fn current_unix_timestamp_ms() -> u64 {
    u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0)
}

/// Returns the current UNIX timestamp in milliseconds (`u64`).
///
/// Thread-local mock aware: when a mock timestamp is set via [`set_mock_time`],
/// that timestamp is parsed into milliseconds; otherwise falls back to
/// `chrono::Utc::now()`.
#[cfg(any(test, feature = "test-utils"))]
pub fn current_unix_timestamp_ms() -> u64 {
    let mocked = MOCK_TIME.with(|time| time.borrow().clone());
    if let Some(mock_str) = mocked {
        parse_timestamp_ms(&mock_str).unwrap_or(0)
    } else {
        u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0)
    }
}

/// The maximum timespan into the future that we accept for a timestamp.
/// Anything beyond this is rejected as a "Hard Reject".
/// 2 hours (7200 seconds) accommodate moderate clock drifts and timezone issues.
pub const MAX_FUTURE_GRACE_PERIOD_SECONDS: i64 = 7200;

/// Checks whether a timestamp is too far in the future.
///
/// # Arguments
/// * `timestamp_iso` - The timestamp to check in ISO 8601 format.
/// * `entity_name` - Name of the entity (e.g. "Bundle", "Transaction") for the error message.
/// * `id` - ID of the entity for the error message.
///
/// # Returns
/// `Ok(())` if the timestamp is within tolerance, otherwise a `VoucherCoreError`.
pub fn verify_not_far_in_future(
    timestamp_iso: &str,
    entity_name: &str,
    id: &str,
) -> Result<(), crate::error::VoucherCoreError> {
    use crate::error::ValidationError;

    let now_str = get_current_timestamp();
    let now = parse_rfc3339_utc(&now_str).map_err(|e| {
        crate::Error::Wallet(crate::error::WalletError::InvalidTimestamp {
            reason: format!("Failed to parse now: {}", e),
        })
    })?;

    let ts = parse_rfc3339_utc(timestamp_iso)?;

    let diff_seconds = ts.timestamp().saturating_sub(now.timestamp());

    if diff_seconds > MAX_FUTURE_GRACE_PERIOD_SECONDS {
        let wait_duration = format_wait_duration(diff_seconds);
        let limit_time = now
            .checked_add_signed(chrono::Duration::seconds(MAX_FUTURE_GRACE_PERIOD_SECONDS))
            .unwrap_or(DateTime::<Utc>::MAX_UTC);

        return Err(ValidationError::FutureTimestampRejected {
            entity: entity_name.to_string(),
            id: id.to_string(),
            timestamp: timestamp_iso.to_string(),
            limit: limit_time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            wait_duration,
        }
        .into());
    }

    Ok(())
}

/// Adds an ISO 8601 duration to a start date.
///
/// Supported units are:
/// - 'Y' (Years)
/// - 'M' (Months)
/// - 'D' (Days)
///
/// # Arguments
/// * `start_date` - The base date.
/// * `duration_str` - The duration in ISO 8601 format (e.g., "P1Y", "P6M", "P30D").
///
/// # Returns
/// A `Result` containing the new `DateTime<Utc>` or a `VoucherCoreError`.
pub fn add_iso8601_duration(
    start_date: DateTime<Utc>,
    duration_str: &str,
) -> Result<DateTime<Utc>, crate::error::VoucherCoreError> {
    use crate::error::VoucherCoreError;

    if !duration_str.is_ascii() || !duration_str.starts_with('P') || duration_str.len() < 3 {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::InvalidDuration {
                reason: format!("Invalid ISO 8601 duration format: {}", duration_str),
            },
        ));
    }
    let (value_str, unit) = duration_str.split_at(duration_str.len() - 1);
    let digits = &value_str[1..];
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::InvalidDuration {
                reason: format!("Invalid number in duration: {}", duration_str),
            },
        ));
    }
    let value: u32 = digits.parse().map_err(|_| {
        crate::Error::Wallet(crate::error::WalletError::InvalidDuration {
            reason: format!("Invalid number in duration: {}", duration_str),
        })
    })?;
    match unit {
        "Y" => {
            let years_i32 = i32::try_from(value).map_err(|_| {
                VoucherCoreError::InvalidValidityDuration(format!(
                    "Year value too large: {}",
                    value
                ))
            })?;
            try_add_years_clamped(start_date, years_i32)
        }
        "M" => {
            let current_month0 = start_date.month0();
            let total_months0 = current_month0.checked_add(value).ok_or_else(|| {
                VoucherCoreError::InvalidValidityDuration(format!(
                    "Month overflow in duration: {}",
                    duration_str
                ))
            })?;
            let years_to_add = i32::try_from(total_months0 / 12).map_err(|_| {
                VoucherCoreError::InvalidValidityDuration(format!(
                    "Year overflow in duration: {}",
                    duration_str
                ))
            })?;
            let new_year = start_date.year().checked_add(years_to_add).ok_or_else(|| {
                VoucherCoreError::InvalidValidityDuration(format!(
                    "Year overflow in duration: {}",
                    duration_str
                ))
            })?;
            let new_month = (total_months0 % 12) + 1;
            let original_day = start_date.day();
            let days_in_target = days_in_month(new_year, new_month).ok_or_else(|| {
                VoucherCoreError::InvalidValidityDuration(format!(
                    "Date out of range for duration: {}",
                    duration_str
                ))
            })?;
            let new_day = original_day.min(days_in_target);
            try_ymd_hms_with_nanos(
                new_year,
                new_month,
                new_day,
                start_date.hour(),
                start_date.minute(),
                start_date.second(),
                start_date.nanosecond(),
            )
            .ok_or_else(|| {
                VoucherCoreError::InvalidValidityDuration(format!(
                    "Date out of range for duration: {}",
                    duration_str
                ))
            })
        }
        "D" => {
            let delta = chrono::Duration::try_days(i64::from(value)).ok_or_else(|| {
                VoucherCoreError::InvalidValidityDuration(format!(
                    "Day overflow in duration: {}",
                    duration_str
                ))
            })?;
            start_date.checked_add_signed(delta).ok_or_else(|| {
                VoucherCoreError::InvalidValidityDuration(format!(
                    "Date out of range for duration: {}",
                    duration_str
                ))
            })
        }
        _ => Err(crate::Error::Wallet(
            crate::error::WalletError::InvalidDuration {
                reason: format!("Unsupported duration unit in: {}", duration_str),
            },
        )),
    }
}

/// Rounds a date up to the end of the day, month, quarter, half-year, or year.
///
/// # Arguments
/// * `date` - The date to round.
/// * `rounding_str` - The rounding unit in ISO 8601 format ("P1D", "P1M", "P3M", "P6M", "P1Y").
///
/// # Returns
/// A `Result` containing the rounded `DateTime<Utc>` or a `VoucherCoreError`.
pub fn round_up_date(
    date: DateTime<Utc>,
    rounding_str: &str,
) -> Result<DateTime<Utc>, crate::error::VoucherCoreError> {
    let (end_month, last_day) = match rounding_str {
        "P1D" => (date.month(), date.day()),
        "P1M" | "P3M" | "P6M" | "P1Y" => {
            let end_month = match rounding_str {
                "P1M" => date.month(),
                "P3M" => ((date.month() - 1) / 3 + 1) * 3,
                "P6M" => {
                    if date.month() <= 6 {
                        6
                    } else {
                        12
                    }
                }
                "P1Y" => 12,
                _ => unreachable!(),
            };
            let last_day = days_in_month(date.year(), end_month).ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
                    message: format!("Invalid calendar month: {}", end_month),
                })
            })?;
            (end_month, last_day)
        }
        _ => {
            return Err(crate::Error::Wallet(
                crate::error::WalletError::InvariantViolation {
                    message: format!(
                        "Unsupported rounding unit: {}. Supported units are: P1D, P1M, P3M, P6M, P1Y",
                        rounding_str
                    ),
                },
            ));
        }
    };

    try_ymd_hms_with_nanos(date.year(), end_month, last_day, 23, 59, 59, 999_999_999).ok_or_else(
        || {
            crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
                message: format!("Date out of range when rounding {}", rounding_str),
            })
        },
    )
}

#[derive(serde::Deserialize)]
struct SchemaVersionProbe {
    schema_version: Option<u32>,
}

#[derive(serde::Deserialize)]
struct NestedBundleVersionProbe {
    schema_version: Option<u32>,
    vouchers: Option<Vec<SchemaVersionProbe>>,
    voucher: Option<SchemaVersionProbe>,
}

/// Validates a parsed schema version against `1..=max_supported`.
pub fn check_schema_version(
    component: &str,
    version: u32,
    max_supported: u32,
) -> Result<(), crate::error::VoucherCoreError> {
    if version > max_supported {
        return Err(crate::error::VoucherCoreError::UnsupportedFutureFormat {
            component: component.to_string(),
            found: version,
            max_supported,
        });
    }
    if version == 0 {
        return Err(crate::error::VoucherCoreError::InvalidPayload(format!(
            "Invalid {component} schema_version 0 (expected 1..={max_supported})"
        )));
    }
    Ok(())
}

/// Deserializes a versioned JSON payload with zero happy-path DOM overhead, running an
/// error-path streaming probe to distinguish future versions (`UnsupportedFutureFormat`)
/// from malformed payloads.
pub fn deserialize_versioned_json<T, F>(
    bytes: &[u8],
    component: &str,
    max_supported: u32,
    check_versions: F,
) -> Result<T, crate::error::VoucherCoreError>
where
    T: serde::de::DeserializeOwned,
    F: FnOnce(&T) -> Result<(), crate::error::VoucherCoreError>,
{
    match serde_json::from_slice::<T>(bytes) {
        Ok(val) => {
            check_versions(&val)?;
            Ok(val)
        }
        Err(orig_err) => {
            if let Ok(probe) = serde_json::from_slice::<NestedBundleVersionProbe>(bytes) {
                if let Some(v) = probe.schema_version {
                    check_schema_version(component, v, max_supported)?;
                }
                if let Some(vouchers) = probe.vouchers {
                    for vp in vouchers {
                        if let Some(v) = vp.schema_version {
                            check_schema_version(
                                "voucher",
                                v,
                                crate::models::voucher::CURRENT_VOUCHER_SCHEMA_VERSION,
                            )?;
                        }
                    }
                }
                if let Some(vp) = probe.voucher
                    && let Some(v) = vp.schema_version
                {
                    check_schema_version(
                        "voucher",
                        v,
                        crate::models::voucher::CURRENT_VOUCHER_SCHEMA_VERSION,
                    )?;
                }
            }
            Err(orig_err.into())
        }
    }
}

/// Probes raw TOML for a future top-level `schema_version` when full TOML parsing fails.
pub fn probe_future_toml_schema_version(
    toml_str: &str,
    component: &str,
    max_supported: u32,
) -> Result<(), crate::error::VoucherCoreError> {
    if let Ok(probe) = toml::from_str::<SchemaVersionProbe>(toml_str)
        && let Some(v) = probe.schema_version
    {
        check_schema_version(component, v, max_supported)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_round_up_date_all_intervals() {
        let dt = Utc.with_ymd_and_hms(2026, 5, 15, 10, 30, 0).unwrap();

        // P1D: Same day, 23:59:59.999999999
        let rounded_day = round_up_date(dt, "P1D").unwrap();
        assert_eq!(rounded_day.year(), 2026);
        assert_eq!(rounded_day.month(), 5);
        assert_eq!(rounded_day.day(), 15);
        assert_eq!(rounded_day.hour(), 23);
        assert_eq!(rounded_day.minute(), 59);
        assert_eq!(rounded_day.second(), 59);

        // P1M: End of May -> 2026-05-31 23:59:59
        let rounded_month = round_up_date(dt, "P1M").unwrap();
        assert_eq!(rounded_month.year(), 2026);
        assert_eq!(rounded_month.month(), 5);
        assert_eq!(rounded_month.day(), 31);
        assert_eq!(rounded_month.hour(), 23);

        // P3M: End of Q2 (May is in Q2) -> 2026-06-30 23:59:59
        let rounded_q2 = round_up_date(dt, "P3M").unwrap();
        assert_eq!(rounded_q2.year(), 2026);
        assert_eq!(rounded_q2.month(), 6);
        assert_eq!(rounded_q2.day(), 30);
        assert_eq!(rounded_q2.hour(), 23);

        // P3M in Q1, Q3, Q4
        let dt_q1 = Utc.with_ymd_and_hms(2026, 2, 10, 0, 0, 0).unwrap();
        let rounded_q1 = round_up_date(dt_q1, "P3M").unwrap();
        assert_eq!(rounded_q1.month(), 3);
        assert_eq!(rounded_q1.day(), 31);

        let dt_q3 = Utc.with_ymd_and_hms(2026, 8, 20, 0, 0, 0).unwrap();
        let rounded_q3 = round_up_date(dt_q3, "P3M").unwrap();
        assert_eq!(rounded_q3.month(), 9);
        assert_eq!(rounded_q3.day(), 30);

        let dt_q4 = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();
        let rounded_q4 = round_up_date(dt_q4, "P3M").unwrap();
        assert_eq!(rounded_q4.year(), 2026);
        assert_eq!(rounded_q4.month(), 12);
        assert_eq!(rounded_q4.day(), 31);

        // P6M: End of H1 (May is in H1) -> 2026-06-30 23:59:59
        let rounded_h1 = round_up_date(dt, "P6M").unwrap();
        assert_eq!(rounded_h1.year(), 2026);
        assert_eq!(rounded_h1.month(), 6);
        assert_eq!(rounded_h1.day(), 30);

        // P6M: End of H2 (August is in H2) -> 2026-12-31 23:59:59
        let rounded_h2 = round_up_date(dt_q3, "P6M").unwrap();
        assert_eq!(rounded_h2.year(), 2026);
        assert_eq!(rounded_h2.month(), 12);
        assert_eq!(rounded_h2.day(), 31);

        // P1Y: End of Year -> 2026-12-31 23:59:59
        let rounded_year = round_up_date(dt, "P1Y").unwrap();
        assert_eq!(rounded_year.year(), 2026);
        assert_eq!(rounded_year.month(), 12);
        assert_eq!(rounded_year.day(), 31);
    }

    #[test]
    fn test_round_up_date_invalid_interval() {
        let dt = Utc.with_ymd_and_hms(2026, 5, 15, 10, 30, 0).unwrap();
        let err_p2y = round_up_date(dt, "P2Y").expect_err("P2Y must fail as unsupported unit");
        assert!(matches!(
            err_p2y,
            crate::Error::Wallet(crate::error::WalletError::InvariantViolation { ref message })
                if message.contains("Unsupported rounding unit: P2Y")
        ));
        let err_invalid =
            round_up_date(dt, "invalid").expect_err("invalid unit must fail as unsupported unit");
        assert!(matches!(
            err_invalid,
            crate::Error::Wallet(crate::error::WalletError::InvariantViolation { ref message })
                if message.contains("Unsupported rounding unit: invalid")
        ));
    }

    #[test]
    fn test_parse_timestamp_ms() {
        // Without fractional seconds
        let ts_sec = "2026-10-18T10:15:00Z";
        let ms_sec = parse_timestamp_ms(ts_sec).expect("parse seconds");
        assert_eq!(ms_sec % 1000, 0);

        // With fractional seconds (microseconds)
        let ts_micros = "2026-10-18T10:15:00.123456Z";
        let ms_micros = parse_timestamp_ms(ts_micros).expect("parse micros");
        assert_eq!(ms_micros - ms_sec, 123);

        // With milliseconds
        let ts_millis = "2026-10-18T10:15:00.456Z";
        let ms_millis = parse_timestamp_ms(ts_millis).expect("parse millis");
        assert_eq!(ms_millis - ms_sec, 456);

        // Invalid timestamp must yield InvalidTimestamp
        let err = parse_timestamp_ms("not-a-timestamp")
            .expect_err("invalid RFC3339 timestamp must be rejected");
        assert!(matches!(
            err,
            crate::Error::Wallet(crate::error::WalletError::InvalidTimestamp { ref reason })
                if reason.starts_with("Failed to parse timestamp:")
        ));
    }

    #[test]
    fn test_current_unix_timestamp_ms_and_mocking() {
        struct MockTimeGuard;
        impl Drop for MockTimeGuard {
            fn drop(&mut self) {
                set_mock_time(None);
            }
        }

        let real_now = current_unix_timestamp_ms();
        assert!(real_now > 1_700_000_000_000); // Beyond late 2023

        // Mock time via RAII guard so panic unwinding always clears the thread-local clock
        set_mock_time(Some("2026-10-18T12:00:00.500Z".to_string()));
        let mock_guard = MockTimeGuard;
        let mocked_now = current_unix_timestamp_ms();
        let expected = parse_timestamp_ms("2026-10-18T12:00:00.500Z").unwrap();
        assert_eq!(mocked_now, expected);

        // Explicitly drop guard and verify live clock is restored
        drop(mock_guard);
        let restored_now = current_unix_timestamp_ms();
        assert!(restored_now >= real_now);
    }
}
