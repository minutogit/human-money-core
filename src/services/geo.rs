//! Canonical geo circle (`lat:lon:radius_km`) validation, parsing, antimeridian-safe
//! distance, and proximity scoring.

use crate::error::ValidationError;
use std::collections::HashSet;

pub const MAX_GEO_ENTRIES: usize = 3;
pub const MIN_RADIUS_KM: u16 = 1;
pub const MAX_RADIUS_KM: u16 = 500;

const EARTH_RADIUS_KM: f64 = 6_371.0;

/// Parsed canonical geo circle (`lat:lon:radius_km`), with coordinates at most 2 decimal places
/// and radius in kilometers (`1..=500`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoCircle {
    pub lat: f64,
    pub lon: f64,
    pub radius_km: u16,
}

fn parse_coord_hundredths(raw: &str, min_c: i32, max_c: i32, forbid_min_lon: bool) -> Option<i32> {
    if raw.is_empty() {
        return None;
    }

    let (neg, unsigned) = match raw.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };

    if unsigned.is_empty() {
        return None;
    }

    let (int_str, frac_hundredths) = match unsigned.split_once('.') {
        Some((int_part, frac_part)) => {
            if int_part.is_empty()
                || frac_part.is_empty()
                || frac_part.len() > 2
                || !frac_part.bytes().all(|b| b.is_ascii_digit())
                || frac_part.ends_with('0')
            {
                return None;
            }
            let frac_val = frac_part.parse::<i32>().ok()?;
            let scaled = if frac_part.len() == 1 {
                frac_val * 10
            } else {
                frac_val
            };
            (int_part, scaled)
        }
        None => (unsigned, 0),
    };

    if !int_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if int_str.len() > 1 && int_str.starts_with('0') {
        return None;
    }

    let int_val = int_str.parse::<i32>().ok()?;
    let abs_c = int_val.checked_mul(100)?.checked_add(frac_hundredths)?;
    if neg && abs_c == 0 {
        return None;
    }

    let val = if neg { -abs_c } else { abs_c };
    if val < min_c || val > max_c {
        return None;
    }
    if forbid_min_lon && val == -18_000 {
        return None;
    }
    Some(val)
}

fn format_coord_hundredths(hundredths: i32) -> String {
    let sign = if hundredths < 0 { "-" } else { "" };
    let abs = hundredths.unsigned_abs();
    let whole = abs / 100;
    let rem = abs % 100;
    if rem == 0 {
        format!("{sign}{whole}")
    } else if rem.is_multiple_of(10) {
        format!("{sign}{whole}.{}", rem / 10)
    } else {
        format!("{sign}{whole}.{rem:02}")
    }
}

fn parse_radius_km(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = raw.parse::<u16>().ok()?;
    if (MIN_RADIUS_KM..=MAX_RADIUS_KM).contains(&val) {
        Some(val)
    } else {
        None
    }
}

/// Parses a strictly canonical geo circle string `"lat:lon:radius_km"`.
///
/// Canonical rules:
/// - Exactly 3 colon-separated parts (`lat:lon:radius_km`)
/// - Coordinates have at most 2 decimal places, no `+`, no `-0`, no leading zeros (`051`),
///   no trailing fractional zeros (`51.10`, `51.00`), `lat ∈ [-90, 90]`, `lon ∈ (-180, 180]`
/// - `radius_km` is an integer in `1..=500` without leading zeros.
pub fn parse_geo_circle(s: &str) -> Option<GeoCircle> {
    let mut parts = s.split(':');
    let lat_str = parts.next()?;
    let lon_str = parts.next()?;
    let radius_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let lat_c = parse_coord_hundredths(lat_str, -9_000, 9_000, false)?;
    let lon_c = parse_coord_hundredths(lon_str, -18_000, 18_000, true)?;
    let radius_km = parse_radius_km(radius_str)?;

    Some(GeoCircle {
        lat: f64::from(lat_c) / 100.0,
        lon: f64::from(lon_c) / 100.0,
        radius_km,
    })
}

/// Rounds `(lat, lon)` to 2 decimal places (wrapping longitude across `±180°` and canonicalizing
/// `-180` to `180` and `-0` to `0`) and formats `"lat:lon:radius_km"` if `radius_km ∈ 1..=500`.
pub fn canonicalize_geo_circle(lat: f64, lon: f64, radius_km: u16) -> Option<String> {
    if !lat.is_finite() || !lon.is_finite() || !(MIN_RADIUS_KM..=MAX_RADIUS_KM).contains(&radius_km)
    {
        return None;
    }

    let lat_c = (lat.clamp(-90.0, 90.0) * 100.0).round() as i32;
    let lon_wrapped = (lon + 180.0).rem_euclid(360.0) - 180.0;
    let mut lon_c = (lon_wrapped * 100.0).round() as i32;
    if lon_c <= -18_000 {
        lon_c = 18_000;
    }

    Some(format!(
        "{}:{}:{}",
        format_coord_hundredths(lat_c),
        format_coord_hundredths(lon_c),
        radius_km
    ))
}

/// Returns `true` iff `s` is a valid canonical geo circle entry (`lat:lon:radius_km`).
pub fn is_valid_geo_entry(s: &str) -> bool {
    parse_geo_circle(s).is_some()
}

/// Validates a list of up to 3 unique, canonical geo circles (`lat:lon:radius_km`).
pub fn validate_geo_list(geo: &[String]) -> Result<(), ValidationError> {
    if geo.len() > MAX_GEO_ENTRIES {
        return Err(ValidationError::InvalidGeo(format!(
            "At most {} geo entries are allowed, found {}.",
            MAX_GEO_ENTRIES,
            geo.len()
        )));
    }
    let mut seen = HashSet::with_capacity(geo.len());
    for entry in geo {
        if !is_valid_geo_entry(entry) {
            return Err(ValidationError::InvalidGeo(format!(
                "Invalid geo circle '{}': expected canonical 'lat:lon:radius_km' with <=2 decimal coords and radius {}..={} km.",
                entry, MIN_RADIUS_KM, MAX_RADIUS_KM
            )));
        }
        if !seen.insert(entry.as_str()) {
            return Err(ValidationError::InvalidGeo(format!(
                "Duplicate geo entry '{}' in geo list.",
                entry
            )));
        }
    }
    Ok(())
}

/// Computes the great-circle distance in kilometers between two `(lat, lon)` points,
/// safely wrapping across the `±180°` antimeridian and clamping floating-point edge values near poles.
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let lat1_rad = lat1.to_radians();
    let lat2_rad = lat2.to_radians();
    let dlat = (lat2 - lat1).to_radians();

    let mut dlon_deg = (lon2 - lon1).abs() % 360.0;
    if dlon_deg > 180.0 {
        dlon_deg = 360.0 - dlon_deg;
    }
    let dlon = dlon_deg.to_radians();

    let sin_dlat = (dlat * 0.5).sin();
    let sin_dlon = (dlon * 0.5).sin();
    let a = (sin_dlat * sin_dlat + lat1_rad.cos() * lat2_rad.cos() * sin_dlon * sin_dlon)
        .clamp(0.0, 1.0);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());
    EARTH_RADIUS_KM * c
}

/// Computes `H ∈ [0.0, 1.0]` between recipient regions `G` and voucher regions `C`
/// using `max` over pairs, effective circle-to-circle distance `d_eff`,
/// radius-tier cap `r_pair = max(g.radius_km, c.radius_km)` for coarse-voucher exploit protection,
/// and `fallback_mult` (`1.0` for creator, `0.85` for guarantor fallback).
pub fn compute_geo_proximity(
    recipient_geo: &[String],
    voucher_geo: &[String],
    fallback_mult: f64,
) -> f64 {
    if recipient_geo.is_empty() || voucher_geo.is_empty() || fallback_mult <= 0.0 {
        return 0.0;
    }

    let g_decoded: Vec<GeoCircle> = recipient_geo
        .iter()
        .take(MAX_GEO_ENTRIES)
        .filter_map(|g| parse_geo_circle(g))
        .collect();
    let c_decoded: Vec<GeoCircle> = voucher_geo
        .iter()
        .filter_map(|c| parse_geo_circle(c))
        .collect();

    if g_decoded.is_empty() || c_decoded.is_empty() {
        return 0.0;
    }

    let mut best = 0.0_f64;
    for g in &g_decoded {
        for c in &c_decoded {
            let d_eff = (haversine_km(g.lat, g.lon, c.lat, c.lon)
                - f64::from(g.radius_km)
                - f64::from(c.radius_km))
            .max(0.0);
            let r_pair = g.radius_km.max(c.radius_km);
            let (h_max, scale_km) = match r_pair {
                1..=25 => (1.00, 40.0),
                26..=100 => (0.75, 120.0),
                _ => (0.33, 300.0),
            };
            let ratio = d_eff / scale_km;
            let h = fallback_mult * (h_max / (1.0 + ratio * ratio));
            if h > best {
                best = h;
            }
        }
    }

    best.clamp(0.0, 1.0)
}
