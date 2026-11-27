//! Geohash validation, decoding, antimeridian-safe distance, and proximity scoring (`ManualGeo`).

use crate::error::ValidationError;
use std::collections::HashSet;

pub const MAX_GEO_ENTRIES: usize = 3;
pub const MIN_GEOHASH_LEN: usize = 2;
pub const MAX_GEOHASH_LEN: usize = 5;

const EARTH_RADIUS_KM: f64 = 6_371.0;

/// Base32 geohash alphabet (`0-9`, `b-h`, `j-k`, `m-n`, `p-z`).
const GEOHASH_ALPHABET: &[u8; 32] = b"0123456789bcdefghjkmnpqrstuvwxyz";

/// Returns `true` iff `s` is a valid lowercase Base32 geohash of length `2..=5`.
pub fn is_valid_geohash(s: &str) -> bool {
    let bytes = s.as_bytes();
    if !(MIN_GEOHASH_LEN..=MAX_GEOHASH_LEN).contains(&bytes.len()) {
        return false;
    }
    bytes.iter().all(|b| GEOHASH_ALPHABET.contains(b))
}

/// Validates a list of up to 3 unique, lowercase Base32 geohashes (length `2..=5`).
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
        if !is_valid_geohash(entry) {
            return Err(ValidationError::InvalidGeo(format!(
                "Invalid geohash '{}': expected lowercase Base32 string of length {}..={}.",
                entry, MIN_GEOHASH_LEN, MAX_GEOHASH_LEN
            )));
        }
        if !seen.insert(entry.as_str()) {
            return Err(ValidationError::InvalidGeo(format!(
                "Duplicate geohash '{}' in geo list.",
                entry
            )));
        }
    }
    Ok(())
}

/// Decoded geohash bounding-box center and half-diagonal radius in kilometers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DecodedGeohash {
    pub lat: f64,
    pub lon: f64,
    pub radius_km: f64,
    pub len: usize,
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

/// Decodes a lowercase Base32 geohash of length `2..=5` into center coordinates and circumradius.
pub fn decode_geohash(hash: &str) -> Option<DecodedGeohash> {
    if !is_valid_geohash(hash) {
        return None;
    }

    let mut min_lon = -180.0_f64;
    let mut max_lon = 180.0_f64;
    let mut min_lat = -90.0_f64;
    let mut max_lat = 90.0_f64;
    let mut is_lon = true;

    for &b in hash.as_bytes() {
        let val = GEOHASH_ALPHABET.iter().position(|&c| c == b)?;
        for bit_idx in (0..5).rev() {
            let bit = (val >> bit_idx) & 1;
            if is_lon {
                let mid = (min_lon + max_lon) * 0.5;
                if bit == 1 {
                    min_lon = mid;
                } else {
                    max_lon = mid;
                }
            } else {
                let mid = (min_lat + max_lat) * 0.5;
                if bit == 1 {
                    min_lat = mid;
                } else {
                    max_lat = mid;
                }
            }
            is_lon = !is_lon;
        }
    }

    let lat = (min_lat + max_lat) * 0.5;
    let lon = (min_lon + max_lon) * 0.5;
    let radius_km = 0.5 * haversine_km(min_lat, min_lon, max_lat, max_lon);
    Some(DecodedGeohash {
        lat,
        lon,
        radius_km,
        len: hash.len(),
    })
}

/// Computes `H ∈ [0.0, 1.0]` between recipient regions `G` and voucher regions `C`
/// using `max` over pairs, `d_eff`, `pair_len = min(len(g), len(c))` exploit protection,
/// and `fallback_mult` (`1.0` for creator, `0.85` for guarantor fallback).
pub fn compute_geo_proximity(
    recipient_geo: &[String],
    voucher_geo: &[String],
    fallback_mult: f64,
) -> f64 {
    if recipient_geo.is_empty() || voucher_geo.is_empty() || fallback_mult <= 0.0 {
        return 0.0;
    }

    let g_decoded: Vec<DecodedGeohash> = recipient_geo
        .iter()
        .take(MAX_GEO_ENTRIES)
        .filter_map(|g| decode_geohash(g))
        .collect();
    let c_decoded: Vec<DecodedGeohash> = voucher_geo
        .iter()
        .filter_map(|c| decode_geohash(c))
        .collect();

    if g_decoded.is_empty() || c_decoded.is_empty() {
        return 0.0;
    }

    let mut best = 0.0_f64;
    for g in &g_decoded {
        for c in &c_decoded {
            let d_eff = (haversine_km(g.lat, g.lon, c.lat, c.lon) - g.radius_km - c.radius_km)
                .max(0.0);
            let pair_len = g.len.min(c.len);
            let (h_max, scale_km) = match pair_len {
                4 | 5 => (1.00, 40.0),
                3 => (0.75, 120.0),
                2 => (0.33, 300.0),
                _ => continue,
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
