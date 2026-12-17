//! Smart-group weight production: traditional formula, LightGBM feature
//! construction, and a self-contained LightGBM *text* model parser +
//! regression inference (no C library).
//!
//! Clean-room implementation from the behaviour specification in
//! `design/03-smart-spec.md` §B (meow-plus). Category-code tables live in
//! [`super::smart_tables`] (data tables carried over as the model
//! contract); everything here is original code written to the spec's
//! formulas, thresholds and slot order.

use super::smart_tables::{self, FeatureSchema};
use std::collections::HashMap;
use std::net::IpAddr;

/// Weight at/above which a node is considered usable for a target
/// (spec B §0: `AllowedWeight`).
pub(crate) const ALLOWED_WEIGHT: f64 = 0.4;
/// Minimum (success+failure) samples before a weight is produced.
pub(crate) const MIN_SAMPLE_COUNT: u64 = 2;

/// Everything one weight computation sees: the (target, node) history
/// record (already including the just-finished connection), the
/// connection itself, and target metadata. Mirrors spec B §2.1.
#[derive(Debug, Clone, Default)]
pub(crate) struct ModelInput {
    pub success: u64,
    pub failure: u64,
    /// EMA connect time, ms.
    pub connect_time_ms: f64,
    /// EMA first-byte latency, ms.
    pub latency_ms: f64,
    pub upload_mb: f64,
    pub history_upload_mb: f64,
    pub max_upload_rate_kb: f64,
    pub history_max_upload_rate_kb: f64,
    pub download_mb: f64,
    pub history_download_mb: f64,
    pub max_download_rate_kb: f64,
    pub history_max_download_rate_kb: f64,
    pub duration_minutes: f64,
    pub history_duration_minutes: f64,
    /// Seconds since the record was last used before this connection.
    pub last_used_seconds: f64,
    pub is_udp: bool,
    /// Judged-window loss rate 0..=1 (0 when unjudged / UDP).
    pub loss_rate: f64,
    pub cumul_loss_rate: f64,
    pub ema_loss_rate: f64,
    /// Target ASN string (e.g. "AS15169 Google"), may be empty.
    pub asn: String,
    /// Target country code, may be empty.
    pub country: String,
    /// Wildcard target host (may be empty for IP targets).
    pub host: String,
    pub ip: Option<IpAddr>,
    pub port: u16,
    /// GeoIP list head (country-ish string), may be empty.
    pub geoip: String,
    /// Node exit region code, may be empty.
    pub exit_region: String,
    /// Node exit ASN string, may be empty.
    pub exit_asn: String,
    /// policy-priority factor for the node (1.0 when unmatched).
    pub priority_factor: f64,
    /// Age of the history record in seconds, for count decay.
    pub record_age_seconds: f64,
}

/// EMA used for weights and connect/latency history:
/// `(2*old + 4*new)/6`, with `old == 0` taking `new` directly
/// (spec B §3.1).
pub(crate) fn update_ema(old: f64, new: f64) -> f64 {
    if old == 0.0 {
        new
    } else {
        (2.0 * old + 4.0 * new) / 6.0
    }
}

/// Segmented time decay applied to a stored weight at ranking time and
/// to success/failure counts inside the traditional formula
/// (spec B §3.3): ≤24h → 1, 72h → 0.8, 168h → 0.5, 720h → 0.3, with a
/// floor that makes the effective minimum `floor` (0.4 for weights).
pub(crate) fn time_decay(age_seconds: f64, floor: f64) -> f64 {
    let hours = (age_seconds / 3600.0).max(0.0);
    let decay = if hours <= 24.0 {
        1.0
    } else if hours <= 72.0 {
        // 24h:1.0 → 72h:0.8
        1.0 - (hours - 24.0) / 48.0 * 0.2
    } else if hours <= 168.0 {
        // 72h:0.8 → 168h:0.5
        0.8 - (hours - 72.0) / 96.0 * 0.3
    } else if hours <= 720.0 {
        // 168h:0.5 → 720h:0.3
        0.5 - (hours - 168.0) / 552.0 * 0.2
    } else {
        0.3
    };
    decay.max(floor)
}

#[derive(Clone, Copy)]
struct Scenario {
    w_success: f64,
    w_connect: f64,
    w_latency: f64,
    traffic_coef: f64,
    duration_coef: f64,
    quality_coef: f64,
    loss_coef: f64,
    min_decay: f64,
    /// Share of the traffic factor taken from download (rest upload).
    download_share: f64,
}

// Spec B §5.1 scenario parameter rows (web / interactive / streaming /
// transfer), in the order: success, connect, latency, traffic,
// duration, quality, loss, min-decay.
const WEB: Scenario = Scenario {
    w_success: 0.5,
    w_connect: 0.1,
    w_latency: 0.4,
    traffic_coef: 0.8,
    duration_coef: 0.6,
    quality_coef: 1.0,
    loss_coef: 0.3,
    min_decay: 0.2,
    download_share: 0.6,
};
const INTERACTIVE: Scenario = Scenario {
    w_success: 0.6,
    w_connect: 0.1,
    w_latency: 0.3,
    traffic_coef: 1.2,
    duration_coef: 1.0,
    quality_coef: 1.3,
    loss_coef: 0.5,
    min_decay: 0.3,
    download_share: 0.6,
};
const STREAMING: Scenario = Scenario {
    w_success: 0.5,
    w_connect: 0.2,
    w_latency: 0.3,
    traffic_coef: 1.5,
    duration_coef: 0.8,
    quality_coef: 1.2,
    loss_coef: 0.8,
    min_decay: 0.2,
    download_share: 0.8,
};
const TRANSFER: Scenario = Scenario {
    w_success: 0.5,
    w_connect: 0.2,
    w_latency: 0.3,
    traffic_coef: 1.8,
    duration_coef: 0.7,
    quality_coef: 0.9,
    loss_coef: 1.0,
    min_decay: 0.1,
    download_share: 0.3,
};

fn classify(input: &ModelInput) -> Scenario {
    let total_mb = input.upload_mb + input.download_mb;
    let peak_kb = input.max_upload_rate_kb.max(input.max_download_rate_kb);
    if input.is_udp || (input.latency_ms > 0.0 && input.latency_ms < 80.0 && total_mb < 1.0) {
        INTERACTIVE
    } else if input.download_mb >= 5.0 && input.download_mb > input.upload_mb * 4.0 {
        STREAMING
    } else if total_mb >= 10.0 || peak_kb >= 5120.0 {
        TRANSFER
    } else {
        WEB
    }
}

/// One direction's traffic factor (spec B §5.1): a segmented log curve
/// over megabytes (≈0.1 at tiny volumes rising to ≈1.8), a peak-rate
/// bonus of 1.0..=1.36, and a penalty when the current peak is far
/// below the historical peak. Capped at 1.25 after merging upstream.
fn direction_traffic_factor(mb: f64, peak_kb: f64, history_peak_kb: f64) -> f64 {
    if mb <= 0.0 {
        return 0.0;
    }
    // log curve: 0.01MB→~0.2, 0.1→~0.45, 1→~0.9, 10→~1.35, 100→~1.8
    let volume =
        (0.45 + 0.45 * (mb * 10.0).ln().max(-1.0) / std::f64::consts::LN_10 * 1.0).clamp(0.1, 1.8);
    let rate_bonus = 1.0 + (peak_kb / 10240.0).min(1.0) * 0.36;
    let history_penalty = if history_peak_kb > 0.0 && peak_kb > 0.0 {
        (peak_kb / history_peak_kb).clamp(0.5, 1.0)
    } else {
        1.0
    };
    volume * rate_bonus * history_penalty
}

/// The traditional weight formula (spec B §5.1). Returns 0.0 when the
/// sample count is below [`MIN_SAMPLE_COUNT`] (caller keeps the old
/// weight). Output is in the same scale as the LightGBM prediction
/// (typical 0.3..=1.5, gate [`ALLOWED_WEIGHT`]).
pub(crate) fn calculate_weight(input: &ModelInput) -> f64 {
    if input.success + input.failure < MIN_SAMPLE_COUNT {
        return 0.0;
    }
    let scenario = classify(input);

    // Success rate with time-decayed counts; both sides floored at 0.5
    // when the decayed total is < 1.
    let decay = time_decay(input.record_age_seconds, scenario.min_decay);
    let mut success = input.success as f64 * decay;
    let mut failure = input.failure as f64 * decay;
    if success + failure < 1.0 {
        success = success.max(0.5);
        failure = failure.max(0.5);
    }
    let success_rate = success / (success + failure);

    // Connect / latency scores: exp(-ms/1500) clamped to [0.3, 0.8].
    // A zero timing means "not measured": success counts as 1ms,
    // failure as 2000ms.
    let connect_ms = if input.connect_time_ms > 0.0 {
        input.connect_time_ms
    } else if input.failure > 0 && input.success == 0 {
        2000.0
    } else {
        1.0
    };
    let latency_ms = if input.latency_ms > 0.0 {
        input.latency_ms
    } else if input.failure > 0 && input.success == 0 {
        2000.0
    } else {
        1.0
    };
    let connect_score = (-connect_ms / 1500.0).exp().clamp(0.3, 0.8);
    let latency_score = (-latency_ms / 1500.0).exp().clamp(0.3, 0.8);

    let (w_success, w_connect, w_latency) = if input.is_udp {
        // UDP: latency and success weigh more, connect takes the rest.
        let w_latency = (scenario.w_latency + 0.1).min(0.6);
        let w_success = (scenario.w_success + 0.05).min(0.7);
        (w_success, (1.0 - w_success - w_latency).max(0.0), w_latency)
    } else {
        (scenario.w_success, scenario.w_connect, scenario.w_latency)
    };
    let base = success_rate * w_success + connect_score * w_connect + latency_score * w_latency;

    let up_factor = direction_traffic_factor(
        input.upload_mb,
        input.max_upload_rate_kb,
        input.history_max_upload_rate_kb,
    );
    let down_factor = direction_traffic_factor(
        input.download_mb,
        input.max_download_rate_kb,
        input.history_max_download_rate_kb,
    );
    let traffic_factor = (down_factor * scenario.download_share
        + up_factor * (1.0 - scenario.download_share))
        .min(1.25);

    // Duration factor: log curve, capped by connection length class.
    let minutes = input.duration_minutes.max(0.0);
    let duration_cap = if minutes > 10.0 {
        0.5
    } else if minutes > 1.0 {
        0.4
    } else {
        0.3
    };
    let duration_factor = (0.1 + 0.15 * (1.0 + minutes).ln()).min(duration_cap);

    // Quality bonus: +0.1 each, capped at 0.3.
    let mut quality: f64 = 0.0;
    if input.latency_ms > 0.0 && input.latency_ms < 100.0 {
        quality += 0.1;
    }
    if input.connect_time_ms > 0.0 && input.connect_time_ms < 10.0 {
        quality += 0.1;
    }
    if input.download_mb > 20.0 {
        quality += 0.1;
    }
    if success_rate > 0.95 && input.latency_ms > 0.0 && input.latency_ms < 50.0 {
        quality += 0.1;
    }
    let quality_bonus = quality.min(0.3);

    // Loss penalty: three loss views through 1-exp(-k*rate), mixed by
    // credibility; an EMA below the cumulative rate (recovering)
    // discounts the penalty proportionally.
    let window = 1.0 - (-10.0 * input.loss_rate.clamp(0.0, 1.0)).exp();
    let cumul = 1.0 - (-50.0 * input.cumul_loss_rate.clamp(0.0, 1.0)).exp();
    let ema = 1.0 - (-50.0 * input.ema_loss_rate.clamp(0.0, 1.0)).exp();
    let mut loss_factor = window * 0.5 + cumul * 0.25 + ema * 0.25;
    if input.cumul_loss_rate > 0.0 && input.ema_loss_rate < input.cumul_loss_rate {
        loss_factor *= 0.5 + 0.5 * (input.ema_loss_rate / input.cumul_loss_rate);
    }

    let factor = 1.0
        + traffic_factor * scenario.traffic_coef * 0.25
        + duration_factor * scenario.duration_coef * 0.25
        + quality_bonus * scenario.quality_coef
        - loss_factor * scenario.loss_coef;
    (base * factor.max(0.05) * input.priority_factor.max(0.0)).max(0.0)
}

/// FNV-1a 32-bit hash bucketed as `(hash % buckets) + 1`; empty input
/// hashes to 0 (spec B §2.2). Must be bit-exact with the reference.
pub(crate) fn fnv_bucket(s: &str, buckets: u32) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut hash: u32 = 2166136261;
    for byte in s.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(16777619);
    }
    f64::from(hash % buckets + 1)
}

/// Canonical slot names in training order (spec B §2.2). The 30-slot
/// schema is the first 30 names.
pub(crate) const FEATURE_NAMES: [&str; 32] = [
    "success",
    "failure",
    "connect_time",
    "latency",
    "upload_mb",
    "history_upload_mb",
    "maxuploadrate_kb",
    "history_maxuploadrate_kb",
    "download_mb",
    "history_download_mb",
    "maxdownloadrate_kb",
    "history_maxdownloadrate_kb",
    "duration_minutes",
    "history_duration_minutes",
    "last_used_seconds",
    "is_udp",
    "is_tcp",
    "loss_rate",
    "cumul_loss_rate",
    "asn_feature",
    "country_feature",
    "address_feature",
    "port_feature",
    "traffic_ratio",
    "traffic_density",
    "connection_type_feature",
    "asn_hash",
    "host_hash",
    "ip_hash",
    "geoip_hash",
    "exit_region",
    "exit_asn_hash",
];

/// Build the feature vector for `schema` (32 slots for V2, 30 for V1).
/// Slot order and transforms follow spec B §2.2 exactly.
pub(crate) fn build_features(input: &ModelInput, schema: FeatureSchema) -> Vec<f64> {
    let log1p = |v: f64| v.max(0.0).ln_1p();
    let traffic_ratio = if input.upload_mb <= 0.0 || input.download_mb <= 0.0 {
        0.0
    } else if input.upload_mb >= input.download_mb {
        input.download_mb / input.upload_mb
    } else {
        -input.upload_mb / input.download_mb
    };
    let traffic_density = if input.duration_minutes > 0.0 {
        (input.upload_mb + input.download_mb) / input.duration_minutes
    } else {
        0.0
    };
    let address_code = smart_tables::address_feature(schema, &input.host, input.ip);
    let port_code = smart_tables::port_feature(schema, input.port);
    let ip_string = input.ip.map(|ip| ip.to_string()).unwrap_or_default();
    let mut features = vec![
        input.success as f64,
        input.failure as f64,
        log1p(input.connect_time_ms),
        log1p(input.latency_ms),
        log1p(input.upload_mb),
        log1p(input.history_upload_mb),
        log1p(input.max_upload_rate_kb),
        log1p(input.history_max_upload_rate_kb),
        log1p(input.download_mb),
        log1p(input.history_download_mb),
        log1p(input.max_download_rate_kb),
        log1p(input.history_max_download_rate_kb),
        log1p(input.duration_minutes),
        log1p(input.history_duration_minutes),
        log1p(input.last_used_seconds),
        if input.is_udp { 1.0 } else { 0.0 },
        if input.is_udp { 0.0 } else { 1.0 },
        input.loss_rate.clamp(0.0, 1.0),
        input.cumul_loss_rate.clamp(0.0, 1.0),
        smart_tables::asn_feature(schema, &input.asn),
        smart_tables::country_feature(schema, &input.country),
        address_code,
        port_code,
        traffic_ratio,
        log1p(traffic_density),
        smart_tables::connection_type_feature(schema, address_code, port_code, input.port),
        fnv_bucket(&input.asn, 500),
        fnv_bucket(&input.host, 1000),
        fnv_bucket(&ip_string, 10000),
        fnv_bucket(&input.geoip, 200),
    ];
    if schema == FeatureSchema::V2 {
        features.push(smart_tables::country_feature(
            schema,
            &input.exit_region.to_ascii_uppercase(),
        ));
        features.push(fnv_bucket(&input.exit_asn, 500));
    }
    features
}

// ---------------------------------------------------------------------
// LightGBM text model
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Tree {
    split_feature: Vec<usize>,
    threshold: Vec<f64>,
    left_child: Vec<i64>,
    right_child: Vec<i64>,
    leaf_value: Vec<f64>,
    default_left: Vec<bool>,
}

impl Tree {
    fn predict(&self, features: &[f64]) -> f64 {
        if self.leaf_value.is_empty() {
            return 0.0;
        }
        if self.split_feature.is_empty() {
            return self.leaf_value[0];
        }
        let mut node: i64 = 0;
        // Bound the walk so a malformed model cannot loop forever.
        for _ in 0..10_000 {
            if node < 0 {
                let leaf = (!node) as usize;
                return self.leaf_value.get(leaf).copied().unwrap_or(0.0);
            }
            let idx = node as usize;
            let Some(&feature) = self.split_feature.get(idx) else {
                return 0.0;
            };
            let value = features.get(feature).copied().unwrap_or(f64::NAN);
            let go_left = if value.is_nan() {
                self.default_left.get(idx).copied().unwrap_or(true)
            } else {
                value <= self.threshold.get(idx).copied().unwrap_or(0.0)
            };
            node = if go_left {
                self.left_child.get(idx).copied().unwrap_or(-1)
            } else {
                self.right_child.get(idx).copied().unwrap_or(-1)
            };
        }
        0.0
    }
}

#[derive(Debug, Clone)]
struct Scaler {
    indices: Vec<usize>,
    center: Vec<f64>,
    scale: Vec<f64>,
}

/// A parsed LightGBM text regression model plus its optional tail
/// `[transforms]` scaler section (spec B §1.2/§1.3).
#[derive(Debug, Clone)]
pub(crate) struct LgbmModel {
    trees: Vec<Tree>,
    n_features: usize,
    scalers: Vec<Scaler>,
    /// `transform=true` was declared and validated.
    transform_enabled: bool,
}

impl LgbmModel {
    pub(crate) fn n_features(&self) -> usize {
        self.n_features
    }

    pub(crate) fn schema(&self) -> Option<FeatureSchema> {
        match self.n_features {
            30 => Some(FeatureSchema::V1),
            32 => Some(FeatureSchema::V2),
            _ => None,
        }
    }

    /// Predict the weight for `input`. `None` when the model schema is
    /// not 30/32, the sample count is too small, or the prediction is
    /// not a positive finite number — the caller then falls back to
    /// the traditional formula (spec B §3.3).
    pub(crate) fn predict_weight(&self, input: &ModelInput) -> Option<f64> {
        if input.success + input.failure < MIN_SAMPLE_COUNT {
            return None;
        }
        let schema = self.schema()?;
        let mut features = build_features(input, schema);
        if features.len() != self.n_features {
            return None;
        }
        if self.transform_enabled {
            for scaler in &self.scalers {
                for (pos, &idx) in scaler.indices.iter().enumerate() {
                    let center = scaler.center.get(pos).copied().unwrap_or(0.0);
                    let scale = scaler.scale.get(pos).copied().unwrap_or(1.0);
                    if scale != 0.0 {
                        if let Some(slot) = features.get_mut(idx) {
                            *slot = (*slot - center) / scale;
                        }
                    }
                }
            }
        }
        let prediction: f64 = self.trees.iter().map(|t| t.predict(&features)).sum();
        if prediction.is_finite() && prediction > 0.0 {
            Some(prediction * input.priority_factor.max(0.0))
        } else {
            None
        }
    }

    /// Parse a LightGBM text model. The tail 16 KiB is scanned for a
    /// `[transforms]...[/transforms]` section; when present and
    /// enabled it is strictly validated against the declared feature
    /// count (spec B §1.3) and a mismatch is an error.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut trees: Vec<Tree> = Vec::new();
        let mut current: Option<HashMap<String, String>> = None;
        let mut max_feature: Option<usize> = None;
        let mut declared_features: Option<usize> = None;

        let finish_tree = |map: HashMap<String, String>,
                           trees: &mut Vec<Tree>,
                           max_feature: &mut Option<usize>|
         -> Result<(), String> {
            let parse_list = |key: &str| -> Vec<f64> {
                map.get(key)
                    .map(|v| {
                        v.split_whitespace()
                            .filter_map(|t| t.parse::<f64>().ok())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let split_feature: Vec<usize> = parse_list("split_feature")
                .into_iter()
                .map(|v| v as usize)
                .collect();
            for &f in &split_feature {
                *max_feature = Some(max_feature.map_or(f, |m: usize| m.max(f)));
            }
            let to_i64 =
                |key: &str| -> Vec<i64> { parse_list(key).into_iter().map(|v| v as i64).collect() };
            let default_left = map
                .get("default_left")
                .map(|v| {
                    v.split_whitespace()
                        .map(|t| t == "1" || t.eq_ignore_ascii_case("true"))
                        .collect()
                })
                .unwrap_or_default();
            trees.push(Tree {
                threshold: parse_list("threshold"),
                left_child: to_i64("left_child"),
                right_child: to_i64("right_child"),
                leaf_value: parse_list("leaf_value"),
                split_feature,
                default_left,
            });
            Ok(())
        };

        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("[transforms]") {
                break;
            }
            if let Some(rest) = line.strip_prefix("Tree=") {
                if let Some(map) = current.take() {
                    finish_tree(map, &mut trees, &mut max_feature)?;
                }
                let _ = rest;
                current = Some(HashMap::new());
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim();
                let value = value.trim();
                if key == "max_feature_idx" {
                    if let Ok(v) = value.parse::<usize>() {
                        declared_features = Some(v + 1);
                    }
                }
                if let Some(map) = current.as_mut() {
                    map.insert(key.to_string(), value.to_string());
                }
            }
        }
        if let Some(map) = current.take() {
            finish_tree(map, &mut trees, &mut max_feature)?;
        }
        if trees.is_empty() {
            return Err("no trees in LightGBM model".to_string());
        }
        let n_features = declared_features
            .or_else(|| max_feature.map(|m| m + 1))
            .unwrap_or(0);

        // Tail transforms section (last 16 KiB only, spec B §1.2).
        let tail_start = text.len().saturating_sub(16 * 1024);
        let tail = &text[tail_start..];
        let (scalers, transform_enabled) = parse_transforms(tail, n_features)?;
        Ok(Self {
            trees,
            n_features,
            scalers,
            transform_enabled,
        })
    }
}

fn parse_transforms(tail: &str, n_features: usize) -> Result<(Vec<Scaler>, bool), String> {
    let Some(start) = tail.find("[transforms]") else {
        return Ok((Vec::new(), false));
    };
    let section = &tail[start..];
    let end = section.find("[/transforms]").unwrap_or(section.len());
    let section = &section[..end];

    let mut enabled = false;
    let mut order: Vec<(usize, String)> = Vec::new();
    // id -> (type, features, center, scale)
    let mut defs: HashMap<String, (String, Vec<usize>, Vec<f64>, Vec<f64>)> = HashMap::new();
    let mut block = "";
    for raw_line in section.lines() {
        let line = raw_line.trim();
        match line {
            "[transforms]" => continue,
            "[order]" => {
                block = "order";
                continue;
            }
            "[definitions]" => {
                block = "definitions";
                continue;
            }
            _ => {}
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if block == "order" {
            if let Ok(idx) = key.parse::<usize>() {
                order.push((idx, value.to_string()));
            }
            continue;
        }
        if block == "definitions" {
            // Keys look like `<id>_type`, `<id>_features`,
            // `<id>_mean` / `<id>_center`, `<id>_scale`.
            for suffix in ["_type", "_features", "_mean", "_center", "_scale"] {
                if let Some(id) = key.strip_suffix(suffix) {
                    let entry = defs.entry(id.to_string()).or_default();
                    match suffix {
                        "_type" => entry.0 = value.to_string(),
                        "_features" => {
                            entry.1 = value
                                .split(|c: char| c == ',' || c.is_whitespace())
                                .filter(|t| !t.is_empty())
                                .filter_map(|t| t.parse::<usize>().ok())
                                .collect();
                        }
                        "_mean" | "_center" => {
                            entry.2 = parse_float_list(value);
                        }
                        "_scale" => {
                            entry.3 = parse_float_list(value);
                        }
                        _ => {}
                    }
                    break;
                }
            }
            continue;
        }
        if key == "transform" {
            enabled = value.eq_ignore_ascii_case("true");
        }
    }
    if !enabled {
        return Ok((Vec::new(), false));
    }
    // Strict validation (spec B §1.3): order must match the canonical
    // slot order for this feature count, slot for slot.
    if n_features != 30 && n_features != 32 {
        return Err(format!(
            "transforms declared for unsupported feature count {n_features}"
        ));
    }
    if order.len() != n_features {
        return Err(format!(
            "transforms [order] has {} slots, model declares {n_features} features",
            order.len()
        ));
    }
    order.sort_by_key(|(idx, _)| *idx);
    for (pos, (idx, name)) in order.iter().enumerate() {
        if *idx != pos || FEATURE_NAMES[pos] != name.as_str() {
            return Err(format!(
                "transforms [order] slot {pos} is '{name}', expected '{}'",
                FEATURE_NAMES[pos]
            ));
        }
    }
    let mut scalers = Vec::new();
    for (id, (kind, indices, center, scale)) in defs {
        if kind != "StandardScaler" && kind != "RobustScaler" {
            return Err(format!("transform '{id}' has unknown type '{kind}'"));
        }
        if indices.iter().any(|&i| i >= n_features) {
            return Err(format!("transform '{id}' index out of range"));
        }
        if center.len() != indices.len() || scale.len() != indices.len() {
            return Err(format!("transform '{id}' length mismatch"));
        }
        if scale.iter().any(|&s| s == 0.0) {
            return Err(format!("transform '{id}' has zero scale"));
        }
        scalers.push(Scaler {
            indices,
            center,
            scale,
        });
    }
    Ok((scalers, true))
}

fn parse_float_list(value: &str) -> Vec<f64> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
        .filter_map(|t| t.parse::<f64>().ok())
        .collect()
}

/// CSV header for `collectdata` samples: 32 feature columns (always
/// the 32-slot schema) + 10 metadata columns = 42 (spec B §4.2).
pub(crate) const COLLECTOR_HEADER: &str = "success,failure,connect_time,latency,upload_mb,\
history_upload_mb,maxuploadrate_kb,history_maxuploadrate_kb,download_mb,history_download_mb,\
maxdownloadrate_kb,history_maxdownloadrate_kb,duration_minutes,history_duration_minutes,\
last_used_seconds,is_udp,is_tcp,loss_rate,cumul_loss_rate,asn_feature,country_feature,\
address_feature,port_feature,traffic_ratio,traffic_density,connection_type_feature,asn_hash,\
host_hash,ip_hash,geoip_hash,exit_region,exit_asn_hash,group,node,asn,host,ip,port,geoip,\
weight,weight_source,timestamp";

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// One collector row. NOTE: contains plaintext host/IP/node names by
/// design (spec B §4.2) — callers must surface that in docs/logs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collector_row(
    input: &ModelInput,
    group: &str,
    node: &str,
    raw_host: &str,
    label_weight: f64,
    weight_source: &str,
    timestamp_rfc3339: &str,
) -> String {
    let features = build_features(input, FeatureSchema::V2);
    let mut cells: Vec<String> = features.iter().map(|v| format!("{v:.6}")).collect();
    cells.push(csv_escape(group));
    cells.push(csv_escape(node));
    cells.push(csv_escape(&input.asn));
    cells.push(csv_escape(raw_host));
    cells.push(csv_escape(
        &input.ip.map(|ip| ip.to_string()).unwrap_or_default(),
    ));
    cells.push(input.port.to_string());
    cells.push(csv_escape(&input.geoip));
    cells.push(format!("{label_weight:.6}"));
    cells.push(csv_escape(weight_source));
    cells.push(csv_escape(timestamp_rfc3339));
    cells.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input() -> ModelInput {
        ModelInput {
            success: 10,
            failure: 1,
            connect_time_ms: 50.0,
            latency_ms: 80.0,
            download_mb: 2.0,
            duration_minutes: 1.0,
            host: "*.example.com".into(),
            port: 443,
            priority_factor: 1.0,
            ..Default::default()
        }
    }

    #[test]
    fn weight_needs_min_samples() {
        let mut input = base_input();
        input.success = 1;
        input.failure = 0;
        assert_eq!(calculate_weight(&input), 0.0);
    }

    #[test]
    fn weight_good_node_above_gate_bad_below() {
        let good = calculate_weight(&base_input());
        assert!(good >= ALLOWED_WEIGHT, "good weight {good}");
        let mut bad = base_input();
        bad.success = 1;
        bad.failure = 9;
        bad.connect_time_ms = 3000.0;
        bad.latency_ms = 3000.0;
        bad.download_mb = 0.0;
        let bad_weight = calculate_weight(&bad);
        assert!(bad_weight < good, "bad {bad_weight} vs good {good}");
    }

    #[test]
    fn ema_and_decay() {
        assert_eq!(update_ema(0.0, 5.0), 5.0);
        assert!((update_ema(6.0, 0.0) - 2.0).abs() < 1e-9);
        assert_eq!(time_decay(3600.0, 0.4), 1.0);
        assert!((time_decay(72.0 * 3600.0, 0.4) - 0.8).abs() < 1e-9);
        assert!((time_decay(720.0 * 3600.0, 0.4) - 0.4).abs() < 1e-9);
        assert!((time_decay(10_000.0 * 3600.0, 0.4) - 0.4).abs() < 1e-9);
    }

    #[test]
    fn fnv_bucket_golden() {
        assert_eq!(fnv_bucket("", 500), 0.0);
        // FNV-1a("a") = 0xe40c292c; % 1000 + 1 = 709.
        assert_eq!(fnv_bucket("a", 1000), 221.0);
        assert_eq!(fnv_bucket("a", 500), 221.0);
    }

    #[test]
    fn feature_vector_shape_and_slots() {
        let input = base_input();
        let v2 = build_features(&input, FeatureSchema::V2);
        assert_eq!(v2.len(), 32);
        assert_eq!(v2[0], 10.0);
        assert_eq!(v2[1], 1.0);
        assert_eq!(v2[15], 0.0); // is_udp
        assert_eq!(v2[16], 1.0); // is_tcp
        let v1 = build_features(&input, FeatureSchema::V1);
        assert_eq!(v1.len(), 30);
        assert_eq!(&v2[..19], &v1[..19]);
    }

    const TINY_MODEL: &str = "\
tree
version=v3
num_class=1
objective=regression
max_feature_idx=31
Tree=0
num_leaves=2
split_feature=3
threshold=4.0
left_child=-1
right_child=-2
leaf_value=0.9 0.2
Tree=1
num_leaves=1
leaf_value=0.1
";

    #[test]
    fn lgbm_text_parse_and_predict() {
        let model = LgbmModel::parse(TINY_MODEL).expect("parse");
        assert_eq!(model.n_features(), 32);
        // latency 80ms → log1p ≈ 4.39 > 4.0 → right leaf 0.2 + 0.1.
        let weight = model.predict_weight(&base_input()).expect("predict");
        assert!((weight - 0.3).abs() < 1e-9, "weight {weight}");
        let mut fast = base_input();
        fast.latency_ms = 10.0; // log1p ≈ 2.4 ≤ 4 → 0.9 + 0.1
        let weight = model.predict_weight(&fast).expect("predict");
        assert!((weight - 1.0).abs() < 1e-9, "weight {weight}");
    }

    #[test]
    fn lgbm_unknown_schema_falls_back() {
        let text = TINY_MODEL.replace("max_feature_idx=31", "max_feature_idx=9");
        let model = LgbmModel::parse(&text).expect("parse");
        assert!(model.predict_weight(&base_input()).is_none());
    }

    #[test]
    fn lgbm_transforms_validated() {
        let mut order = String::new();
        for (i, name) in FEATURE_NAMES.iter().enumerate() {
            order.push_str(&format!("{i}={name}\n"));
        }
        let text = format!(
            "{TINY_MODEL}[transforms]\ntransform=true\n[order]\n{order}\
             [definitions]\ns_type=StandardScaler\ns_features=3\ns_mean=0\ns_scale=2\n[/transforms]\n"
        );
        let model = LgbmModel::parse(&text).expect("parse with transforms");
        // latency slot scaled: log1p(80)/2 ≈ 2.2 ≤ 4 → left leaf.
        let weight = model.predict_weight(&base_input()).expect("predict");
        assert!((weight - 1.0).abs() < 1e-9, "weight {weight}");
        // Wrong order is a hard error.
        let bad = text.replace("3=latency", "3=connect_time");
        assert!(LgbmModel::parse(&bad).is_err());
    }

    #[test]
    fn collector_row_has_42_columns() {
        let row = collector_row(
            &base_input(),
            "g",
            "n1",
            "www.example.com",
            0.9,
            "Traditional",
            "2026-12-18T00:00:00Z",
        );
        assert_eq!(row.split(',').count(), 42);
        assert_eq!(COLLECTOR_HEADER.split(',').count(), 42);
    }
}
