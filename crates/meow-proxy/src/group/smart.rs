//! `type: smart` proxy group (meow-plus): per-target weighted node
//! selection with LightGBM/traditional weight production, per-target
//! pinning with epoch fencing, sticky migration semantics, slow-
//! transfer detection, site-refusal probing with multi-node witness
//! comparison, host-status blocks with a safety valve, and a
//! 128-entry decision log.
//!
//! Clean-room implementation from `design/03-smart-spec.md` §A–§D.
//! Known simplifications versus the reference are documented in
//! `design/05-smart-implementation.md` (exit-identity learning and
//! ASN claim tables are approximated; training pipeline intentionally
//! not ported).

use super::smart_weight::{
    calculate_weight, collector_row, time_decay, update_ema, LgbmModel, ModelInput, ALLOWED_WEIGHT,
    COLLECTOR_HEADER,
};
use super::{DialFailureTracker, UsageTracker};
use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, GroupDisplay, MeowError, Metadata, Network, ProviderSlot, Proxy,
    ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, ProxySelection, Result,
};
use meow_transport::Transport as _;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::pin::Pin as StdPin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// RFC3339 timestamp without pulling a date crate into this module:
/// civil-from-days conversion (Howard Hinnant's algorithm).
pub(crate) fn rfc3339_now() -> String {
    let secs = now_secs() as i64;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (h, mi, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Smart-group options (spec A §1). `penalize_unstable` is parsed and
/// stored for config compatibility but, matching the reference, the
/// smart group does not read it (only url-test does; spec A §2/§3.3).
#[derive(Clone)]
pub struct SmartOptions {
    pub policy_priority: String,
    pub use_lightgbm: bool,
    pub collect_data: bool,
    pub sample_rate: f64,
    pub prefer_asn: bool,
    pub tolerance: u16,
    pub sticky: bool,
    pub prefer_udp: bool,
    pub prefer_ipv6: bool,
    /// Stored, deliberately unused by smart (see type docs).
    pub penalize_unstable: bool,
    pub disable_udp: bool,
    pub max_failed_times: u32,
    pub empty_fallback: Option<Arc<dyn Proxy>>,
}

impl Default for SmartOptions {
    fn default() -> Self {
        Self {
            policy_priority: String::new(),
            use_lightgbm: false,
            collect_data: false,
            sample_rate: 1.0,
            prefer_asn: false,
            tolerance: 0,
            sticky: false,
            prefer_udp: false,
            prefer_ipv6: false,
            penalize_unstable: false,
            disable_udp: false,
            max_failed_times: 5,
            empty_fallback: None,
        }
    }
}

impl SmartOptions {
    /// `sample-rate` outside `(0, 1]` silently stays 1 (spec A §1.2).
    pub fn normalized(mut self) -> Self {
        if !(self.sample_rate > 0.0 && self.sample_rate <= 1.0) {
            self.sample_rate = 1.0;
        }
        if self.max_failed_times == 0 {
            self.max_failed_times = 5;
        }
        self
    }
}

// ---------------------------------------------------------------------
// policy-priority (spec A §3.4)
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PriorityRule {
    pattern: String,
    factor: f64,
}

/// Parse `pattern:factor;pattern2:factor2`. The split is at the last
/// unescaped colon; `\:` escapes a colon inside the pattern. Entries
/// with a non-positive or unparseable factor are skipped with a warn.
fn parse_policy_priority(spec: &str) -> Vec<PriorityRule> {
    let mut rules = Vec::new();
    for entry in spec.split(';') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        // Find last unescaped colon.
        let bytes = entry.as_bytes();
        let mut split = None;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b':' {
                split = Some(i);
            }
            i += 1;
        }
        let Some(idx) = split else {
            tracing::warn!("smart policy-priority: skipping malformed entry {entry:?}");
            continue;
        };
        let pattern = entry[..idx].replace("\\:", ":").replace("\\\\", "\\");
        let factor: f64 = match entry[idx + 1..].trim().parse() {
            Ok(f) if f > 0.0 => f,
            _ => {
                tracing::warn!("smart policy-priority: skipping entry with bad factor {entry:?}");
                continue;
            }
        };
        rules.push(PriorityRule { pattern, factor });
    }
    rules
}

/// First matching rule wins; patterns match as substring (the
/// reference tries a regex first — substring patterns that are also
/// valid regexes behave the same for plain text; see implementation
/// notes for the deviation).
fn priority_factor(rules: &[PriorityRule], node: &str) -> f64 {
    for rule in rules {
        if node.contains(&rule.pattern) {
            return rule.factor;
        }
    }
    1.0
}

// ---------------------------------------------------------------------
// Target keys (spec B §6.1 / C §0)
// ---------------------------------------------------------------------

fn looks_random_label(label: &str) -> bool {
    if label.contains('-') && label.len() >= 8 {
        return true;
    }
    if label.len() >= 8 && label.chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    label.len() >= 12
        && label.chars().any(|c| c.is_ascii_digit())
        && label.chars().any(|c| c.is_ascii_alphabetic())
}

/// Fold a host to its wildcard site key: `a.b.example.com` →
/// `*.b.example.com`; a random-looking first label folds one level
/// further (`*.example.com`). Two-label hosts and IP literals stay
/// as-is. Empty host falls back to the destination IP string.
pub(crate) fn wildcard_target(host: &str, dst_ip: Option<std::net::IpAddr>) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return dst_ip.map(|ip| ip.to_string()).unwrap_or_default();
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host;
    }
    if looks_random_label(labels[0]) && labels.len() >= 4 {
        format!("*.{}", labels[2..].join("."))
    } else {
        format!("*.{}", labels[1..].join("."))
    }
}

/// The statistics/pin bucket for a flow. With `prefer-asn` and a known
/// destination IP, flows aggregate by network block (a stand-in for
/// the reference's ASN claim tables — see implementation notes);
/// otherwise the bucket is the wildcard site.
fn bucket_key(options: &SmartOptions, metadata: &Metadata) -> String {
    if options.prefer_asn {
        if let Some(ip) = metadata.dst_ip {
            return match ip {
                std::net::IpAddr::V4(v4) => {
                    let o = v4.octets();
                    format!("asn:{}.{}.{}.0/24", o[0], o[1], o[2])
                }
                std::net::IpAddr::V6(v6) => {
                    let s = v6.segments();
                    format!("asn:{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
                }
            };
        }
    }
    wildcard_target(&metadata.host, metadata.dst_ip)
}

fn scoped_key(bucket: &str, network: Network) -> String {
    match network {
        Network::Udp => format!("udp|{bucket}"),
        Network::Tcp => bucket.to_string(),
    }
}

// ---------------------------------------------------------------------
// Decisions (spec C §4)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SmartDecision {
    pub time: String,
    pub kind: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub closed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Default)]
struct DecisionLog {
    ring: VecDeque<SmartDecision>,
}

impl DecisionLog {
    const CAPACITY: usize = 128;

    fn push(&mut self, decision: SmartDecision) {
        // Dedup: same kind/target/from/to as the newest entry with no
        // closures is dropped (spec C §4).
        if decision.closed == 0 {
            if let Some(last) = self.ring.back() {
                if last.kind == decision.kind
                    && last.target == decision.target
                    && last.from == decision.from
                    && last.to == decision.to
                    && last.closed == 0
                {
                    return;
                }
            }
        }
        if self.ring.len() == Self::CAPACITY {
            self.ring.pop_front();
        }
        self.ring.push_back(decision);
    }

    fn recent(&self) -> Vec<SmartDecision> {
        self.ring.iter().rev().cloned().collect()
    }
}

// ---------------------------------------------------------------------
// Slow-transfer watch (spec C §2)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferVerdict {
    Fine,
    NodeSlow,
    SiteSlow,
}

#[derive(Default, Clone)]
struct TransferNode {
    strikes: u32,
    last_strike: u64,
    ruled_until: u64,
}

#[derive(Default)]
struct TransferSite {
    best_ms: u64,
    best_at: u64,
    last_used: u64,
    nodes: HashMap<String, TransferNode>,
}

#[derive(Default)]
struct TransferWatch {
    sites: HashMap<String, TransferSite>,
}

impl TransferWatch {
    const SLOW_FACTOR: u64 = 4;
    const SLOW_FLOOR_MS: u64 = 3000;
    const STRIKES: u32 = 3;
    const NODE_TTL_SECS: u64 = 3600;
    const STRIKE_TTL_SECS: u64 = 7200;
    const BEST_TTL_SECS: u64 = 86_400;
    const SITE_LIMIT: usize = 2048;

    fn observe(&mut self, site: &str, node: &str, took_ms: u64, now: u64) -> TransferVerdict {
        if self.sites.len() >= Self::SITE_LIMIT && !self.sites.contains_key(site) {
            // Evict the oldest ~1/8 by last use.
            let mut keys: Vec<(u64, String)> = self
                .sites
                .iter()
                .map(|(k, v)| (v.last_used, k.clone()))
                .collect();
            keys.sort();
            for (_, key) in keys.into_iter().take(Self::SITE_LIMIT / 8) {
                self.sites.remove(&key);
            }
        }
        let entry = self.sites.entry(site.to_string()).or_default();
        entry.last_used = now;
        let best_fresh =
            entry.best_ms > 0 && now.saturating_sub(entry.best_at) <= Self::BEST_TTL_SECS;
        let best = if best_fresh { entry.best_ms } else { 0 };
        // Judge against the pre-update baseline, then update it.
        let slow =
            best > 0 && took_ms >= Self::SLOW_FLOOR_MS && took_ms >= Self::SLOW_FACTOR * best;
        if best == 0 || took_ms < best {
            entry.best_ms = took_ms.max(1);
            entry.best_at = now;
        }
        if !slow {
            entry.nodes.remove(node);
            return TransferVerdict::Fine;
        }
        // Another node already ruled out for this site and this one is
        // also slow → the site itself is slow: release everyone and
        // re-baseline at the slow speed.
        let other_ruled = entry
            .nodes
            .iter()
            .any(|(name, n)| name != node && n.ruled_until > now);
        if other_ruled {
            entry.nodes.clear();
            entry.best_ms = took_ms.max(1);
            entry.best_at = now;
            return TransferVerdict::SiteSlow;
        }
        let node_entry = entry.nodes.entry(node.to_string()).or_default();
        if node_entry.ruled_until > now {
            // Late sample from the ruled-out node: ignore.
            return TransferVerdict::Fine;
        }
        if now.saturating_sub(node_entry.last_strike) > Self::STRIKE_TTL_SECS {
            node_entry.strikes = 0;
        }
        node_entry.strikes += 1;
        node_entry.last_strike = now;
        if node_entry.strikes >= Self::STRIKES {
            node_entry.ruled_until = now + Self::NODE_TTL_SECS;
            // Probation: keep strikes at threshold-1 so one more slow
            // sample within the memory window re-rules immediately.
            node_entry.strikes = Self::STRIKES - 1;
            return TransferVerdict::NodeSlow;
        }
        TransferVerdict::Fine
    }

    fn is_ruled(&self, site: &str, node: &str, now: u64) -> bool {
        self.sites
            .get(site)
            .and_then(|s| s.nodes.get(node))
            .is_some_and(|n| n.ruled_until > now)
    }

    fn site_best_ms(&self, site: &str) -> u64 {
        self.sites.get(site).map_or(0, |s| s.best_ms)
    }
}

// ---------------------------------------------------------------------
// Host-status blocks (spec C §5.4/§5.6)
// ---------------------------------------------------------------------

pub(crate) mod block_code {
    pub const MANUAL: u8 = 1;
    pub const ABNORMAL_STATUS: u8 = 2;
    pub const DIAL_FAILURE: u8 = 3;
    pub const NO_RESPONSE: u8 = 4;
    pub const LOW_WEIGHT: u8 = 5;
    pub const PACKET_LOSS: u8 = 6;
    pub const STALLED: u8 = 7;

    pub fn name(code: u8) -> &'static str {
        match code {
            MANUAL => "manual",
            ABNORMAL_STATUS => "abnormal-status",
            DIAL_FAILURE => "dial-failure",
            NO_RESPONSE => "no-response",
            LOW_WEIGHT => "low-weight",
            PACKET_LOSS => "packet-loss",
            STALLED => "stalled",
            _ => "none",
        }
    }
}

#[derive(Debug, Clone)]
struct Block {
    code: u8,
    until: u64,
    host: String,
    /// Backoff memory (abnormal/loss confirmation count).
    confirm_count: u32,
    last_confirm: u64,
    /// Dial-failure accumulation window.
    fail_count: u32,
    fail_window_start: u64,
}

impl Block {
    fn active(&self, now: u64) -> bool {
        self.code == block_code::MANUAL || self.until > now
    }
    /// Counts toward the safety valve (recoverable, not code 2/7).
    fn counts_toward_valve(&self) -> bool {
        !matches!(
            self.code,
            block_code::MANUAL | block_code::ABNORMAL_STATUS | block_code::STALLED
        )
    }
}

// ---------------------------------------------------------------------
// Site-refusal classification + hold (spec C §3.2/§3.5)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeVerdict {
    Reachable { control_success: bool },
    Record { reason: String, ttl_secs: u64 },
    Ignore { unproven: bool },
}

impl ProbeVerdict {
    /// Reasons that might be the site's own protection and therefore
    /// need multi-node witness comparison before blaming a node
    /// (spec C §3.3).
    fn needs_witnesses(&self) -> bool {
        match self {
            ProbeVerdict::Record { reason, .. } => matches!(
                reason.as_str(),
                "challenge"
                    | "region unavailable"
                    | "forbidden"
                    | "origin error"
                    | "unknown certificate authority"
                    | "certificate hostname mismatch"
            ),
            _ => false,
        }
    }
}

const REGION_UNAVAILABLE_TEXTS: &[&str] = &[
    "not available in your country",
    "not available in your region",
    "unavailable in your country",
    "unavailable in your region",
    "service is not available in",
    "content is not available",
    "geo-restricted",
    "georestricted",
    "region unavailable",
];

/// Classify a probe response (status, lower-cased headers, body head)
/// per spec C §3.2, first match wins.
fn classify_probe_response(
    status: u16,
    headers: &HashMap<String, String>,
    body: &str,
) -> ProbeVerdict {
    let record = |reason: &str, ttl: u64| ProbeVerdict::Record {
        reason: reason.to_string(),
        ttl_secs: ttl.clamp(60, 1800),
    };
    let header = |name: &str| headers.get(name).map(|v| v.to_ascii_lowercase());
    if header("cf-mitigated").as_deref() == Some("challenge")
        || matches!(
            header("x-amzn-waf-action").as_deref(),
            Some("challenge") | Some("captcha")
        )
    {
        return record("challenge", 600);
    }
    let remaining_zero = header("x-ratelimit-remaining").as_deref() == Some("0");
    let retry_after = header("retry-after").and_then(|v| v.parse::<u64>().ok());
    if status == 429 || (status == 403 && (remaining_zero || retry_after.is_some())) {
        return record("rate limited", retry_after.unwrap_or(600));
    }
    if status == 200 && remaining_zero {
        return record("quota exhausted", retry_after.unwrap_or(600));
    }
    let body_lower = body.to_ascii_lowercase();
    if REGION_UNAVAILABLE_TEXTS
        .iter()
        .any(|t| body_lower.contains(t))
    {
        return record("region unavailable", 1800);
    }
    match status {
        403 => record("forbidden", 600),
        451 => record("unavailable for legal reasons", 1800),
        421 => ProbeVerdict::Ignore { unproven: false },
        300..=399 => {
            let location = header("location").unwrap_or_default();
            if REGION_UNAVAILABLE_TEXTS
                .iter()
                .any(|t| location.contains(t))
                || location.contains("unavailable")
            {
                record("region unavailable", 1800)
            } else {
                ProbeVerdict::Ignore { unproven: false }
            }
        }
        405 | 501 => ProbeVerdict::Ignore { unproven: false },
        500..=599 => {
            if let Some(ttl) = retry_after {
                record("overloaded", ttl)
            } else if body_lower.contains("cf-error") || body_lower.contains("cloudflare") {
                record("edge error", 300)
            } else {
                record("origin error", 300)
            }
        }
        200..=499 => ProbeVerdict::Reachable {
            control_success: (200..300).contains(&status),
        },
        _ => ProbeVerdict::Ignore { unproven: false },
    }
}

fn classify_probe_error(error: &str) -> ProbeVerdict {
    let lower = error.to_ascii_lowercase();
    let record = |reason: &str, ttl: u64| ProbeVerdict::Record {
        reason: reason.to_string(),
        ttl_secs: ttl,
    };
    if lower.contains("hostname mismatch") || lower.contains("does not match") {
        record("certificate hostname mismatch", 600)
    } else if lower.contains("unknown issuer")
        || lower.contains("self-signed")
        || lower.contains("self signed")
        || lower.contains("unable to verify")
    {
        record("unknown certificate authority", 600)
    } else if lower.contains("timed out") || lower.contains("timeout") {
        record("probe timed out", 300)
    } else {
        ProbeVerdict::Ignore { unproven: true }
    }
}

#[derive(Default)]
struct HostHold {
    witnesses: HashMap<String, u64>,
    hold_until: u64,
    probation: bool,
}

/// Witness/hold state per raw host (spec C §3.5): quorum distinct
/// nodes refused within 1h → hold probes 30min (traffic unaffected);
/// after expiry one more refusal re-holds (probation); an answered
/// probe clears all evidence.
#[derive(Default)]
struct RefusalHolds {
    hosts: HashMap<String, HostHold>,
}

impl RefusalHolds {
    const WINDOW_SECS: u64 = 3600;
    const HOLD_SECS: u64 = 1800;
    const LIMIT: usize = 4096;

    fn is_held(&self, host: &str, now: u64) -> bool {
        self.hosts.get(host).is_some_and(|h| h.hold_until > now)
    }

    /// Note a refusal witness. Returns true when this note triggers
    /// (or re-triggers) a hold that should be recorded as a
    /// site-refusal decision. Probation re-holds return false via
    /// `decision_worthy` — see caller handling: we return
    /// `(held_now, decision_worthy)`.
    fn note_refusal(&mut self, host: &str, node: &str, quorum: usize, now: u64) -> (bool, bool) {
        if self.hosts.len() >= Self::LIMIT && !self.hosts.contains_key(host) {
            self.hosts.retain(|_, h| h.hold_until > now);
        }
        let entry = self.hosts.entry(host.to_string()).or_default();
        if entry.hold_until > now {
            return (true, false);
        }
        if entry.probation {
            entry.hold_until = now + Self::HOLD_SECS;
            entry.probation = false;
            entry.witnesses.clear();
            // Probation re-hold writes no decision (spec C §3.5).
            return (true, false);
        }
        entry
            .witnesses
            .retain(|_, at| now.saturating_sub(*at) <= Self::WINDOW_SECS);
        entry.witnesses.insert(node.to_string(), now);
        if entry.witnesses.len() >= quorum.max(1) {
            entry.hold_until = now + Self::HOLD_SECS;
            entry.probation = true;
            entry.witnesses.clear();
            return (true, true);
        }
        (false, false)
    }

    fn note_answered(&mut self, host: &str) {
        self.hosts.remove(host);
    }

    #[cfg(test)]
    fn witness_count(&self, host: &str, now: u64) -> usize {
        self.hosts.get(host).map_or(0, |h| {
            h.witnesses
                .values()
                .filter(|at| now.saturating_sub(**at) <= Self::WINDOW_SECS)
                .count()
        })
    }
}

/// Probe throttling (spec C §3.6): per (site,node) 120s (30s after a
/// recent failure), per site 6/min, global ~120/min burst 10.
#[derive(Default)]
struct ProbeThrottle {
    last_by_pair: HashMap<(String, String), (u64, bool)>,
    site_window: HashMap<String, VecDeque<u64>>,
    global_window: VecDeque<u64>,
}

impl ProbeThrottle {
    fn allow(&mut self, site: &str, node: &str, now: u64) -> bool {
        if let Some((last, failed)) = self.last_by_pair.get(&(site.into(), node.into())) {
            let gap = if *failed { 30 } else { 120 };
            if now.saturating_sub(*last) < gap {
                return false;
            }
        }
        let site_hits = self.site_window.entry(site.to_string()).or_default();
        while site_hits
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= 60)
        {
            site_hits.pop_front();
        }
        if site_hits.len() >= 6 {
            return false;
        }
        while self
            .global_window
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= 60)
        {
            self.global_window.pop_front();
        }
        if self.global_window.len() >= 120 {
            return false;
        }
        site_hits.push_back(now);
        self.global_window.push_back(now);
        self.last_by_pair
            .insert((site.into(), node.into()), (now, false));
        if self.last_by_pair.len() > 4096 {
            self.last_by_pair
                .retain(|_, (at, _)| now.saturating_sub(*at) < 600);
        }
        true
    }

    fn mark_failed(&mut self, site: &str, node: &str, now: u64) {
        self.last_by_pair
            .insert((site.into(), node.into()), (now, true));
    }
}

// ---------------------------------------------------------------------
// Statistics store (spec B §6.3): (group,target,node) records with
// TCP/UDP weights, EMA history, JSON persistence.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StatRecord {
    success: u64,
    failure: u64,
    connect_ema_ms: f64,
    latency_ema_ms: f64,
    upload_mb_total: f64,
    download_mb_total: f64,
    history_peak_upload_kb: f64,
    history_peak_download_kb: f64,
    avg_duration_minutes: f64,
    last_used: u64,
    weight_tcp: f64,
    weight_udp: f64,
    loss_retrans: u64,
    loss_sent: u64,
    ema_loss_rate: f64,
}

impl StatRecord {
    fn weight(&self, network: Network) -> f64 {
        match network {
            Network::Tcp => self.weight_tcp,
            Network::Udp => self.weight_udp,
        }
    }
    fn set_weight(&mut self, network: Network, weight: f64) {
        match network {
            Network::Tcp => self.weight_tcp = weight,
            Network::Udp => self.weight_udp = weight,
        }
    }
}

#[derive(Default)]
struct SmartStore {
    records: HashMap<String, StatRecord>,
    loaded: bool,
    dirty: bool,
    last_save: Option<Instant>,
}

fn store_path() -> std::path::PathBuf {
    std::env::var_os("MEOW_SMART_STORE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("smart_stats.json"))
}

fn global_store() -> &'static Mutex<SmartStore> {
    static STORE: OnceLock<Mutex<SmartStore>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(SmartStore::default()))
}

fn store_ensure_loaded(store: &mut SmartStore) {
    if store.loaded {
        return;
    }
    store.loaded = true;
    if let Ok(text) = std::fs::read_to_string(store_path()) {
        if let Ok(records) = serde_json::from_str::<HashMap<String, StatRecord>>(&text) {
            // Drop records idle for over 7 days (spec B §6.4).
            let cutoff = now_secs().saturating_sub(7 * 86_400);
            store.records = records
                .into_iter()
                .filter(|(_, r)| r.last_used >= cutoff)
                .collect();
        }
    }
}

fn store_maybe_save(store: &mut SmartStore, force: bool) {
    if !store.dirty {
        return;
    }
    let due = force
        || store
            .last_save
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
    if !due {
        return;
    }
    let path = store_path();
    if let Ok(text) = serde_json::to_string(&store.records) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, text).is_ok() && std::fs::rename(&tmp, &path).is_ok() {
            store.dirty = false;
            store.last_save = Some(Instant::now());
        }
    }
}

/// Clear all smart statistics (API `POST /cache/smart/flush*`).
pub fn flush_smart_cache() {
    let mut store = global_store().lock();
    store_ensure_loaded(&mut store);
    store.records.clear();
    store.dirty = true;
    store_maybe_save(&mut store, true);
}

fn record_key(group: &str, bucket: &str, node: &str) -> String {
    format!("{group}\u{1}{bucket}\u{1}{node}")
}

// ---------------------------------------------------------------------
// LightGBM model lifecycle (spec B §1.4/§1.5)
// ---------------------------------------------------------------------

const DEFAULT_LGBM_URL: &str =
    "https://github.com/vernesong/mihomo/releases/download/LightGBM-Model/Model.bin";

struct ModelState {
    model: Option<Arc<LgbmModel>>,
    /// First-load attempt already made (success or permanent degrade).
    attempted: bool,
    url: String,
}

fn model_state() -> &'static Mutex<ModelState> {
    static STATE: OnceLock<Mutex<ModelState>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(ModelState {
            model: None,
            attempted: false,
            url: std::env::var("MEOW_LGBM_URL").unwrap_or_else(|_| DEFAULT_LGBM_URL.to_string()),
        })
    })
}

/// Global `lgbm-url` config override.
pub fn set_lgbm_url(url: &str) {
    if !url.is_empty() {
        model_state().lock().url = url.to_string();
    }
}

fn model_path() -> std::path::PathBuf {
    std::env::var_os("MEOW_LGBM_MODEL")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("Model.bin"))
}

fn current_model() -> Option<Arc<LgbmModel>> {
    model_state().lock().model.clone()
}

/// Kick off the one-shot lazy model load (first `uselightgbm` group).
/// Failure degrades to the traditional formula for the process
/// lifetime, matching the reference (spec B §1.4).
fn ensure_model_loading() {
    {
        let mut state = model_state().lock();
        if state.attempted {
            return;
        }
        state.attempted = true;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        // No runtime (config test): try a synchronous local load only.
        if let Ok(text) = std::fs::read_to_string(model_path()) {
            if let Ok(model) = LgbmModel::parse(&text) {
                model_state().lock().model = Some(Arc::new(model));
            }
        }
        return;
    };
    handle.spawn(async {
        let path = model_path();
        let load_local = |path: &std::path::Path| -> Option<LgbmModel> {
            let text = std::fs::read_to_string(path).ok()?;
            LgbmModel::parse(&text).ok()
        };
        let mut model = load_local(&path);
        if model.is_none() {
            // Missing or corrupt: delete, download once, reload.
            let _ = std::fs::remove_file(&path);
            let url = model_state().lock().url.clone();
            if let Ok(bytes) = https_get(&url, Duration::from_secs(90)).await {
                let _ = std::fs::write(&path, &bytes);
                model = String::from_utf8_lossy(&bytes)
                    .parse::<String>()
                    .ok()
                    .and_then(|text| LgbmModel::parse(&text).ok());
            }
        }
        match model {
            Some(model) => {
                tracing::info!(
                    features = model.n_features(),
                    "smart: LightGBM model loaded"
                );
                model_state().lock().model = Some(Arc::new(model));
            }
            None => {
                tracing::warn!(
                    "smart: LightGBM model unavailable; degrading to traditional weights"
                );
            }
        }
    });
}

/// `POST /upgrade/lgbm`: download, trial-parse, atomically replace
/// (spec B §1.5). Errors are returned for the API to surface.
pub async fn upgrade_lgbm_model() -> std::result::Result<(), String> {
    let url = model_state().lock().url.clone();
    let bytes = https_get(&url, Duration::from_secs(90)).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let model = LgbmModel::parse(&text)?;
    let path = model_path();
    let tmp = path.with_extension("bin.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    let mut state = model_state().lock();
    state.model = Some(Arc::new(model));
    state.attempted = true;
    Ok(())
}

/// Minimal HTTPS GET (redirect-following, chunked-aware) for model
/// download. Uses the workspace BoringSSL stack via meow-transport;
/// no general-purpose HTTP client is linked into meow-proxy.
async fn https_get(url: &str, timeout: Duration) -> std::result::Result<Vec<u8>, String> {
    let fut = https_get_inner(url, 5);
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "download timed out".to_string())?
}

async fn https_get_inner(url: &str, redirects_left: u32) -> std::result::Result<Vec<u8>, String> {
    let (host, port, path) = parse_https_url(url)?;
    let stream = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("connect {host}: {e}"))?;
    let tls =
        meow_transport::tls::TlsLayer::new(&meow_transport::tls::TlsConfig::new(host.clone()))
            .map_err(|e| e.to_string())?;
    let mut conn = tls
        .connect(Box::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: meow-smart\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    conn.read_to_end(&mut raw)
        .await
        .map_err(|e| e.to_string())?;
    let header_end = find_subslice(&raw, b"\r\n\r\n").ok_or("malformed HTTP response")?;
    let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let status: u16 = headers
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = &raw[header_end + 4..];
    if (300..400).contains(&status) {
        if redirects_left == 0 {
            return Err("too many redirects".into());
        }
        let location = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("location")
                    .then(|| value.trim().to_string())
            })
            .ok_or("redirect without Location")?;
        return Box::pin(https_get_inner(&location, redirects_left - 1)).await;
    }
    if status != 200 {
        return Err(format!("HTTP {status} downloading model"));
    }
    if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(body)
    } else {
        Ok(body.to_vec())
    }
}

fn parse_https_url(url: &str) -> std::result::Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("only https model URLs are supported: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?)
        }
        _ => (authority.to_string(), 443),
    };
    Ok((host, port, path.to_string()))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_chunked(body: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = find_subslice(rest, b"\r\n").ok_or("bad chunk")?;
        let size_str = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let size = usize::from_str_radix(size_str.trim(), 16).map_err(|_| "bad chunk size")?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size {
            return Err("truncated chunk".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Capability probes (prefer-udp / prefer-ipv6, spec A §3.1)
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Capability {
    Udp,
    Ipv6,
}

/// Global probe-result cache: (node name, capability) → (capable,
/// expiry). Success TTL 30min, failure 10min.
fn capability_cache() -> &'static Mutex<HashMap<(String, Capability), (bool, u64)>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, Capability), (bool, u64)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Ranking penalty in ms for one preference: capable +0, unknown +50,
/// confirmed incapable +600 (spec A §3.1). Schedules a background
/// probe when the conclusion is missing/expired.
fn capability_penalty(member: &Arc<dyn Proxy>, capability: Capability, now: u64) -> u32 {
    let key = (member.name().to_string(), capability);
    let cached = capability_cache().lock().get(&key).copied();
    match cached {
        Some((capable, expiry)) if expiry > now => {
            if capable {
                0
            } else {
                600
            }
        }
        _ => {
            spawn_capability_probe(Arc::clone(member), capability);
            // Stale conclusion still ranks while refreshing.
            match cached {
                Some((true, _)) => 0,
                Some((false, _)) => 600,
                None => 50,
            }
        }
    }
}

fn spawn_capability_probe(member: Arc<dyn Proxy>, capability: Capability) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    // Mark in-flight with a short unknown entry to dedupe spawns.
    {
        let mut cache = capability_cache().lock();
        let key = (member.name().to_string(), capability);
        if cache
            .get(&key)
            .is_some_and(|(_, expiry)| *expiry > now_secs() + 60)
        {
            return;
        }
        cache.insert(key, (false, now_secs() + 30));
    }
    handle.spawn(async move {
        let capable = match capability {
            Capability::Ipv6 => probe_ipv6(&member).await,
            Capability::Udp => probe_udp_stun(&member).await,
        };
        let ttl = if capable { 1800 } else { 600 };
        capability_cache().lock().insert(
            (member.name().to_string(), capability),
            (capable, now_secs() + ttl),
        );
    });
}

async fn probe_ipv6(member: &Arc<dyn Proxy>) -> bool {
    // Status-only probe; deliberately not recorded into delay history
    // (spec A §3.1: must not pollute panel delay/alive).
    let metadata = Metadata {
        network: Network::Tcp,
        conn_type: meow_common::ConnType::Tunnel,
        host: "ipv6.google.com".into(),
        dst_port: 443,
        ..Default::default()
    };
    let fut = async {
        let conn = member.dial_tcp(&metadata).await.ok()?;
        let tls = meow_transport::tls::TlsLayer::new(&meow_transport::tls::TlsConfig::new(
            "ipv6.google.com".to_string(),
        ))
        .ok()?;
        let mut tls_conn = tls.connect(Box::new(conn)).await.ok()?;
        tls_conn
            .write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: ipv6.google.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .ok()?;
        let mut buf = [0u8; 64];
        let n = tls_conn.read(&mut buf).await.ok()?;
        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
        Some(head.contains(" 204") || head.contains(" 200"))
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

async fn probe_udp_stun(member: &Arc<dyn Proxy>) -> bool {
    // STUN binding request to stun.l.google.com:19302 (spec A §3.1).
    let metadata = Metadata {
        network: Network::Udp,
        conn_type: meow_common::ConnType::Tunnel,
        host: "stun.l.google.com".into(),
        dst_port: 19302,
        ..Default::default()
    };
    let fut = async {
        let conn = member.dial_udp(&metadata).await.ok()?;
        let txid: [u8; 12] = rand::random();
        let mut request = Vec::with_capacity(20);
        request.extend_from_slice(&0x0001u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&0x2112_A442u32.to_be_bytes());
        request.extend_from_slice(&txid);
        // Resolve the STUN host for the packet destination; the
        // adapter may ignore it in favour of metadata, but bound
        // conns need a concrete address.
        let addr = tokio::net::lookup_host(("stun.l.google.com", 19302))
            .await
            .ok()?
            .next()?;
        conn.write_packet(&request, &addr).await.ok()?;
        let mut buf = [0u8; 512];
        let (n, _) = conn.read_packet(&mut buf).await.ok()?;
        if n < 20 {
            return Some(false);
        }
        let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
        let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Some(msg_type == 0x0101 && cookie == 0x2112_A442 && buf[8..20] == txid)
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

// ---------------------------------------------------------------------
// Group state: pins, blocks, decisions, live connections
// ---------------------------------------------------------------------

static PIN_EPOCH: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct Pin {
    nodes: Vec<String>,
    settled: bool,
    epoch: u64,
    updated: u64,
}

#[derive(Default)]
struct Flood {
    window_start_ms: i64,
    failures: u32,
    suppressed: bool,
}

#[derive(Default)]
struct ExitSuspect {
    refused: HashMap<String, u64>,
    control_success: bool,
    until: u64,
}

#[derive(Default)]
struct Inner {
    pins: HashMap<String, Pin>,
    /// (scope, node) → block. Scope is a site key, a bucket key, or
    /// "" for node-level (stability) blocks.
    blocks: HashMap<(String, String), Block>,
    transfer: TransferWatch,
    holds: RefusalHolds,
    throttle: ProbeThrottle,
    flood: Flood,
    exit_suspects: HashMap<String, ExitSuspect>,
    last_dial_at: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exclusion {
    Hard,
    Soft,
}

struct CandidatePlan {
    ordered: Vec<Arc<dyn Proxy>>,
    pinned: bool,
    keep_pin: bool,
    chosen_epoch: u64,
    bucket: String,
    site: String,
}

/// Per-connection context captured at dial time; the counting wrapper
/// reports back through it when the connection ends.
struct ConnContext {
    state: Arc<SmartState>,
    members: Vec<Arc<dyn Proxy>>,
    bucket: String,
    site: String,
    member: String,
    network: Network,
    host_raw: String,
    dst_ip: Option<std::net::IpAddr>,
    dst_port: u16,
    started: Instant,
    connect_ms: f64,
    manual: bool,
}

#[derive(Default)]
struct PeakTracker {
    up_window: Option<Instant>,
    up_bytes: u64,
    up_peak_kb: f64,
    down_window: Option<Instant>,
    down_bytes: u64,
    down_peak_kb: f64,
}

impl PeakTracker {
    fn add(window: &mut Option<Instant>, bytes: &mut u64, peak: &mut f64, n: u64) {
        let now = Instant::now();
        match window {
            Some(start) if now.duration_since(*start) < Duration::from_secs(1) => {
                *bytes += n;
            }
            _ => {
                *window = Some(now);
                *bytes = n;
            }
        }
        let kb = *bytes as f64 / 1024.0;
        if kb > *peak {
            *peak = kb;
        }
    }
    fn add_upload(&mut self, n: u64) {
        Self::add(
            &mut self.up_window,
            &mut self.up_bytes,
            &mut self.up_peak_kb,
            n,
        );
    }
    fn add_download(&mut self, n: u64) {
        Self::add(
            &mut self.down_window,
            &mut self.down_bytes,
            &mut self.down_peak_kb,
            n,
        );
    }
}

#[derive(Default)]
struct FirstMbRun {
    bytes: u64,
    run_start: Option<Instant>,
    last_byte: Option<Instant>,
    reported: bool,
}

/// Shared cell behind every smart-dialed connection. The group closes
/// live connections (migration / degrade / slow / refusal) by flagging
/// the cell and waking the relay; the wrapper then errors the stream
/// and its drop handler knows the close was self-inflicted
/// (self-close marking, spec C §0).
struct ConnCell {
    ctx: ConnContext,
    upload: AtomicU64,
    download: AtomicU64,
    last_upload_ms: AtomicI64,
    last_download_ms: AtomicI64,
    first_byte_ms: Mutex<Option<f64>>,
    peaks: Mutex<PeakTracker>,
    first_mb: Mutex<FirstMbRun>,
    self_closed: AtomicBool,
    closed_flag: AtomicBool,
    waker: Mutex<Option<Waker>>,
    recorded: AtomicBool,
}

impl ConnCell {
    fn new(ctx: ConnContext) -> Arc<Self> {
        Arc::new(Self {
            ctx,
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            last_upload_ms: AtomicI64::new(0),
            last_download_ms: AtomicI64::new(0),
            first_byte_ms: Mutex::new(None),
            peaks: Mutex::new(PeakTracker::default()),
            first_mb: Mutex::new(FirstMbRun::default()),
            self_closed: AtomicBool::new(false),
            closed_flag: AtomicBool::new(false),
            waker: Mutex::new(None),
            recorded: AtomicBool::new(false),
        })
    }

    fn close_from_group(&self) {
        self.self_closed.store(true, Ordering::SeqCst);
        self.closed_flag.store(true, Ordering::SeqCst);
        if let Some(waker) = self.waker.lock().take() {
            waker.wake();
        }
    }

    fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::SeqCst)
    }

    fn register_waker(&self, waker: &Waker) {
        *self.waker.lock() = Some(waker.clone());
    }

    /// Card-dead check (spec C §1.3): payload sent, no download since,
    /// last upload at least 10s ago.
    fn stalled(&self, now_ms: i64) -> bool {
        let last_up = self.last_upload_ms.load(Ordering::Relaxed);
        let last_down = self.last_download_ms.load(Ordering::Relaxed);
        last_up != 0 && last_down < last_up && now_ms - last_up >= 10_000
    }

    fn on_upload(&self, n: usize) {
        if n == 0 {
            return;
        }
        self.upload.fetch_add(n as u64, Ordering::Relaxed);
        self.last_upload_ms.store(now_millis(), Ordering::Relaxed);
        self.peaks.lock().add_upload(n as u64);
    }

    fn on_download(&self, n: usize) {
        if n == 0 {
            return;
        }
        self.download.fetch_add(n as u64, Ordering::Relaxed);
        self.last_download_ms.store(now_millis(), Ordering::Relaxed);
        self.peaks.lock().add_download(n as u64);
        {
            let mut first = self.first_byte_ms.lock();
            if first.is_none() {
                *first = Some(self.ctx.started.elapsed().as_secs_f64() * 1000.0);
            }
        }
        // First-megabyte transfer sample (spec C §2.1), TCP only.
        if self.ctx.network != Network::Tcp {
            return;
        }
        let sample = {
            let mut run = self.first_mb.lock();
            if run.reported {
                None
            } else {
                let now = Instant::now();
                if let Some(last) = run.last_byte {
                    if now.duration_since(last) >= Duration::from_secs(1) {
                        run.bytes = 0;
                        run.run_start = None;
                    }
                }
                if run.run_start.is_none() {
                    run.run_start = Some(now);
                }
                run.last_byte = Some(now);
                run.bytes += n as u64;
                if run.bytes >= 1 << 20 {
                    run.reported = true;
                    let took = run
                        .run_start
                        .map(|s| now.duration_since(s).as_millis() as u64)
                        .unwrap_or(1)
                        .max(1);
                    Some(took)
                } else {
                    None
                }
            }
        };
        if let Some(took_ms) = sample {
            self.ctx.state.on_transfer_sample(&self.ctx, took_ms);
        }
    }

    fn record_once(&self) {
        if self.recorded.swap(true, Ordering::SeqCst) {
            return;
        }
        self.ctx.state.record_connection_cell(self);
    }
}

pub struct SmartState {
    name: String,
    options: SmartOptions,
    priority_rules: Vec<PriorityRule>,
    inner: Mutex<Inner>,
    decisions: Mutex<DecisionLog>,
    conns: Mutex<Vec<Weak<ConnCell>>>,
    manual: RwLock<Option<String>>,
    last_maintenance: Mutex<u64>,
    last_recovery: Mutex<u64>,
}

impl SmartState {
    fn new(name: &str, options: SmartOptions) -> Arc<Self> {
        let options = options.normalized();
        let priority_rules = parse_policy_priority(&options.policy_priority);
        if options.use_lightgbm {
            ensure_model_loading();
        }
        Arc::new(Self {
            name: name.to_string(),
            options,
            priority_rules,
            inner: Mutex::new(Inner::default()),
            decisions: Mutex::new(DecisionLog::default()),
            conns: Mutex::new(Vec::new()),
            manual: RwLock::new(None),
            last_maintenance: Mutex::new(0),
            last_recovery: Mutex::new(0),
        })
    }

    fn priority(&self, node: &str) -> f64 {
        priority_factor(&self.priority_rules, node)
    }

    fn host_fail_limit(member_count: usize) -> usize {
        (member_count / 3).max(2)
    }

    fn push_decision(&self, decision: SmartDecision) {
        tracing::debug!(
            group = %self.name,
            kind = %decision.kind,
            target = %decision.target,
            "smart decision"
        );
        self.decisions.lock().push(decision);
    }

    pub fn decisions(&self) -> Vec<SmartDecision> {
        self.decisions.lock().recent()
    }

    fn register_conn(&self, cell: &Arc<ConnCell>) {
        let mut conns = self.conns.lock();
        conns.retain(|weak| weak.strong_count() > 0);
        conns.push(Arc::downgrade(cell));
    }

    /// Close live connections matching `pred`; returns the count.
    fn close_matching(&self, pred: impl Fn(&ConnCell) -> bool) -> usize {
        let cells: Vec<Arc<ConnCell>> = {
            let mut conns = self.conns.lock();
            conns.retain(|weak| weak.strong_count() > 0);
            conns.iter().filter_map(Weak::upgrade).collect()
        };
        let mut closed = 0;
        for cell in cells {
            if !cell.is_closed() && pred(&cell) {
                cell.close_from_group();
                closed += 1;
            }
        }
        closed
    }

    /// Exclusion verdict for a member at dial time. Site/bucket
    /// host-status and slow/exit rulings are soft (fallback tiers may
    /// relax them; a soft-skipped pin head keeps the pin); node-level
    /// blocks are hard.
    fn exclusion(
        &self,
        inner: &Inner,
        site: &str,
        bucket: &str,
        node: &str,
        network: Network,
        member_count: usize,
        now: u64,
    ) -> Option<Exclusion> {
        if inner
            .blocks
            .get(&(String::new(), node.to_string()))
            .is_some_and(|b| b.active(now))
        {
            return Some(Exclusion::Hard);
        }
        let mut scopes = vec![site.to_string(), scoped_key(bucket, network)];
        if network == Network::Udp {
            scopes.push(bucket.to_string());
        }
        for scope in &scopes {
            // Safety valve: too many valve-counting blocks in this
            // scope → only manual blocks still exclude (spec C §5.4).
            let valve_count = inner
                .blocks
                .iter()
                .filter(|((s, _), b)| s == scope && b.active(now) && b.counts_toward_valve())
                .count();
            let valve_open = valve_count > Self::host_fail_limit(member_count);
            if let Some(block) = inner.blocks.get(&(scope.clone(), node.to_string())) {
                if block.active(now) && (!valve_open || block.code == block_code::MANUAL) {
                    return Some(Exclusion::Soft);
                }
            }
        }
        if network == Network::Tcp && inner.transfer.is_ruled(site, node, now) {
            return Some(Exclusion::Soft);
        }
        if let Some(suspect) = inner.exit_suspects.get(site) {
            if suspect.until > now && suspect.refused.contains_key(node) {
                return Some(Exclusion::Soft);
            }
        }
        None
    }

    fn manual_member(&self, members: &[Arc<dyn Proxy>]) -> Option<Arc<dyn Proxy>> {
        let name = self.manual.read().clone()?;
        if name.is_empty() {
            return None;
        }
        members.iter().find(|m| m.name() == name).cloned()
    }

    /// Ordered dial candidates (spec C §6.2/§6.3): pin first (weight
    /// gate bypassed), else stored-weight ranking, filled by
    /// priority/delay order, with three relaxation tiers so a
    /// candidate almost always exists.
    fn candidates(
        &self,
        members: &[Arc<dyn Proxy>],
        metadata: &Metadata,
        test_url: &str,
    ) -> CandidatePlan {
        let now = now_secs();
        let site = wildcard_target(&metadata.host, metadata.dst_ip);
        let bucket = bucket_key(&self.options, metadata);
        let network = metadata.network;
        let chosen_epoch = PIN_EPOCH.load(Ordering::SeqCst);
        {
            let mut inner = self.inner.lock();
            inner.last_dial_at = now;
        }
        if let Some(manual) = self.manual_member(members) {
            return CandidatePlan {
                ordered: vec![manual],
                pinned: true,
                keep_pin: false,
                chosen_epoch,
                bucket,
                site,
            };
        }
        let member_by_name: HashMap<&str, &Arc<dyn Proxy>> =
            members.iter().map(|m| (m.name(), m)).collect();
        let udp_ok = |m: &Arc<dyn Proxy>| network == Network::Tcp || m.support_udp();

        // Pin path.
        let pin = {
            let inner = self.inner.lock();
            inner.pins.get(&scoped_key(&bucket, network)).cloned()
        };
        if let Some(pin) = pin.filter(|p| !p.nodes.is_empty()) {
            // Stale pin: refresh ranking in the background sense —
            // recompute now and write back if expired, sticky hold
            // applied (spec C §1.4). The current dial still uses the
            // old pin order.
            if now.saturating_sub(pin.updated) > 600 {
                self.refresh_pin(members, &bucket, network, &pin);
            }
            let inner = self.inner.lock();
            let mut ordered = Vec::new();
            let mut head_soft_skipped = false;
            for (idx, name) in pin.nodes.iter().enumerate() {
                let Some(member) = member_by_name.get(name.as_str()) else {
                    continue;
                };
                if !udp_ok(member) || !member.alive_for_url(test_url) {
                    continue;
                }
                match self.exclusion(&inner, &site, &bucket, name, network, members.len(), now) {
                    Some(Exclusion::Hard) => continue,
                    Some(Exclusion::Soft) => {
                        if idx == 0 {
                            head_soft_skipped = true;
                        }
                        continue;
                    }
                    None => ordered.push(Arc::clone(member)),
                }
            }
            drop(inner);
            if !ordered.is_empty() {
                return CandidatePlan {
                    ordered,
                    pinned: true,
                    keep_pin: head_soft_skipped,
                    chosen_epoch,
                    bucket,
                    site,
                };
            }
        }

        // Ranking path.
        let ranked = self.weight_ranking(&bucket, network);
        let inner = self.inner.lock();
        let mut ordered: Vec<Arc<dyn Proxy>> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for (name, weight) in &ranked {
            if *weight < ALLOWED_WEIGHT || ordered.len() >= 10 {
                continue;
            }
            let Some(member) = member_by_name.get(name.as_str()) else {
                continue;
            };
            if !udp_ok(member) || !member.alive_for_url(test_url) {
                continue;
            }
            if self
                .exclusion(&inner, &site, &bucket, name, network, members.len(), now)
                .is_some()
            {
                continue;
            }
            seen.insert(name.clone());
            ordered.push(Arc::clone(member));
        }
        // Fill by (priority factor desc, capability-penalised delay
        // asc with tolerance, original order).
        if ordered.len() < 10 {
            let mut fill: Vec<(usize, Arc<dyn Proxy>, u32)> = members
                .iter()
                .enumerate()
                .filter(|(_, m)| !seen.contains(m.name()))
                .map(|(idx, m)| {
                    let mut delay = u32::from(m.last_delay_for_url(test_url));
                    if delay == 0 {
                        delay = u32::from(m.last_delay());
                    }
                    if delay == 0 {
                        delay = 65_535;
                    }
                    if self.options.prefer_udp {
                        delay += capability_penalty(m, Capability::Udp, now);
                    }
                    if self.options.prefer_ipv6 {
                        delay += capability_penalty(m, Capability::Ipv6, now);
                    }
                    (idx, Arc::clone(m), delay.min(65_535))
                })
                .collect();
            let tolerance = u32::from(self.options.tolerance);
            fill.sort_by(|a, b| {
                let pa = self.priority(a.1.name());
                let pb = self.priority(b.1.name());
                pb.partial_cmp(&pa)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| {
                        if a.2.abs_diff(b.2) <= tolerance {
                            a.0.cmp(&b.0)
                        } else {
                            a.2.cmp(&b.2)
                        }
                    })
            });
            for (_, member, _) in fill {
                if ordered.len() >= 10 {
                    break;
                }
                if !udp_ok(&member) || !member.alive_for_url(test_url) {
                    continue;
                }
                if self
                    .exclusion(
                        &inner,
                        &site,
                        &bucket,
                        member.name(),
                        network,
                        members.len(),
                        now,
                    )
                    .is_some()
                {
                    continue;
                }
                seen.insert(member.name().to_string());
                ordered.push(member);
            }
        }
        // Relaxation tiers (spec C §6.3): ① allow slow-ruled,
        // ② allow site-excluded, ③ allow dead (manual still held).
        if ordered.is_empty() {
            for tier in 0..3 {
                for member in members {
                    if ordered.len() >= 10 {
                        break;
                    }
                    if tier < 2 && !member.alive_for_url(test_url) {
                        continue;
                    }
                    if tier == 0 && !udp_ok(member) {
                        continue;
                    }
                    let excluded = self.exclusion(
                        &inner,
                        &site,
                        &bucket,
                        member.name(),
                        network,
                        members.len(),
                        now,
                    );
                    let manual_blocked = [site.as_str(), bucket.as_str()].iter().any(|scope| {
                        inner
                            .blocks
                            .get(&((*scope).to_string(), member.name().to_string()))
                            .is_some_and(|b| b.code == block_code::MANUAL)
                    });
                    let allow = match tier {
                        0 => {
                            excluded.is_none()
                                || (network == Network::Tcp
                                    && inner.transfer.is_ruled(&site, member.name(), now)
                                    && !manual_blocked)
                        }
                        1 => !manual_blocked,
                        _ => !manual_blocked,
                    };
                    if allow && !ordered.iter().any(|m| m.name() == member.name()) {
                        ordered.push(Arc::clone(member));
                    }
                }
                if !ordered.is_empty() {
                    break;
                }
            }
        }
        drop(inner);
        if ordered.is_empty() {
            if let Some(fallback) = &self.options.empty_fallback {
                ordered.push(Arc::clone(fallback));
            } else if let Some(first) = members.first() {
                ordered.push(Arc::clone(first));
            }
        }
        CandidatePlan {
            ordered,
            pinned: false,
            keep_pin: false,
            chosen_epoch,
            bucket,
            site,
        }
    }

    /// Stored weights for a bucket, decayed, best first.
    fn weight_ranking(&self, bucket: &str, network: Network) -> Vec<(String, f64)> {
        let now = now_secs();
        let prefix = format!("{}\u{1}{bucket}\u{1}", self.name);
        let mut store = global_store().lock();
        store_ensure_loaded(&mut store);
        let mut ranked: Vec<(String, f64)> = store
            .records
            .iter()
            .filter_map(|(key, record)| {
                let node = key.strip_prefix(&prefix)?;
                let weight = record.weight(network);
                if weight <= 0.0 {
                    return None;
                }
                let age = now.saturating_sub(record.last_used) as f64;
                Some((node.to_string(), weight * time_decay(age, 0.4)))
            })
            .collect();
        ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        ranked
    }

    /// Group-level node ranking for `/group/weights`: best decayed
    /// weight per node across buckets, with a usage tier.
    pub fn node_ranking(&self) -> Vec<(String, String, f64)> {
        let now = now_secs();
        let prefix = format!("{}\u{1}", self.name);
        let mut store = global_store().lock();
        store_ensure_loaded(&mut store);
        let mut best: HashMap<String, (f64, u64)> = HashMap::new();
        for (key, record) in &store.records {
            let Some(rest) = key.strip_prefix(&prefix) else {
                continue;
            };
            let Some((_, node)) = rest.rsplit_once('\u{1}') else {
                continue;
            };
            let age = now.saturating_sub(record.last_used) as f64;
            let weight = record.weight_tcp.max(record.weight_udp) * time_decay(age, 0.4);
            let entry = best.entry(node.to_string()).or_insert((0.0, 0));
            entry.0 = entry.0.max(weight);
            entry.1 += record.success + record.failure;
        }
        let mut ranked: Vec<(String, String, f64)> = best
            .into_iter()
            .map(|(node, (weight, samples))| {
                let tier = if samples >= 50 {
                    "MostUsed"
                } else if samples >= 10 {
                    "Occasional"
                } else {
                    "RarelyUsed"
                };
                (node, tier.to_string(), weight)
            })
            .collect();
        ranked.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        ranked
    }

    fn refresh_pin(&self, members: &[Arc<dyn Proxy>], bucket: &str, network: Network, old: &Pin) {
        let ranked = self.weight_ranking(bucket, network);
        if ranked.is_empty() {
            return;
        }
        let mut names: Vec<String> = ranked
            .iter()
            .filter(|(name, w)| *w >= ALLOWED_WEIGHT && members.iter().any(|m| m.name() == name))
            .take(10)
            .map(|(name, _)| name.clone())
            .collect();
        if names.is_empty() {
            return;
        }
        // Sticky hold: incumbent at ≥80% of the leader keeps the head
        // (spec C §1.4).
        if self.options.sticky {
            if let Some(head) = old.nodes.first() {
                let head_weight = ranked
                    .iter()
                    .find(|(n, _)| n == head)
                    .map(|(_, w)| *w)
                    .unwrap_or(0.0);
                let leader_weight = ranked.first().map(|(_, w)| *w).unwrap_or(0.0);
                if leader_weight > 0.0 && head_weight >= leader_weight * 0.8 && names.contains(head)
                {
                    names.retain(|n| n != head);
                    names.insert(0, head.clone());
                }
            }
        }
        let epoch = PIN_EPOCH.fetch_add(1, Ordering::SeqCst) + 1;
        self.inner.lock().pins.insert(
            scoped_key(bucket, network),
            Pin {
                nodes: names,
                settled: false,
                epoch,
                updated: now_secs(),
            },
        );
    }

    fn delete_pin(&self, bucket: &str, network: Network) {
        // Tombstone with a fresh epoch so late dials cannot resurrect
        // the pin (spec C §3.7).
        let epoch = PIN_EPOCH.fetch_add(1, Ordering::SeqCst) + 1;
        self.inner.lock().pins.insert(
            scoped_key(bucket, network),
            Pin {
                nodes: Vec::new(),
                settled: false,
                epoch,
                updated: now_secs(),
            },
        );
    }

    /// Adopt a dial winner into the pin (epoch-fenced, spec C §3.7)
    /// and migrate existing connections when the pin moved and the
    /// group is not sticky (spec C §1.1).
    fn adopt_winner(
        &self,
        plan: &CandidatePlan,
        winner: &str,
        network: Network,
        self_cell: Option<&Arc<ConnCell>>,
    ) {
        if plan.keep_pin || self.manual.read().as_deref().is_some_and(|m| !m.is_empty()) {
            return;
        }
        let key = scoped_key(&plan.bucket, network);
        let (moved, old_head) = {
            let mut inner = self.inner.lock();
            let existing = inner.pins.get(&key).cloned();
            match existing {
                Some(pin) if pin.nodes.first().is_some_and(|h| h == winner) && pin.settled => {
                    (false, Some(winner.to_string()))
                }
                Some(pin) if pin.nodes.first().is_some_and(|h| h == winner) => {
                    // Refresh head confirmed by a dial: settle, keep
                    // the ranking tail, counts as a move.
                    let old = pin.nodes.first().cloned();
                    inner.pins.insert(
                        key.clone(),
                        Pin {
                            settled: true,
                            epoch: PIN_EPOCH.fetch_add(1, Ordering::SeqCst) + 1,
                            ..pin
                        },
                    );
                    (true, old)
                }
                Some(pin) if pin.epoch > plan.chosen_epoch => {
                    // Late dial: the pin moved after we chose; do not
                    // steal it back.
                    (false, pin.nodes.first().cloned())
                }
                other => {
                    let old = other.and_then(|p| p.nodes.first().cloned());
                    inner.pins.insert(
                        key.clone(),
                        Pin {
                            nodes: vec![winner.to_string()],
                            settled: true,
                            epoch: PIN_EPOCH.fetch_add(1, Ordering::SeqCst) + 1,
                            updated: now_secs(),
                        },
                    );
                    (true, old)
                }
            }
        };
        if !moved {
            return;
        }
        let mut closed = 0;
        if !self.options.sticky {
            let bucket = plan.bucket.clone();
            let winner_owned = winner.to_string();
            let state = self;
            closed = self.close_matching(|cell| {
                if cell.ctx.bucket != bucket
                    || cell.ctx.network != network
                    || cell.ctx.member == winner_owned
                {
                    return false;
                }
                if self_cell.is_some_and(|own| std::ptr::eq(own.as_ref(), cell)) {
                    return false;
                }
                // Do not close connections the winner cannot serve
                // (site exclusion / slow ruling for their site).
                let inner = state.inner.lock();
                state
                    .exclusion(
                        &inner,
                        &cell.ctx.site,
                        &cell.ctx.bucket,
                        &winner_owned,
                        network,
                        cell.ctx.members.len(),
                        now_secs(),
                    )
                    .is_none()
            });
        }
        if closed > 0 || old_head.as_deref().is_some_and(|h| h != winner) {
            self.push_decision(SmartDecision {
                time: rfc3339_now(),
                kind: "moved".into(),
                target: key,
                from: old_head,
                to: Some(winner.to_string()),
                closed,
                detail: None,
            });
        }
    }

    fn on_transfer_sample(&self, ctx: &ConnContext, took_ms: u64) {
        if ctx.manual || ctx.members.len() < 2 || ctx.site.is_empty() {
            return;
        }
        let now = now_secs();
        let (verdict, best_ms) = {
            let mut inner = self.inner.lock();
            let verdict = inner.transfer.observe(&ctx.site, &ctx.member, took_ms, now);
            let best = inner.transfer.site_best_ms(&ctx.site);
            (verdict, best)
        };
        match verdict {
            TransferVerdict::Fine => {}
            TransferVerdict::SiteSlow => {
                self.push_decision(SmartDecision {
                    time: rfc3339_now(),
                    kind: "site-slow".into(),
                    target: ctx.site.clone(),
                    from: None,
                    to: Some(ctx.member.clone()),
                    closed: 0,
                    detail: Some(format!(
                        "first megabyte took {took_ms}ms, the site's best is {best_ms}ms"
                    )),
                });
            }
            TransferVerdict::NodeSlow => {
                let mut closed = 0;
                if !self.options.sticky {
                    let site = ctx.site.clone();
                    let member = ctx.member.clone();
                    let bucket = ctx.bucket.clone();
                    closed = self.close_matching(|cell| {
                        cell.ctx.bucket == bucket
                            && cell.ctx.site == site
                            && cell.ctx.network == Network::Tcp
                            && cell.ctx.member == member
                    });
                }
                self.push_decision(SmartDecision {
                    time: rfc3339_now(),
                    kind: "slow-transfer".into(),
                    target: ctx.site.clone(),
                    from: Some(ctx.member.clone()),
                    to: None,
                    closed,
                    detail: Some(format!(
                        "first megabyte took {took_ms}ms, the site's best is {best_ms}ms"
                    )),
                });
            }
        }
    }

    /// Write/accumulate a host-status block. Returns true when this
    /// write newly blocks the node in a way that should trigger the
    /// degrade close path (`failedBlock` in the reference).
    fn write_block(
        &self,
        scope: &str,
        node: &str,
        code: u8,
        ttl_secs: u64,
        host: &str,
        now: u64,
    ) -> bool {
        if code == block_code::ABNORMAL_STATUS && host.is_empty() {
            return false;
        }
        let mut inner = self.inner.lock();
        let key = (scope.to_string(), node.to_string());
        let existing = inner.blocks.get(&key).cloned();
        if let Some(existing) = &existing {
            if existing.active(now) && existing.code < code {
                // Smaller code already in force wins.
                return false;
            }
        }
        let mut block = existing.unwrap_or(Block {
            code,
            until: 0,
            host: host.to_string(),
            confirm_count: 0,
            last_confirm: 0,
            fail_count: 0,
            fail_window_start: 0,
        });
        if !host.is_empty() {
            block.host = host.to_string();
        }
        let newly_blocked;
        let effective_ttl = match code {
            block_code::ABNORMAL_STATUS => {
                if now.saturating_sub(block.last_confirm) > 4 * 3600 {
                    block.confirm_count = 0;
                }
                block.confirm_count += 1;
                block.last_confirm = now;
                match block.confirm_count {
                    1 => ttl_secs,
                    2 => 900,
                    3 => 3600,
                    4 => 14_400,
                    _ => 86_400,
                }
            }
            block_code::PACKET_LOSS => {
                // Two judged windows within 5min before blocking.
                if now.saturating_sub(block.fail_window_start) > 300 {
                    block.fail_window_start = now;
                    block.fail_count = 0;
                }
                block.fail_count += 1;
                if block.fail_count < 2 && !block.active(now) {
                    block.code = code;
                    inner.blocks.insert(key, block);
                    return false;
                }
                if now.saturating_sub(block.last_confirm) > 4 * 3600 {
                    block.confirm_count = 0;
                }
                block.confirm_count += 1;
                block.last_confirm = now;
                match block.confirm_count {
                    1 => 900,
                    2 => 3600,
                    3 => 14_400,
                    _ => 86_400,
                }
            }
            block_code::DIAL_FAILURE => {
                if now.saturating_sub(block.fail_window_start) > 300 {
                    block.fail_window_start = now;
                    block.fail_count = 0;
                }
                block.fail_count += 1;
                if block.fail_count < self.options.max_failed_times && !block.active(now) {
                    block.code = code;
                    inner.blocks.insert(key, block);
                    return false;
                }
                block.fail_count = 0;
                ttl_secs
            }
            _ => ttl_secs,
        };
        block.code = code;
        let new_until = now + effective_ttl;
        // A repeat block never pushes the deadline out.
        block.until = if block.until > now {
            block.until.min(new_until)
        } else {
            new_until
        };
        inner.blocks.insert(key, block);
        newly_blocked = true;
        newly_blocked
    }

    fn clear_blocks(&self, scopes: &[String], node: &str) {
        let mut inner = self.inner.lock();
        for scope in scopes {
            let key = (scope.clone(), node.to_string());
            if inner
                .blocks
                .get(&key)
                .is_some_and(|b| b.code != block_code::MANUAL)
            {
                inner.blocks.remove(&key);
            }
        }
    }

    /// Degrade close + pin delete + decision (spec C §1.2).
    fn degrade(
        &self,
        ctx: &ConnContext,
        code: u8,
        failed_block: bool,
        detail: Option<String>,
        exclude_cell: Option<&ConnCell>,
    ) {
        if code != block_code::STALLED && code != block_code::PACKET_LOSS || failed_block {
            let stalled_only = self.options.sticky || ctx.network == Network::Udp;
            let bucket = ctx.bucket.clone();
            let member = ctx.member.clone();
            let now_ms = now_millis();
            let closed = self.close_matching(|cell| {
                if cell.ctx.bucket != bucket || cell.ctx.member != member {
                    return false;
                }
                if exclude_cell.is_some_and(|own| std::ptr::eq(own, cell)) {
                    return false;
                }
                !stalled_only || cell.stalled(now_ms)
            });
            self.delete_pin(&ctx.bucket, ctx.network);
            self.push_decision(SmartDecision {
                time: rfc3339_now(),
                kind: "degraded".into(),
                target: scoped_key(&ctx.bucket, ctx.network),
                from: Some(ctx.member.clone()),
                to: None,
                closed,
                detail: Some(detail.unwrap_or_else(|| block_code::name(code).to_string())),
            });
        }
    }
}

// ---------------------------------------------------------------------
// Connection-outcome recording + quality judgement
// ---------------------------------------------------------------------

struct ConnStats {
    upload_mb: f64,
    download_mb: f64,
    peak_upload_kb: f64,
    peak_download_kb: f64,
    duration_minutes: f64,
    first_byte_ms: Option<f64>,
    self_closed: bool,
    dial_error: bool,
}

impl SmartState {
    fn record_connection_cell(&self, cell: &ConnCell) {
        let peaks = cell.peaks.lock();
        let stats = ConnStats {
            upload_mb: cell.upload.load(Ordering::Relaxed) as f64 / 1_048_576.0,
            download_mb: cell.download.load(Ordering::Relaxed) as f64 / 1_048_576.0,
            peak_upload_kb: peaks.up_peak_kb,
            peak_download_kb: peaks.down_peak_kb,
            duration_minutes: cell.ctx.started.elapsed().as_secs_f64() / 60.0,
            first_byte_ms: *cell.first_byte_ms.lock(),
            self_closed: cell.self_closed.load(Ordering::SeqCst),
            dial_error: false,
        };
        drop(peaks);
        self.record_outcome(&cell.ctx, stats, Some(cell));
    }

    fn record_dial_failure(&self, ctx: &ConnContext) {
        let stats = ConnStats {
            upload_mb: 0.0,
            download_mb: 0.0,
            peak_upload_kb: 0.0,
            peak_download_kb: 0.0,
            duration_minutes: ctx.started.elapsed().as_secs_f64() / 60.0,
            first_byte_ms: None,
            self_closed: false,
            dial_error: true,
        };
        self.record_outcome(ctx, stats, None);
    }

    fn record_outcome(&self, ctx: &ConnContext, stats: ConnStats, exclude_cell: Option<&ConnCell>) {
        if stats.self_closed {
            // Self-close marking: never blamed on the node, never
            // counted by the flood suppressor (spec C §0/§5.8).
            return;
        }
        let success = !stats.dial_error && stats.download_mb > 0.0;
        let failure = stats.dial_error || (stats.upload_mb > 0.0 && stats.download_mb == 0.0);
        // Flood suppression (spec C §5.8).
        {
            let mut inner = self.inner.lock();
            if success {
                inner.flood.suppressed = false;
                inner.flood.failures = 0;
            } else if failure {
                if inner.flood.suppressed {
                    return;
                }
                let now_ms = now_millis();
                if now_ms - inner.flood.window_start_ms > 2000 {
                    inner.flood.window_start_ms = now_ms;
                    inner.flood.failures = 0;
                }
                inner.flood.failures += 1;
                if inner.flood.failures >= 50 {
                    inner.flood.suppressed = true;
                    return;
                }
            }
        }
        if !success && !failure {
            return;
        }
        let now = now_secs();
        // Update history, then compute the weight from the record
        // including this connection (spec B §3.1).
        let (weight, input, degraded_label) = {
            let mut store = global_store().lock();
            store_ensure_loaded(&mut store);
            let key = record_key(&self.name, &ctx.bucket, &ctx.member);
            let record = store.records.entry(key).or_default();
            let record_age = if record.last_used > 0 {
                now.saturating_sub(record.last_used) as f64
            } else {
                0.0
            };
            let last_used_seconds = record_age;
            if success {
                record.success = record.success.saturating_add(1).min(1_000_000);
            } else {
                record.failure = record.failure.saturating_add(1).min(1_000_000);
            }
            if ctx.connect_ms > 0.0 {
                record.connect_ema_ms = update_ema(record.connect_ema_ms, ctx.connect_ms);
            }
            if let Some(first_byte) = stats.first_byte_ms {
                record.latency_ema_ms = update_ema(record.latency_ema_ms, first_byte);
            }
            let input = ModelInput {
                success: record.success,
                failure: record.failure,
                connect_time_ms: record.connect_ema_ms,
                latency_ms: record.latency_ema_ms,
                upload_mb: stats.upload_mb,
                history_upload_mb: record.upload_mb_total,
                max_upload_rate_kb: stats.peak_upload_kb,
                history_max_upload_rate_kb: record.history_peak_upload_kb,
                download_mb: stats.download_mb,
                history_download_mb: record.download_mb_total,
                max_download_rate_kb: stats.peak_download_kb,
                history_max_download_rate_kb: record.history_peak_download_kb,
                duration_minutes: stats.duration_minutes,
                history_duration_minutes: record.avg_duration_minutes,
                last_used_seconds,
                is_udp: ctx.network == Network::Udp,
                loss_rate: 0.0,
                cumul_loss_rate: if record.loss_sent > 0 {
                    record.loss_retrans as f64 / record.loss_sent as f64
                } else {
                    0.0
                },
                ema_loss_rate: record.ema_loss_rate,
                asn: String::new(),
                country: String::new(),
                host: ctx.site.clone(),
                ip: ctx.dst_ip,
                port: ctx.dst_port,
                geoip: String::new(),
                exit_region: String::new(),
                exit_asn: String::new(),
                priority_factor: self.priority(&ctx.member),
                record_age_seconds: record_age,
            };
            record.upload_mb_total += stats.upload_mb;
            record.download_mb_total += stats.download_mb;
            record.history_peak_upload_kb = record.history_peak_upload_kb.max(stats.peak_upload_kb);
            record.history_peak_download_kb =
                record.history_peak_download_kb.max(stats.peak_download_kb);
            record.avg_duration_minutes =
                update_ema(record.avg_duration_minutes, stats.duration_minutes);
            record.last_used = now;
            let (computed, source) = if self.options.use_lightgbm {
                match current_model().and_then(|m| m.predict_weight(&input)) {
                    Some(w) => (w, "LightGBM"),
                    None => (calculate_weight(&input), "Traditional"),
                }
            } else {
                (calculate_weight(&input), "Traditional")
            };
            let old_weight = record.weight(ctx.network);
            let weight = if computed > 0.0 {
                let merged = update_ema(old_weight, computed);
                record.set_weight(ctx.network, merged);
                merged
            } else {
                old_weight
            };
            store.dirty = true;
            store_maybe_save(&mut store, false);
            (weight, (input, source), computed)
        };
        let (input, weight_source) = input;
        let _ = degraded_label;

        // Quality judgement (spec C §3.1/§5.4), priority order.
        let mut degrade_code: Option<(u8, u64, bool)> = None; // code, ttl, failed_block
        if !ctx.manual {
            if weight > 0.0 && weight < ALLOWED_WEIGHT {
                degrade_code = Some((block_code::LOW_WEIGHT, 86_400, false));
            } else if failure
                && !stats.dial_error
                && stats.duration_minutes * 60.0 > 4.0
                && stats.upload_mb > 0.0
                && stats.download_mb == 0.0
                && ctx.network == Network::Tcp
                && (ctx.dst_port == 443 || ctx.host_raw.is_empty())
            {
                degrade_code = Some((block_code::STALLED, 120, false));
            } else if failure {
                degrade_code = Some((block_code::DIAL_FAILURE, 86_400, false));
            }
        }
        let mut degraded = false;
        if let Some((code, ttl, _)) = degrade_code {
            degraded = true;
            let scope = scoped_key(&ctx.bucket, ctx.network);
            let failed_block = self.write_block(&scope, &ctx.member, code, ttl, &ctx.host_raw, now);
            // Site scope mirrors bucket scope except code 2/7 which
            // are site-only (spec C §5.4); stalled stays site-scoped.
            if code == block_code::STALLED {
                self.write_block(&ctx.site, &ctx.member, code, ttl, &ctx.host_raw, now);
            }
            self.degrade(ctx, code, failed_block, None, exclude_cell);
        } else if success {
            self.clear_blocks(
                &[
                    ctx.site.clone(),
                    scoped_key(&ctx.bucket, ctx.network),
                    ctx.bucket.clone(),
                ],
                &ctx.member,
            );
        }

        // Short-connection probe trigger (spec C §3.1).
        if !ctx.manual
            && !degraded
            && ctx.network == Network::Tcp
            && !ctx.host_raw.is_empty()
            && ctx.dst_port == 443
            && stats.download_mb < 0.03
            && !stats.dial_error
        {
            self.spawn_probe(ctx);
        }

        // collectdata (spec B §4): local CSV only, plaintext host/IP.
        if self.options.collect_data && rand::random::<f64>() <= self.options.sample_rate {
            let mut label = if input.priority_factor > 0.0 {
                weight / input.priority_factor
            } else {
                weight
            };
            if degraded && label >= ALLOWED_WEIGHT {
                label *= 0.1;
            }
            if label == 0.0 {
                label = ALLOWED_WEIGHT * rand::random::<f64>();
            }
            append_collector_row(&collector_row(
                &input,
                &self.name,
                &ctx.member,
                &ctx.host_raw,
                label,
                weight_source,
                &rfc3339_now(),
            ));
        }
    }

    fn spawn_probe(&self, ctx: &ConnContext) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let state = Arc::clone(&ctx.state);
        let members = ctx.members.clone();
        let site = ctx.site.clone();
        let host = ctx.host_raw.clone();
        let node = ctx.member.clone();
        let bucket = ctx.bucket.clone();
        handle.spawn(async move {
            state
                .probe_and_settle(members, site, host, node, bucket)
                .await;
        });
    }

    async fn probe_and_settle(
        self: Arc<Self>,
        members: Vec<Arc<dyn Proxy>>,
        site: String,
        host: String,
        node: String,
        bucket: String,
    ) {
        let now = now_secs();
        {
            let inner = self.inner.lock();
            if inner.holds.is_held(&site, now) || inner.holds.is_held(&host, now) {
                return;
            }
        }
        if !self.inner.lock().throttle.allow(&site, &node, now) {
            return;
        }
        let Some(member) = members.iter().find(|m| m.name() == node).cloned() else {
            return;
        };
        let verdict = status_probe(&member, &host).await;
        self.apply_probe_verdict(&members, &site, &host, &node, &bucket, verdict)
            .await;
    }

    async fn apply_probe_verdict(
        self: &Arc<Self>,
        members: &[Arc<dyn Proxy>],
        site: &str,
        host: &str,
        node: &str,
        bucket: &str,
        verdict: ProbeVerdict,
    ) {
        let now = now_secs();
        match verdict {
            ProbeVerdict::Reachable { control_success } => {
                self.note_site_answered(site, host, node, control_success);
            }
            ProbeVerdict::Ignore { unproven: false } => {
                self.note_site_answered(site, host, node, false);
            }
            ProbeVerdict::Ignore { unproven: true } => {
                self.inner.lock().throttle.mark_failed(site, node, now);
            }
            ProbeVerdict::Record { .. } if verdict.needs_witnesses() => {
                self.settle_refusal(members, site, host, node, bucket, verdict)
                    .await;
            }
            ProbeVerdict::Record { reason, ttl_secs } => {
                self.rule_out_for_site(site, host, node, bucket, &reason, ttl_secs);
            }
        }
    }

    fn note_site_answered(&self, site: &str, host: &str, node: &str, control_success: bool) {
        let now = now_secs();
        {
            let mut inner = self.inner.lock();
            inner.holds.note_answered(host);
            inner.holds.note_answered(site);
            if control_success {
                if let Some(suspect) = inner.exit_suspects.get_mut(site) {
                    suspect.control_success = true;
                    // A control success from a node outside the
                    // refused set confirms the exit suspicion.
                    let refused_count = suspect
                        .refused
                        .iter()
                        .filter(|(_, at)| now.saturating_sub(**at) <= 600)
                        .count();
                    if refused_count >= 2 && !suspect.refused.contains_key(node) {
                        suspect.until = now + 1800;
                    }
                }
            }
        }
        self.clear_blocks(&[site.to_string()], node);
    }

    /// Multi-node witness comparison (spec C §3.4): ask up to two
    /// other members; an answer convicts the refused node(s), a
    /// quorum of refusals holds the site and blames nobody, and
    /// inconclusive evidence does nothing.
    async fn settle_refusal(
        self: &Arc<Self>,
        members: &[Arc<dyn Proxy>],
        site: &str,
        host: &str,
        node: &str,
        bucket: &str,
        verdict: ProbeVerdict,
    ) {
        let now = now_secs();
        let quorum = members.len().min(3);
        let (reason, ttl_secs) = match &verdict {
            ProbeVerdict::Record { reason, ttl_secs } => (reason.clone(), *ttl_secs),
            _ => return,
        };
        self.note_exit_refusal(site, node, now);
        let (held, decision_worthy) = self
            .inner
            .lock()
            .holds
            .note_refusal(host, node, quorum, now);
        if held {
            if decision_worthy {
                self.push_decision(SmartDecision {
                    time: rfc3339_now(),
                    kind: "site-refusal".into(),
                    target: site.to_string(),
                    from: None,
                    to: None,
                    closed: 0,
                    detail: Some(reason),
                });
            }
            return;
        }
        // Witness candidates: other members, fastest first.
        let mut witnesses: Vec<Arc<dyn Proxy>> = members
            .iter()
            .filter(|m| m.name() != node && m.alive())
            .cloned()
            .collect();
        witnesses.sort_by_key(|m| {
            let delay = m.last_delay();
            if delay == 0 {
                u16::MAX
            } else {
                delay
            }
        });
        let mut refused: Vec<(String, String, u64)> = vec![(node.into(), reason, ttl_secs)];
        let mut asked = 1usize;
        for witness in witnesses {
            if asked >= 3 {
                break;
            }
            if !self
                .inner
                .lock()
                .throttle
                .allow(site, witness.name(), now_secs())
            {
                continue;
            }
            asked += 1;
            let verdict = status_probe(&witness, host).await;
            match verdict {
                ProbeVerdict::Reachable { control_success } => {
                    self.note_site_answered(site, host, witness.name(), control_success);
                    for (refused_node, reason, ttl) in refused {
                        self.rule_out_for_site(site, host, &refused_node, bucket, &reason, ttl);
                    }
                    return;
                }
                ProbeVerdict::Ignore { unproven: false } => {
                    self.note_site_answered(site, host, witness.name(), false);
                    for (refused_node, reason, ttl) in refused {
                        self.rule_out_for_site(site, host, &refused_node, bucket, &reason, ttl);
                    }
                    return;
                }
                ProbeVerdict::Record { .. } if verdict.needs_witnesses() => {
                    let (reason, ttl) = match verdict {
                        ProbeVerdict::Record { reason, ttl_secs } => (reason, ttl_secs),
                        _ => unreachable!(),
                    };
                    self.note_exit_refusal(site, witness.name(), now_secs());
                    let (held, decision_worthy) = self.inner.lock().holds.note_refusal(
                        host,
                        witness.name(),
                        quorum,
                        now_secs(),
                    );
                    if held {
                        if decision_worthy {
                            self.push_decision(SmartDecision {
                                time: rfc3339_now(),
                                kind: "site-refusal".into(),
                                target: site.to_string(),
                                from: None,
                                to: None,
                                closed: 0,
                                detail: Some(reason),
                            });
                        }
                        return;
                    }
                    refused.push((witness.name().to_string(), reason, ttl));
                }
                _ => {
                    // Unproven or node-local record: consumes the
                    // slot, proves nothing either way.
                    self.inner
                        .lock()
                        .throttle
                        .mark_failed(site, witness.name(), now_secs());
                }
            }
        }
        // No answer to compare and no quorum: do nothing (spec C §3.4).
    }

    fn note_exit_refusal(&self, site: &str, node: &str, now: u64) {
        let mut inner = self.inner.lock();
        let suspect = inner.exit_suspects.entry(site.to_string()).or_default();
        suspect.refused.insert(node.to_string(), now);
        if suspect.control_success
            && suspect
                .refused
                .values()
                .filter(|at| now.saturating_sub(**at) <= 600)
                .count()
                >= 2
        {
            suspect.until = now + 1800;
        }
    }

    /// Rule a node out for one site only (spec C §3.4 step 4).
    fn rule_out_for_site(
        &self,
        site: &str,
        host: &str,
        node: &str,
        bucket: &str,
        reason: &str,
        ttl_secs: u64,
    ) {
        let now = now_secs();
        self.write_block(site, node, block_code::ABNORMAL_STATUS, ttl_secs, host, now);
        if bucket == site {
            self.delete_pin(bucket, Network::Tcp);
        }
        let mut closed = 0;
        if !self.options.sticky {
            let site_owned = site.to_string();
            let node_owned = node.to_string();
            closed = self.close_matching(|cell| {
                cell.ctx.site == site_owned
                    && cell.ctx.member == node_owned
                    && cell.ctx.network == Network::Tcp
            });
        }
        self.push_decision(SmartDecision {
            time: rfc3339_now(),
            kind: "degraded".into(),
            target: site.to_string(),
            from: Some(node.to_string()),
            to: None,
            closed,
            detail: Some(reason.to_string()),
        });
    }

    /// Opportunistic maintenance from the dial path: node stability
    /// (MAD) every 10min, host-recovery probes every 30min while the
    /// group is active (spec C §5.3/§5.7). Background-task parity is
    /// approximated here; see implementation notes.
    fn maintenance(self: &Arc<Self>, members: &[Arc<dyn Proxy>]) {
        let now = now_secs();
        let do_stability = {
            let mut last = self.last_maintenance.lock();
            if now.saturating_sub(*last) >= 600 {
                *last = now;
                true
            } else {
                false
            }
        };
        if do_stability {
            for member in members {
                if member.alive() && delay_unstable(&member.delay_history()) {
                    self.write_block("", member.name(), block_code::DIAL_FAILURE, 720, "", now);
                }
            }
        }
        let do_recovery = {
            let mut last = self.last_recovery.lock();
            let active = self.inner.lock().last_dial_at;
            if now.saturating_sub(*last) >= 1800 && now.saturating_sub(active) <= 3600 {
                *last = now;
                true
            } else {
                false
            }
        };
        if do_recovery {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let state = Arc::clone(self);
                let members: Vec<Arc<dyn Proxy>> = members.to_vec();
                handle.spawn(async move {
                    state.host_recovery(members).await;
                });
            }
        }
    }

    async fn host_recovery(self: Arc<Self>, members: Vec<Arc<dyn Proxy>>) {
        let now = now_secs();
        let candidates: Vec<(String, String, String)> = {
            let inner = self.inner.lock();
            let mut out: Vec<(String, String, String)> = inner
                .blocks
                .iter()
                .filter(|((scope, node), block)| {
                    !scope.is_empty()
                        && block.code != block_code::MANUAL
                        && !block.host.is_empty()
                        && block.until > now
                        && block.until - now <= 20 * 3600
                        && members.iter().any(|m| m.name() == node)
                })
                .map(|((scope, node), block)| (scope.clone(), node.clone(), block.host.clone()))
                .collect();
            out.sort();
            out.truncate(64);
            out
        };
        for (scope, node, host) in candidates {
            if self.inner.lock().holds.is_held(&host, now_secs()) {
                continue;
            }
            let Some(member) = members.iter().find(|m| m.name() == node).cloned() else {
                continue;
            };
            let verdict = status_probe(&member, &host).await;
            match verdict {
                ProbeVerdict::Reachable { control_success } => {
                    self.note_site_answered(&scope, &host, &node, control_success);
                    self.clear_blocks(&[scope], &node);
                }
                ProbeVerdict::Record { reason, ttl_secs } => {
                    // Recovery path does not re-run witness comparison.
                    self.write_block(
                        &scope,
                        &node,
                        block_code::ABNORMAL_STATUS,
                        ttl_secs,
                        &host,
                        now_secs(),
                    );
                    let _ = reason;
                }
                ProbeVerdict::Ignore { .. } => {}
            }
        }
    }
}

/// MAD-based delay instability (spec C §5.3, simplified): recent
/// samples mostly missing, or the last two both beyond
/// median + k·1.4826·MAD.
fn delay_unstable(history: &[DelayHistory]) -> bool {
    if history.len() < 3 {
        return false;
    }
    let delays: Vec<f64> = history
        .iter()
        .map(|h| {
            if h.delay == 0 {
                65_535.0
            } else {
                f64::from(h.delay)
            }
        })
        .collect();
    let recent = &delays[delays.len().saturating_sub(3)..];
    let missing = recent.iter().filter(|d| **d >= 65_535.0).count();
    if missing * 2 > recent.len() {
        return true;
    }
    let mut sorted = delays.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = sorted[sorted.len() / 2];
    let mut deviations: Vec<f64> = delays.iter().map(|d| (d - median).abs()).collect();
    deviations.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mad = deviations[deviations.len() / 2];
    let k = if delays.len() >= 10 { 2.5 } else { 3.5 };
    let threshold = if mad == 0.0 {
        let mean = delays.iter().sum::<f64>() / delays.len() as f64;
        let variance = delays.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / delays.len() as f64;
        mean + 2.0 * variance.sqrt()
    } else {
        median + k * 1.4826 * mad
    };
    let last_two = &delays[delays.len() - 2..];
    last_two.iter().all(|d| *d > threshold)
}

/// Status probe: `GET https://<host>/robots.txt` through the member
/// (spec C §3.2). 8s timeout, body head capped at 4KiB.
async fn status_probe(member: &Arc<dyn Proxy>, host: &str) -> ProbeVerdict {
    let metadata = Metadata {
        network: Network::Tcp,
        conn_type: meow_common::ConnType::Tunnel,
        host: host.into(),
        dst_port: 443,
        ..Default::default()
    };
    let fut = async {
        let conn = member
            .dial_tcp(&metadata)
            .await
            .map_err(|e| e.to_string())?;
        let tls = meow_transport::tls::TlsLayer::new(&meow_transport::tls::TlsConfig::new(
            host.to_string(),
        ))
        .map_err(|e| e.to_string())?;
        let mut tls_conn = tls
            .connect(Box::new(conn))
            .await
            .map_err(|e| e.to_string())?;
        let request = format!(
            "GET /robots.txt HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        tls_conn
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tls_conn.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > 16_384 {
                        break;
                    }
                }
                Err(e) => {
                    if raw.is_empty() {
                        return Err(e.to_string());
                    }
                    break;
                }
            }
        }
        Ok::<Vec<u8>, String>(raw)
    };
    match tokio::time::timeout(Duration::from_secs(8), fut).await {
        Err(_) => classify_probe_error("probe timed out"),
        Ok(Err(e)) => classify_probe_error(&e),
        Ok(Ok(raw)) => {
            let text = String::from_utf8_lossy(&raw).into_owned();
            let Some(header_end) = text.find("\r\n\r\n") else {
                return ProbeVerdict::Ignore { unproven: true };
            };
            let head = &text[..header_end];
            let status: u16 = head
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let mut headers = HashMap::new();
            for line in head.lines().skip(1) {
                if let Some((name, value)) = line.split_once(':') {
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                }
            }
            let body = &text[header_end + 4..];
            classify_probe_response(status, &headers, &body[..body.len().min(4096)])
        }
    }
}

fn append_collector_row(row: &str) {
    use std::io::Write as _;
    let path = std::env::var_os("MEOW_SMART_COLLECT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("smart_weight_data.csv"));
    let cap_mb: u64 = std::env::var("MEOW_SMART_COLLECTOR_SIZE_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > cap_mb * 1024 * 1024 {
            return;
        }
    }
    let needs_header = !path.exists();
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        if needs_header {
            let _ = writeln!(file, "{COLLECTOR_HEADER}");
        }
        let _ = writeln!(file, "{row}");
    }
}

// ---------------------------------------------------------------------
// Counting connection wrappers
// ---------------------------------------------------------------------

struct SmartConn {
    inner: Box<dyn ProxyConn>,
    cell: Arc<ConnCell>,
}

impl AsyncRead for SmartConn {
    fn poll_read(
        mut self: StdPin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cell.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "smart group closed this connection",
            )));
        }
        self.cell.register_waker(cx.waker());
        let before = buf.filled().len();
        let result = StdPin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            self.cell.on_download(buf.filled().len() - before);
        }
        result
    }
}

impl AsyncWrite for SmartConn {
    fn poll_write(
        mut self: StdPin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cell.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "smart group closed this connection",
            )));
        }
        self.cell.register_waker(cx.waker());
        let result = StdPin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.cell.on_upload(n);
        }
        result
    }

    fn poll_flush(mut self: StdPin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        StdPin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: StdPin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        StdPin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ProxyConn for SmartConn {
    fn remote_destination(&self) -> String {
        self.inner.remote_destination()
    }
}

impl Drop for SmartConn {
    fn drop(&mut self) {
        self.cell.record_once();
    }
}

struct SmartPacketConn {
    inner: Box<dyn ProxyPacketConn>,
    cell: Arc<ConnCell>,
}

#[async_trait]
impl ProxyPacketConn for SmartPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, std::net::SocketAddr)> {
        if self.cell.is_closed() {
            return Err(MeowError::Proxy(
                "smart group closed this connection".into(),
            ));
        }
        let (n, addr) = self.inner.read_packet(buf).await?;
        self.cell.on_download(n);
        Ok((n, addr))
    }

    async fn write_packet(&self, buf: &[u8], addr: &std::net::SocketAddr) -> Result<usize> {
        if self.cell.is_closed() {
            return Err(MeowError::Proxy(
                "smart group closed this connection".into(),
            ));
        }
        let n = self.inner.write_packet(buf, addr).await?;
        self.cell.on_upload(n);
        Ok(n)
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn close(&self) -> Result<()> {
        self.cell.record_once();
        self.inner.close()
    }
}

impl Drop for SmartPacketConn {
    fn drop(&mut self) {
        self.cell.record_once();
    }
}

// ---------------------------------------------------------------------
// The group
// ---------------------------------------------------------------------

pub struct SmartGroup {
    name: SmolStr,
    static_proxies: Vec<Arc<dyn Proxy>>,
    provider_slots: Vec<ProviderSlot>,
    state: Arc<SmartState>,
    test_url: String,
    expected_status: String,
    health: ProxyHealth,
    display: GroupDisplay,
    usage: UsageTracker,
    dial_failures: DialFailureTracker,
}

impl SmartGroup {
    pub fn new(name: &str, proxies: Vec<Arc<dyn Proxy>>, options: SmartOptions) -> Self {
        Self::new_with_providers(name, proxies, options, Vec::new())
    }

    pub fn new_with_providers(
        name: &str,
        proxies: Vec<Arc<dyn Proxy>>,
        options: SmartOptions,
        slots: Vec<ProviderSlot>,
    ) -> Self {
        Self {
            name: SmolStr::from(name),
            static_proxies: proxies,
            provider_slots: slots,
            state: SmartState::new(name, options),
            test_url: "https://www.gstatic.com/generate_204".to_string(),
            expected_status: String::new(),
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
            usage: UsageTracker::new(),
            dial_failures: DialFailureTracker::new(),
        }
    }

    #[must_use]
    pub fn with_runtime_options(mut self, test_url: String, expected_status: String) -> Self {
        self.test_url = test_url;
        self.expected_status = expected_status;
        self
    }

    #[must_use]
    pub fn with_display(mut self, display: GroupDisplay) -> Self {
        self.display = display;
        self
    }

    pub fn smart_state(&self) -> Arc<SmartState> {
        Arc::clone(&self.state)
    }

    pub fn smart_options(&self) -> &SmartOptions {
        &self.state.options
    }

    fn members_list(&self) -> Vec<Arc<dyn Proxy>> {
        let mut out: Vec<Arc<dyn Proxy>> = self.static_proxies.iter().map(Arc::clone).collect();
        for slot in &self.provider_slots {
            out.extend(slot.read().iter().map(Arc::clone));
        }
        out
    }

    fn contains_name(&self, name: &str) -> bool {
        self.members_list().iter().any(|m| m.name() == name)
    }

    fn make_ctx(
        &self,
        members: Vec<Arc<dyn Proxy>>,
        plan: &CandidatePlan,
        member: &Arc<dyn Proxy>,
        metadata: &Metadata,
        started: Instant,
    ) -> ConnContext {
        ConnContext {
            state: Arc::clone(&self.state),
            members,
            bucket: plan.bucket.clone(),
            site: plan.site.clone(),
            member: member.name().to_string(),
            network: metadata.network,
            host_raw: metadata.host.to_string(),
            dst_ip: metadata.dst_ip,
            dst_port: metadata.dst_port,
            started,
            connect_ms: started.elapsed().as_secs_f64() * 1000.0,
            manual: self
                .state
                .manual
                .read()
                .as_deref()
                .is_some_and(|m| !m.is_empty()),
        }
    }

    fn is_test_url_host(&self, metadata: &Metadata) -> bool {
        // Health-check traffic never enters smart statistics
        // (spec A §4).
        metadata.is_internal()
            || self
                .test_url
                .split("://")
                .nth(1)
                .and_then(|rest| rest.split('/').next())
                .is_some_and(|host| host == metadata.host.as_str())
    }
}

#[async_trait]
impl ProxyAdapter for SmartGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Smart
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        !self.state.options.disable_udp && self.members_list().iter().any(|m| m.support_udp())
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.usage.touch_user_traffic(metadata);
        let members = self.members_list();
        self.state.maintenance(&members);
        let plan = self.state.candidates(&members, metadata, &self.test_url);
        if plan.ordered.is_empty() {
            return Err(MeowError::Proxy("no proxy available".into()));
        }
        let track = !self.is_test_url_host(metadata);
        let mut last_error: Option<MeowError> = None;
        let candidates = plan.ordered.clone();
        let mut index = 0usize;
        // Pinned/manual: serial. Otherwise first 3 serial, then
        // batches of 5 racing (spec C §6.1).
        while index < candidates.len() {
            let batch_size = if plan.pinned || index < 3 {
                1
            } else {
                5.min(candidates.len() - index)
            };
            let batch = &candidates[index..index + batch_size];
            if batch_size == 1 {
                let member = &batch[0];
                let started = Instant::now();
                let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, member);
                match attempt.run(member.dial_tcp(metadata)).await {
                    Ok(conn) => {
                        let ctx = self.make_ctx(members.clone(), &plan, member, metadata, started);
                        let cell = ConnCell::new(ctx);
                        if track {
                            self.state.register_conn(&cell);
                            self.state.adopt_winner(
                                &plan,
                                member.name(),
                                Network::Tcp,
                                Some(&cell),
                            );
                            return Ok(Box::new(SmartConn { inner: conn, cell }));
                        }
                        return Ok(conn);
                    }
                    Err(e) => {
                        if track {
                            let ctx =
                                self.make_ctx(members.clone(), &plan, member, metadata, started);
                            self.state.record_dial_failure(&ctx);
                        }
                        last_error = Some(e);
                    }
                }
            } else {
                // Race the batch; record completed failures, drop
                // the losers when one wins.
                let mut futures: Vec<_> = batch
                    .iter()
                    .map(|member| {
                        let member = Arc::clone(member);
                        let metadata = metadata.clone();
                        Box::pin(async move {
                            let started = Instant::now();
                            let result = member.dial_tcp(&metadata).await;
                            (member, started, result)
                        })
                    })
                    .collect();
                let mut winner = None;
                while !futures.is_empty() {
                    let ((member, started, result), _idx, rest) =
                        futures::future::select_all(futures).await;
                    futures = rest;
                    match result {
                        Ok(conn) => {
                            winner = Some((member, started, conn));
                            break;
                        }
                        Err(e) => {
                            if track {
                                let ctx = self.make_ctx(
                                    members.clone(),
                                    &plan,
                                    &member,
                                    metadata,
                                    started,
                                );
                                self.state.record_dial_failure(&ctx);
                            }
                            last_error = Some(e);
                        }
                    }
                }
                if let Some((member, started, conn)) = winner {
                    let ctx = self.make_ctx(members.clone(), &plan, &member, metadata, started);
                    let cell = ConnCell::new(ctx);
                    if track {
                        self.state.register_conn(&cell);
                        self.state
                            .adopt_winner(&plan, member.name(), Network::Tcp, Some(&cell));
                        return Ok(Box::new(SmartConn { inner: conn, cell }));
                    }
                    return Ok(conn);
                }
            }
            index += batch_size;
        }
        self.state.delete_pin(&plan.bucket, Network::Tcp);
        Err(last_error.unwrap_or_else(|| MeowError::Proxy("no proxy available".into())))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if self.state.options.disable_udp {
            return Err(MeowError::UdpNotSupported);
        }
        self.usage.touch_user_traffic(metadata);
        let members = self.members_list();
        self.state.maintenance(&members);
        let plan = self.state.candidates(&members, metadata, &self.test_url);
        let track = !self.is_test_url_host(metadata);
        let mut last_error: Option<MeowError> = None;
        for member in &plan.ordered {
            if !member.support_udp() {
                continue;
            }
            let started = Instant::now();
            let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, member);
            match attempt.run(member.dial_udp(metadata)).await {
                Ok(conn) => {
                    let ctx = self.make_ctx(members.clone(), &plan, member, metadata, started);
                    let cell = ConnCell::new(ctx);
                    if track {
                        self.state.register_conn(&cell);
                        self.state
                            .adopt_winner(&plan, member.name(), Network::Udp, Some(&cell));
                        return Ok(Box::new(SmartPacketConn { inner: conn, cell }));
                    }
                    return Ok(conn);
                }
                Err(e) => {
                    if track {
                        let ctx = self.make_ctx(members.clone(), &plan, member, metadata, started);
                        self.state.record_dial_failure(&ctx);
                    }
                    last_error = Some(e);
                }
            }
        }
        self.state.delete_pin(&plan.bucket, Network::Udp);
        Err(last_error.unwrap_or_else(|| MeowError::Proxy("no proxy available".into())))
    }

    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        if touch {
            self.usage.touch_user_traffic(metadata);
        }
        let members = self.members_list();
        self.state
            .candidates(&members, metadata, &self.test_url)
            .ordered
            .into_iter()
            .next()
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for SmartGroup {
    fn alive(&self) -> bool {
        self.health.alive() && self.members_list().iter().any(|m| m.alive())
    }

    fn alive_for_url(&self, url: &str) -> bool {
        self.health.alive() && self.members_list().iter().any(|m| m.alive_for_url(url))
    }

    fn last_delay(&self) -> u16 {
        self.current_member().map_or(0, |m| m.last_delay())
    }

    fn last_delay_for_url(&self, url: &str) -> u16 {
        self.current_member()
            .map_or(0, |m| m.last_delay_for_url(url))
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.current_member()
            .map(|m| m.delay_history())
            .unwrap_or_default()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(
            self.members_list()
                .iter()
                .map(|m| m.name().to_string())
                .collect(),
        )
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(self.members_list())
    }

    fn current(&self) -> Option<String> {
        self.current_member().map(|m| m.name().to_string())
    }

    fn selection(&self) -> Option<&dyn ProxySelection> {
        Some(self)
    }

    fn test_url(&self) -> Option<&str> {
        Some(&self.test_url)
    }

    fn expected_status(&self) -> Option<&str> {
        Some(&self.expected_status)
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        Some(&self.display)
    }

    fn usage_generation(&self) -> u64 {
        self.usage.generation()
    }
}

impl SmartGroup {
    fn current_member(&self) -> Option<Arc<dyn Proxy>> {
        let members = self.members_list();
        if let Some(manual) = self.state.manual_member(&members) {
            return Some(manual);
        }
        // Any settled pin head, else the global ranking head, else
        // the first member. (Panel `now` only; dials re-derive.)
        {
            let inner = self.state.inner.lock();
            for pin in inner.pins.values() {
                if let Some(head) = pin.nodes.first() {
                    if let Some(member) = members.iter().find(|m| m.name() == head) {
                        return Some(Arc::clone(member));
                    }
                }
            }
        }
        if let Some((node, _, _)) = self.state.node_ranking().into_iter().next() {
            if let Some(member) = members.iter().find(|m| m.name() == node) {
                return Some(Arc::clone(member));
            }
        }
        members.into_iter().next()
    }
}

#[async_trait]
impl ProxySelection for SmartGroup {
    async fn set(&self, name: &str) -> Result<()> {
        if !self.contains_name(name) {
            return Err(MeowError::Proxy("proxy not exist".into()));
        }
        self.force_set(Some(name));
        Ok(())
    }

    fn force_set(&self, name: Option<&str>) {
        *self.state.manual.write() = Some(name.unwrap_or_default().to_string());
    }

    fn fixed(&self) -> Option<String> {
        Some(self.state.manual.read().clone().unwrap_or_default())
    }

    fn can_unfix(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::test_support::MockProxy;

    #[test]
    fn policy_priority_parsing() {
        let rules = parse_policy_priority("备用:0.5;HK:2;bad;zero:0;neg:-1;a\\:b:3");
        assert_eq!(priority_factor(&rules, "HK-01"), 2.0);
        assert_eq!(priority_factor(&rules, "备用节点"), 0.5);
        assert_eq!(priority_factor(&rules, "a:b node"), 3.0);
        assert_eq!(priority_factor(&rules, "JP-01"), 1.0);
    }

    #[test]
    fn wildcard_folding() {
        assert_eq!(wildcard_target("a.b.example.com", None), "*.b.example.com");
        assert_eq!(wildcard_target("www.example.com", None), "*.example.com");
        assert_eq!(wildcard_target("example.com", None), "example.com");
        assert_eq!(wildcard_target("googlevideo.com", None), "googlevideo.com");
        assert_eq!(
            wildcard_target("x9f8e7d6c5b4a.example.com", None),
            "*.example.com"
        );
        assert_eq!(
            wildcard_target("", Some("1.2.3.4".parse().unwrap())),
            "1.2.3.4"
        );
    }

    #[test]
    fn transfer_watch_three_strikes_then_site_slow() {
        let mut watch = TransferWatch::default();
        // Baseline: fast sample.
        assert_eq!(
            watch.observe("*.example.com", "a", 500, 1000),
            TransferVerdict::Fine
        );
        // Two slow samples: strikes only.
        assert_eq!(
            watch.observe("*.example.com", "b", 4000, 1010),
            TransferVerdict::Fine
        );
        assert_eq!(
            watch.observe("*.example.com", "b", 4000, 1020),
            TransferVerdict::Fine
        );
        // Normal sample clears strikes.
        assert_eq!(
            watch.observe("*.example.com", "b", 600, 1030),
            TransferVerdict::Fine
        );
        assert_eq!(
            watch.observe("*.example.com", "b", 4000, 1040),
            TransferVerdict::Fine
        );
        assert_eq!(
            watch.observe("*.example.com", "b", 4000, 1050),
            TransferVerdict::Fine
        );
        assert_eq!(
            watch.observe("*.example.com", "b", 4000, 1060),
            TransferVerdict::NodeSlow
        );
        assert!(watch.is_ruled("*.example.com", "b", 1070));
        // Late sample from ruled node ignored.
        assert_eq!(
            watch.observe("*.example.com", "b", 9000, 1080),
            TransferVerdict::Fine
        );
        // Second node equally slow → site slow, all released.
        assert_eq!(
            watch.observe("*.example.com", "c", 4000, 1090),
            TransferVerdict::SiteSlow
        );
        assert!(!watch.is_ruled("*.example.com", "b", 1090));
    }

    #[test]
    fn transfer_watch_floor_and_no_baseline() {
        let mut watch = TransferWatch::default();
        // No baseline: never slow.
        assert_eq!(watch.observe("s", "a", 60_000, 0), TransferVerdict::Fine);
        // Baseline is now 60s; a 4s sample is fast and re-baselines.
        assert_eq!(watch.observe("s", "a", 4000, 10), TransferVerdict::Fine);
        // Below the 3s floor: never slow even at 4x.
        let mut watch2 = TransferWatch::default();
        watch2.observe("s", "a", 100, 0);
        assert_eq!(watch2.observe("s", "b", 500, 10), TransferVerdict::Fine);
    }

    #[test]
    fn refusal_hold_quorum_and_probation() {
        let mut holds = RefusalHolds::default();
        assert_eq!(holds.note_refusal("h", "a", 3, 100), (false, false));
        assert_eq!(holds.note_refusal("h", "b", 3, 110), (false, false));
        assert_eq!(holds.note_refusal("h", "c", 3, 120), (true, true));
        assert!(holds.is_held("h", 200));
        // After expiry, one refusal re-holds without a decision.
        let after = 120 + 1800 + 1;
        assert!(!holds.is_held("h", after));
        assert_eq!(holds.note_refusal("h", "a", 3, after), (true, false));
        // Answered clears evidence.
        holds.note_answered("h");
        assert!(!holds.is_held("h", after));
        assert_eq!(holds.witness_count("h", after), 0);
    }

    #[test]
    fn classify_probe_responses() {
        let mut headers = HashMap::new();
        headers.insert("cf-mitigated".to_string(), "challenge".to_string());
        let verdict = classify_probe_response(403, &headers, "");
        assert!(
            matches!(verdict, ProbeVerdict::Record { ref reason, .. } if reason == "challenge")
        );
        assert!(verdict.needs_witnesses());
        let verdict = classify_probe_response(403, &HashMap::new(), "");
        assert!(
            matches!(verdict, ProbeVerdict::Record { ref reason, .. } if reason == "forbidden")
        );
        let verdict = classify_probe_response(404, &HashMap::new(), "");
        assert!(matches!(
            verdict,
            ProbeVerdict::Reachable {
                control_success: false
            }
        ));
        let verdict = classify_probe_response(200, &HashMap::new(), "ok");
        assert!(matches!(
            verdict,
            ProbeVerdict::Reachable {
                control_success: true
            }
        ));
        let verdict = classify_probe_response(429, &HashMap::new(), "");
        assert!(
            matches!(verdict, ProbeVerdict::Record { ref reason, .. } if reason == "rate limited")
        );
        assert!(!verdict.needs_witnesses());
        let verdict = classify_probe_response(503, &HashMap::new(), "cf-error-details");
        assert!(
            matches!(verdict, ProbeVerdict::Record { ref reason, .. } if reason == "edge error")
        );
    }

    #[test]
    fn decision_log_ring_and_dedup() {
        let mut log = DecisionLog::default();
        let decision = |kind: &str, closed: usize| SmartDecision {
            time: "t".into(),
            kind: kind.into(),
            target: "x".into(),
            from: Some("a".into()),
            to: Some("b".into()),
            closed,
            detail: None,
        };
        log.push(decision("moved", 0));
        log.push(decision("moved", 0));
        assert_eq!(log.recent().len(), 1);
        log.push(decision("moved", 2));
        assert_eq!(log.recent().len(), 2);
        for i in 0..200 {
            let mut d = decision("degraded", 1);
            d.target = format!("t{i}");
            log.push(d);
        }
        assert_eq!(log.recent().len(), 128);
        assert_eq!(log.recent()[0].target, "t199");
    }

    #[test]
    fn candidates_fall_back_to_delay_order() {
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(200);
        b.set_delay(50);
        let group = SmartGroup::new("smart-test-delay", vec![a, b], SmartOptions::default());
        let metadata = Metadata {
            host: "www.example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let pick = group.unwrap_proxy(&metadata, false).unwrap();
        assert_eq!(pick.name(), "b");
    }

    #[test]
    fn candidates_prefer_stored_weight() {
        // Seed the store: node a has a strong weight for this bucket,
        // node b is faster by delay. Weight ranking must win.
        let bucket = "*.example.com";
        {
            let mut store = global_store().lock();
            store_ensure_loaded(&mut store);
            store.records.insert(
                record_key("smart-test-weight", bucket, "a"),
                StatRecord {
                    success: 20,
                    weight_tcp: 1.2,
                    last_used: now_secs(),
                    ..Default::default()
                },
            );
        }
        let a = MockProxy::new("a");
        let b = MockProxy::new("b");
        a.set_delay(300);
        b.set_delay(30);
        let group = SmartGroup::new("smart-test-weight", vec![a, b], SmartOptions::default());
        let metadata = Metadata {
            host: "www.example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let pick = group.unwrap_proxy(&metadata, false).unwrap();
        assert_eq!(pick.name(), "a");
        // Clean up the seeded record.
        global_store()
            .lock()
            .records
            .remove(&record_key("smart-test-weight", bucket, "a"));
    }

    #[test]
    fn pin_epoch_late_dial_does_not_steal() {
        let state = SmartState::new("smart-test-epoch", SmartOptions::default());
        let plan = CandidatePlan {
            ordered: Vec::new(),
            pinned: false,
            keep_pin: false,
            chosen_epoch: PIN_EPOCH.load(Ordering::SeqCst),
            bucket: "*.example.com".into(),
            site: "*.example.com".into(),
        };
        state.adopt_winner(&plan, "a", Network::Tcp, None);
        // A dial that chose before "a" was pinned now finishes with
        // "b": it must not move the pin.
        state.adopt_winner(&plan, "b", Network::Tcp, None);
        let inner = state.inner.lock();
        let pin = inner.pins.get("*.example.com").unwrap();
        assert_eq!(pin.nodes, vec!["a".to_string()]);
    }

    #[test]
    fn sample_rate_normalization() {
        assert_eq!(
            SmartOptions {
                sample_rate: 0.0,
                ..Default::default()
            }
            .normalized()
            .sample_rate,
            1.0
        );
        assert_eq!(
            SmartOptions {
                sample_rate: 0.5,
                ..Default::default()
            }
            .normalized()
            .sample_rate,
            0.5
        );
    }
}
