//! Process-wide registry of active eBPF inbound diagnostics, written by
//! the listener (meow-listener) and read by the control API
//! (`GET /ebpf`, `GET /ebpf/summary`). Lives in meow-common so neither
//! side depends on the other. Shape follows design/02-ebpf-spec.md §4.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde::Serialize;

#[derive(Clone, Debug, Default, Serialize)]
pub struct EbpfMapResource {
    pub name: String,
    pub map_type: u32,
    pub capacity: u32,
    /// Known occupancy; `None` when not scanned (summary) or unreadable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<u64>,
    /// "ok" | "warning" (>=85%) | "degraded" (>=95%) | "configured" |
    /// "unavailable" | "not_applicable"
    pub status: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EbpfMaintenance {
    pub scanned: u64,
    pub known_occupancy: u64,
    pub retired_generations: u64,
    pub deleted: u64,
    pub delete_failures: u64,
    pub usage_known: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EbpfInboundDiagnostics {
    pub id: u64,
    pub name: String,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_data_plane: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_data_plane: Option<String>,
    pub self_bypass: String,
    pub maintenance: Vec<EbpfMaintenance>,
    /// Detailed resources; only populated for `GET /ebpf`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<EbpfMapResource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_error: Option<String>,
    /// Data-plane counters (intercept/bypass/token_fail/...), by name.
    pub counters: Vec<(String, u64)>,
}

/// Live handle the listener updates; API snapshots clone out of it.
#[derive(Debug, Default)]
pub struct EbpfDiagHandle {
    inner: Mutex<EbpfInboundDiagnostics>,
}

impl EbpfDiagHandle {
    pub fn new(diag: EbpfInboundDiagnostics) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(diag),
        })
    }
    pub fn update<F: FnOnce(&mut EbpfInboundDiagnostics)>(&self, f: F) {
        if let Ok(mut g) = self.inner.lock() {
            f(&mut g);
        }
    }
    pub fn snapshot(&self) -> EbpfInboundDiagnostics {
        self.inner.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

fn registry() -> &'static Mutex<Vec<Arc<EbpfDiagHandle>>> {
    static REG: OnceLock<Mutex<Vec<Arc<EbpfDiagHandle>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn register(handle: Arc<EbpfDiagHandle>) {
    if let Ok(mut g) = registry().lock() {
        g.push(handle);
    }
}

pub fn unregister(id: u64) {
    if let Ok(mut g) = registry().lock() {
        g.retain(|h| h.snapshot().id != id);
    }
}

pub fn snapshot_all() -> Vec<EbpfInboundDiagnostics> {
    registry()
        .lock()
        .map(|g| g.iter().map(|h| h.snapshot()).collect())
        .unwrap_or_default()
}

pub fn any_registered() -> bool {
    registry().lock().map(|g| !g.is_empty()).unwrap_or(false)
}

/// Single in-flight detailed scan guard (spec §4: second concurrent
/// detailed request gets 429).
static SCAN_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

pub struct ScanGuard;

pub fn try_begin_scan() -> Option<ScanGuard> {
    SCAN_IN_FLIGHT
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .ok()
        .map(|_| ScanGuard)
}

impl Drop for ScanGuard {
    fn drop(&mut self) {
        SCAN_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}
