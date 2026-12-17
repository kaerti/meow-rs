//! `GET /ebpf` and `GET /ebpf/summary` (design/02-ebpf-spec.md §4).
//!
//! Data comes from the process-wide registry in
//! `meow_common::ebpf_diag`, populated by the eBPF listener. When no
//! eBPF inbound is active (feature off, non-Linux/Android, or simply
//! not configured) both routes answer 404, matching the spec's
//! "route does not exist without eBPF" posture as closely as a static
//! router allows. Summary never scans maps; the detailed route takes
//! the single-flight scan guard and answers 429 when a scan is already
//! in progress.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

#[derive(Serialize)]
struct EbpfResponse {
    inbounds: Vec<meow_common::ebpf_diag::EbpfInboundDiagnostics>,
}

pub async fn get_ebpf_summary() -> Response {
    let inbounds = meow_common::ebpf_diag::snapshot_all();
    if inbounds.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Summary strips detailed resources (spec: no map scan on poll).
    let inbounds = inbounds
        .into_iter()
        .map(|mut d| {
            d.resources.clear();
            d
        })
        .collect();
    Json(EbpfResponse { inbounds }).into_response()
}

pub async fn get_ebpf() -> Response {
    if !meow_common::ebpf_diag::any_registered() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(_guard) = meow_common::ebpf_diag::try_begin_scan() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "eBPF inspection is already in progress",
        )
            .into_response();
    };
    // The listener refreshes resources/counters into the registry on
    // its maintenance tick; the detailed route returns the latest
    // snapshot under the scan guard so concurrent detailed requests
    // serialize per spec.
    let inbounds = meow_common::ebpf_diag::snapshot_all();
    Json(EbpfResponse { inbounds }).into_response()
}
