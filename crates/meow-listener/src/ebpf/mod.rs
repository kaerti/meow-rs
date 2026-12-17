//! eBPF transparent inbound (`listeners: type: ebpf`), clean-room
//! reimplementation of the liuran001/mihomo behaviour spec
//! (design/02-ebpf-spec.md), phases 1+2: shared packet_rewrite +
//! local cgroup data planes, DNS hijack, fakeip-icmp, diagnostics.
//!
//! Deferred (explicit errors / TODO, never silent): socket_assign and
//! local-tc data planes, private-netns isolation, multi-instance
//! slots, Android netd takeover, TUN coexistence publishing.
//!
//! Lifecycle (risk R1): attach is link-fd based and nothing is pinned,
//! so process death detaches everything in-kernel. `prepare` is
//! transactional: listeners bind first, maps populate, programs attach
//! last with control.enabled=0, then the policy snapshot flips on;
//! any failure drops links/maps/sockets in reverse order.

pub mod abi;
pub mod policy;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod loader;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod runtime;

use std::sync::Arc;

use meow_common::ebpf_config::EbpfListenerConfig;
use meow_tunnel::Tunnel;

/// Entry point used by meow-app's listener spawn loop.
pub struct EbpfListener;

pub struct PreparedEbpf {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    inner: runtime::Prepared,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    _phantom: std::marker::PhantomData<()>,
}

impl EbpfListener {
    pub fn prepare(
        tunnel: Tunnel,
        name: String,
        cfg: EbpfListenerConfig,
    ) -> anyhow::Result<PreparedEbpf> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            Ok(PreparedEbpf {
                inner: runtime::prepare(tunnel, name, cfg)?,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (tunnel, name, cfg);
            anyhow::bail!("ebpf listener is only supported on Linux/Android")
        }
    }
}

impl PreparedEbpf {
    pub async fn run(self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.inner.run().await;
    }

    /// Shared handle for tests/diagnostics.
    pub fn diag_id(&self) -> u64 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.inner.diag_id()
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            0
        }
    }
}

pub(crate) type SharedTunnel = Arc<meow_tunnel::TunnelInner>;
