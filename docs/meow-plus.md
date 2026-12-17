# meow-plus (fork notes)

This fork of meow-rs adds, on the `meow-plus` branch:

- **eBPF inbound** (`listeners: - type: ebpf`, feature `listener-ebpf`,
  Linux/Android only): shared mode (TC packet rewrite on a downstream
  interface, e.g. OpenWrt `br-lan`) and local mode (cgroup sockaddr
  rewrite), DNS 53 hijack into the built-in resolver, fake-ip ICMP
  reply synthesis, and `GET /ebpf` + `GET /ebpf/summary` diagnostics.
  Clean-room implementation; BPF C sources live in
  `crates/meow-listener/ebpf-bpf/` (see its README for the ABI).
- **smart proxy group** (`type: smart`): weight engine with the
  traditional formula and optional LightGBM text-model inference
  (`uselightgbm`, model downloaded at runtime, `lgbm-url` /
  `lgbm-auto-update` / `lgbm-update-interval` globals), sticky
  pinning, slow-transfer and site-refusal state machines, decisions
  ring, and the `/group/{name}/decisions`, `/group/weights`,
  `/cache/smart/flush*`, `/upgrade/lgbm`, `/overview`,
  `/connections/summary`, `/connections/sources` APIs.

Not included: Tailscale inbound.

## Building

`listener-ebpf` is deliberately not in the `full`/`minimal` bundles;
enable it explicitly for Linux/Android builds:

```sh
# host check
cargo build -p meow-app --features listener-ebpf

# OpenWrt aarch64 (static musl), as in .github/workflows/build.yml
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl \
  --bin meow --features listener-ebpf

# Android arm64 standalone binary (NDK clang as linker/CC)
cargo build --release --locked --target aarch64-linux-android \
  --bin meow --features listener-ebpf
```

The BPF objects are compiled at build time by `clang -target bpf`
(see `crates/meow-listener/build.rs`). If clang is unavailable the
build falls back to checked-in `ebpf-bpf/prebuilt/*.o` objects.
**Note:** those prebuilt `.o` files are binary and are not carried by
snapshot pushes to this fork; a checkout without them must have
`clang` with the `bpf` target on PATH (or set `MEOW_BPF_CLANG`), or
regenerate them per `crates/meow-listener/ebpf-bpf/README.md`.
Without clang and without prebuilt objects the build fails loudly.

## Status

Host-side tests pass (smart weight/group, ebpf config/policy). The
eBPF data plane has not been verified on real hardware yet: TC
attach + HNAT coexistence on MT7986/OpenWrt and cgroup attach under
Android netd/SELinux are the open on-device checks.
