//! Minimal BPF object loader over the raw `bpf()` syscall.
//!
//! Why not aya/libbpf-rs: the objects we load are our own C programs
//! (`ebpf-bpf/`) using legacy `SEC("maps")` map definitions, so a small
//! ELF64-relocatable parser + syscall wrapper covers everything needed
//! (map create, program load with map-fd relocation, tcx/cgroup link
//! attach, map update/lookup/delete) without a new dependency tree or
//! BTF requirement — the same compatibility posture the spec asks for
//! (old kernels, no CO-RE). Attach is link-fd based: closing the fd
//! detaches, so a killed process leaves no persistent program behind
//! (risk R1); nothing is pinned.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const BPF_MAP_CREATE: i32 = 0;
const BPF_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_MAP_UPDATE_ELEM: i32 = 2;
const BPF_MAP_DELETE_ELEM: i32 = 3;
const BPF_PROG_LOAD: i32 = 5;
const BPF_LINK_CREATE: i32 = 29;

pub const PROG_TYPE_SCHED_CLS: u32 = 3;
pub const PROG_TYPE_CGROUP_SOCK: u32 = 7;
pub const PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

pub const ATTACH_CGROUP_INET4_CONNECT: u32 = 10;
pub const ATTACH_CGROUP_INET6_CONNECT: u32 = 11;
pub const ATTACH_CGROUP_UDP4_SENDMSG: u32 = 14;
pub const ATTACH_CGROUP_UDP6_SENDMSG: u32 = 15;
pub const ATTACH_CGROUP_UDP4_RECVMSG: u32 = 19;
pub const ATTACH_CGROUP_UDP6_RECVMSG: u32 = 20;
pub const ATTACH_CGROUP_INET_SOCK_RELEASE: u32 = 34;
pub const ATTACH_TCX_INGRESS: u32 = 46;
pub const ATTACH_TCX_EGRESS: u32 = 47;

const MAP_TYPE_LPM_TRIE: u32 = 11;
const BPF_F_NO_PREALLOC: u32 = 1;

fn bpf(cmd: i32, attr: &mut [u8]) -> io::Result<i64> {
    // SAFETY: attr is a zeroed union buffer sized for the command; the
    // kernel reads/writes within it.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr.as_mut_ptr(),
            attr.len() as libc::c_uint,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn put_u32(attr: &mut [u8], off: usize, v: u32) {
    attr[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}
fn put_u64(attr: &mut [u8], off: usize, v: u64) {
    attr[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

/// A created BPF map.
pub struct BpfMap {
    fd: OwnedFd,
    pub name: String,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

impl BpfMap {
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn update(&self, key: &[u8], value: &[u8]) -> io::Result<()> {
        debug_assert_eq!(key.len(), self.key_size as usize);
        debug_assert_eq!(value.len(), self.value_size as usize);
        let mut attr = [0u8; 64];
        put_u32(&mut attr, 0, self.fd() as u32);
        put_u64(&mut attr, 8, key.as_ptr() as u64);
        put_u64(&mut attr, 16, value.as_ptr() as u64);
        put_u64(&mut attr, 24, 0); // BPF_ANY
        bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ())
    }

    pub fn lookup(&self, key: &[u8], value_len: usize) -> io::Result<Vec<u8>> {
        let mut value = vec![0u8; value_len];
        let mut attr = [0u8; 64];
        put_u32(&mut attr, 0, self.fd() as u32);
        put_u64(&mut attr, 8, key.as_ptr() as u64);
        put_u64(&mut attr, 16, value.as_mut_ptr() as u64);
        bpf(BPF_MAP_LOOKUP_ELEM, &mut attr)?;
        Ok(value)
    }

    pub fn delete(&self, key: &[u8]) -> io::Result<()> {
        let mut attr = [0u8; 64];
        put_u32(&mut attr, 0, self.fd() as u32);
        put_u64(&mut attr, 8, key.as_ptr() as u64);
        bpf(BPF_MAP_DELETE_ELEM, &mut attr).map(|_| ())
    }

    /// Sum a PERCPU_ARRAY u64 counter across CPUs.
    pub fn percpu_u64_sum(&self, index: u32) -> u64 {
        let cpus = num_cpus();
        let slot = (self.value_size as usize).max(8).next_multiple_of(8);
        let Ok(raw) = self.lookup(&index.to_ne_bytes(), slot * cpus) else {
            return 0;
        };
        raw.chunks_exact(slot)
            .map(|c| u64::from_ne_bytes(c[..8].try_into().unwrap()))
            .sum()
    }
}

pub fn num_cpus() -> usize {
    // SAFETY: sysconf with a valid name.
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 { n as usize } else { 1 }
}

/// A loaded BPF program.
pub struct BpfProg {
    fd: OwnedFd,
    pub name: String,
    pub section: String,
}

impl BpfProg {
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// An attach link; dropping it detaches.
pub struct BpfLink {
    fd: OwnedFd,
    pub description: String,
}

impl BpfLink {
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// One loaded object: maps by name, programs by name.
pub struct BpfObject {
    pub maps: HashMap<String, BpfMap>,
    pub progs: HashMap<String, BpfProg>,
}

impl BpfObject {
    pub fn map(&self, name: &str) -> io::Result<&BpfMap> {
        self.maps.get(name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("bpf map {name} missing"))
        })
    }
    pub fn prog(&self, name: &str) -> io::Result<&BpfProg> {
        self.progs.get(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("bpf program {name} missing"),
            )
        })
    }
}

// ---- ELF64 relocatable parsing ----

struct Section {
    name: String,
    sh_type: u32,
    offset: usize,
    size: usize,
    link: u32,
    info: u32,
    entsize: usize,
}

struct Symbol {
    name: String,
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

fn rd_u16(b: &[u8], off: usize) -> io::Result<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| bad_elf("truncated"))
}
fn rd_u32(b: &[u8], off: usize) -> io::Result<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| bad_elf("truncated"))
}
fn rd_u64(b: &[u8], off: usize) -> io::Result<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| bad_elf("truncated"))
}
fn bad_elf(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("bpf object: {why}"))
}
fn cstr(tab: &[u8], off: usize) -> String {
    let end = tab[off.min(tab.len())..]
        .iter()
        .position(|&c| c == 0)
        .map(|p| off + p)
        .unwrap_or(tab.len());
    String::from_utf8_lossy(&tab[off.min(tab.len())..end]).into_owned()
}

/// Program type + expected attach type for a section name, following the
/// SEC() conventions our C programs use.
fn prog_kind(section: &str) -> Option<(u32, u32)> {
    Some(match section {
        "tc" => (PROG_TYPE_SCHED_CLS, 0),
        "cgroup/connect4" => (PROG_TYPE_CGROUP_SOCK_ADDR, ATTACH_CGROUP_INET4_CONNECT),
        "cgroup/connect6" => (PROG_TYPE_CGROUP_SOCK_ADDR, ATTACH_CGROUP_INET6_CONNECT),
        "cgroup/sendmsg4" => (PROG_TYPE_CGROUP_SOCK_ADDR, ATTACH_CGROUP_UDP4_SENDMSG),
        "cgroup/sendmsg6" => (PROG_TYPE_CGROUP_SOCK_ADDR, ATTACH_CGROUP_UDP6_SENDMSG),
        "cgroup/recvmsg4" => (PROG_TYPE_CGROUP_SOCK_ADDR, ATTACH_CGROUP_UDP4_RECVMSG),
        "cgroup/recvmsg6" => (PROG_TYPE_CGROUP_SOCK_ADDR, ATTACH_CGROUP_UDP6_RECVMSG),
        "cgroup/sock_release" => (PROG_TYPE_CGROUP_SOCK, ATTACH_CGROUP_INET_SOCK_RELEASE),
        _ => return None,
    })
}

/// Load an embedded BPF object: create its maps (legacy `maps` section),
/// relocate map references, load programs. `map_overrides` lets the
/// caller resize state maps (state-capacity) by name.
pub fn load_object(bytes: &[u8], map_overrides: &HashMap<String, u32>) -> io::Result<BpfObject> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[4] != 2 {
        return Err(bad_elf("not ELF64"));
    }
    let little = bytes[5] == 1;
    if !little {
        return Err(bad_elf(
            "big-endian (bpfeb) object on little-endian loader; build bpfel",
        ));
    }
    let shoff = rd_u64(bytes, 0x28)? as usize; // e_shoff (e_phoff is 0x20)
    let shentsize = rd_u16(bytes, 0x3a)? as usize;
    let shnum = rd_u16(bytes, 0x3c)? as usize;
    let shstrndx = rd_u16(bytes, 0x3e)? as usize;

    let mut raw_sections = Vec::new();
    for i in 0..shnum {
        let o = shoff + i * shentsize;
        raw_sections.push((
            rd_u32(bytes, o)?,               // name offset
            rd_u32(bytes, o + 4)?,           // type
            rd_u64(bytes, o + 24)? as usize, // offset
            rd_u64(bytes, o + 32)? as usize, // size
            rd_u32(bytes, o + 40)?,          // link
            rd_u32(bytes, o + 44)?,          // info
            rd_u64(bytes, o + 56)? as usize, // entsize
        ));
    }
    let shstr = raw_sections
        .get(shstrndx)
        .map(|s| &bytes[s.2..s.2 + s.3])
        .unwrap_or(&[]);
    let sections: Vec<Section> = raw_sections
        .iter()
        .map(|s| Section {
            name: cstr(shstr, s.0 as usize),
            sh_type: s.1,
            offset: s.2,
            size: s.3,
            link: s.4,
            info: s.5,
            entsize: s.6,
        })
        .collect();

    // Symbols from .symtab (type 2).
    let mut symbols: Vec<Symbol> = Vec::new();
    for sec in &sections {
        if sec.sh_type != 2 {
            continue;
        }
        let strtab = sections
            .get(sec.link as usize)
            .map(|s| &bytes[s.offset..s.offset + s.size])
            .unwrap_or(&[]);
        let count = if sec.entsize > 0 {
            sec.size / sec.entsize
        } else {
            0
        };
        for i in 0..count {
            let o = sec.offset + i * sec.entsize;
            symbols.push(Symbol {
                name: cstr(strtab, rd_u32(bytes, o)? as usize),
                info: *bytes.get(o + 4).unwrap_or(&0),
                shndx: rd_u16(bytes, o + 6)?,
                value: rd_u64(bytes, o + 8)?,
                size: rd_u64(bytes, o + 16)?,
            });
        }
    }

    // Create maps from the legacy "maps" section: each defined symbol is
    // a struct bpf_map_def {type,key_size,value_size,max_entries,flags}.
    let mut maps: HashMap<String, BpfMap> = HashMap::new();
    let mut map_by_symbol: HashMap<usize, String> = HashMap::new();
    for (idx, sym) in symbols.iter().enumerate() {
        let Some(sec) = sections.get(sym.shndx as usize) else {
            continue;
        };
        if sec.name != "maps" || sym.name.is_empty() {
            continue;
        }
        let o = sec.offset + sym.value as usize;
        let map_type = rd_u32(bytes, o)?;
        let key_size = rd_u32(bytes, o + 4)?;
        let value_size = rd_u32(bytes, o + 8)?;
        let mut max_entries = rd_u32(bytes, o + 12)?;
        let mut map_flags = rd_u32(bytes, o + 16)?;
        if let Some(cap) = map_overrides.get(&sym.name) {
            max_entries = *cap;
        }
        if map_type == MAP_TYPE_LPM_TRIE {
            map_flags |= BPF_F_NO_PREALLOC;
        }
        let fd = create_map(
            &sym.name,
            map_type,
            key_size,
            value_size,
            max_entries,
            map_flags,
        )?;
        map_by_symbol.insert(idx, sym.name.clone());
        maps.insert(
            sym.name.clone(),
            BpfMap {
                fd,
                name: sym.name.clone(),
                map_type,
                key_size,
                value_size,
                max_entries,
            },
        );
    }

    // License string.
    let license = sections
        .iter()
        .find(|s| s.name == "license")
        .map(|s| cstr(&bytes[s.offset..s.offset + s.size], 0))
        .unwrap_or_else(|| "GPL".into());

    // Relocations grouped by target section index (.rel<sec>, type 9).
    let mut relocs: HashMap<usize, Vec<(u64, u32, u32)>> = HashMap::new(); // (offset, sym, type)
    for sec in &sections {
        if sec.sh_type != 9 {
            continue;
        }
        let count = if sec.entsize > 0 {
            sec.size / sec.entsize
        } else {
            0
        };
        for i in 0..count {
            let o = sec.offset + i * sec.entsize;
            let r_offset = rd_u64(bytes, o)?;
            let r_info = rd_u64(bytes, o + 8)?;
            relocs.entry(sec.info as usize).or_default().push((
                r_offset,
                (r_info >> 32) as u32,
                r_info as u32,
            ));
        }
    }

    // Load programs: defined FUNC symbols in known program sections.
    let mut progs: HashMap<String, BpfProg> = HashMap::new();
    for sym in &symbols {
        if sym.info & 0xf != 2 || sym.name.is_empty() {
            continue; // not STT_FUNC
        }
        let Some(sec) = sections.get(sym.shndx as usize) else {
            continue;
        };
        let Some((prog_type, expected_attach)) = prog_kind(&sec.name) else {
            continue;
        };
        let start = sec.offset + sym.value as usize;
        let mut insns = bytes[start..start + sym.size as usize].to_vec();
        // Apply map relocations that fall inside this function.
        if let Some(list) = relocs.get(&(sym.shndx as usize)) {
            for (r_offset, r_sym, r_type) in list {
                if *r_offset < sym.value || *r_offset >= sym.value + sym.size {
                    continue;
                }
                // R_BPF_64_64 = 1: ldimm64 map reference.
                if *r_type != 1 {
                    return Err(bad_elf(&format!("unsupported relocation type {r_type}")));
                }
                let map_name = map_by_symbol.get(&(*r_sym as usize)).ok_or_else(|| {
                    bad_elf("relocation against non-map symbol (subprogram calls unsupported)")
                })?;
                let map_fd = maps[map_name].fd();
                let at = (*r_offset - sym.value) as usize;
                // insn: opcode(1) regs(1) off(2) imm(4); src_reg = 1
                // (BPF_PSEUDO_MAP_FD), imm = map fd.
                insns[at + 1] = (insns[at + 1] & 0x0f) | (1 << 4);
                insns[at + 4..at + 8].copy_from_slice(&map_fd.to_ne_bytes());
            }
        }
        let fd = load_prog(&sym.name, prog_type, expected_attach, &insns, &license)?;
        progs.insert(
            sym.name.clone(),
            BpfProg {
                fd,
                name: sym.name.clone(),
                section: sec.name.clone(),
            },
        );
    }
    if progs.is_empty() {
        return Err(bad_elf("no programs found"));
    }
    Ok(BpfObject { maps, progs })
}

fn create_map(
    name: &str,
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
) -> io::Result<OwnedFd> {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, map_type);
    put_u32(&mut attr, 4, key_size);
    put_u32(&mut attr, 8, value_size);
    put_u32(&mut attr, 12, max_entries);
    put_u32(&mut attr, 16, map_flags);
    let cname = CString::new(name).unwrap_or_default();
    let name_bytes = cname.as_bytes_with_nul();
    let n = name_bytes.len().min(16);
    attr[28..28 + n].copy_from_slice(&name_bytes[..n]);
    let fd = bpf(BPF_MAP_CREATE, &mut attr)
        .map_err(|e| io::Error::new(e.kind(), format!("create bpf map {name}: {e}")))?;
    // SAFETY: fd is a fresh kernel fd owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn load_prog(
    name: &str,
    prog_type: u32,
    expected_attach: u32,
    insns: &[u8],
    license: &str,
) -> io::Result<OwnedFd> {
    let mut log = vec![0u8; 64 * 1024];
    let license_c = CString::new(license).unwrap_or_default();
    let mut attr = [0u8; 256];
    put_u32(&mut attr, 0, prog_type);
    put_u32(&mut attr, 4, (insns.len() / 8) as u32);
    put_u64(&mut attr, 8, insns.as_ptr() as u64);
    put_u64(&mut attr, 16, license_c.as_ptr() as u64);
    put_u32(&mut attr, 24, 1); // log_level
    put_u32(&mut attr, 28, log.len() as u32);
    put_u64(&mut attr, 32, log.as_mut_ptr() as u64);
    // prog_name at offset 72 (16 bytes), prog_ifindex 88, expected_attach_type 92
    let cname = CString::new(name).unwrap_or_default();
    let nb = cname.as_bytes_with_nul();
    let n = nb.len().min(16);
    attr[72..72 + n].copy_from_slice(&nb[..n]);
    put_u32(&mut attr, 92, expected_attach);
    match bpf(BPF_PROG_LOAD, &mut attr) {
        Ok(fd) => Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }),
        Err(e) => {
            let end = log.iter().position(|&c| c == 0).unwrap_or(log.len());
            let verifier = String::from_utf8_lossy(&log[..end]);
            let tail: String = verifier
                .lines()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            Err(io::Error::new(
                e.kind(),
                format!("load bpf program {name}: {e}\nverifier log (tail):\n{tail}"),
            ))
        }
    }
}

/// Attach a TC program via tcx link (kernel >= 6.6). `priority` maps to
/// tcx ordering: smaller runs first; expressed via relative attach when
/// a peer link is given, else plain attach (append order).
pub fn attach_tcx(
    prog: &BpfProg,
    ifindex: u32,
    ingress: bool,
    description: String,
) -> io::Result<BpfLink> {
    let mut attr = [0u8; 64];
    put_u32(&mut attr, 0, prog.fd() as u32);
    put_u32(&mut attr, 4, ifindex);
    put_u32(
        &mut attr,
        8,
        if ingress {
            ATTACH_TCX_INGRESS
        } else {
            ATTACH_TCX_EGRESS
        },
    );
    let fd = bpf(BPF_LINK_CREATE, &mut attr).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "tcx attach {} (kernel may lack tcx/clsact fallback not implemented): {e}",
                prog.name
            ),
        )
    })?;
    Ok(BpfLink {
        fd: unsafe { OwnedFd::from_raw_fd(fd as RawFd) },
        description,
    })
}

/// Attach a cgroup program via link (multi-attach allowed).
pub fn attach_cgroup(
    prog: &BpfProg,
    cgroup_fd: RawFd,
    attach_type: u32,
    description: String,
) -> io::Result<BpfLink> {
    let mut attr = [0u8; 64];
    put_u32(&mut attr, 0, prog.fd() as u32);
    put_u32(&mut attr, 4, cgroup_fd as u32);
    put_u32(&mut attr, 8, attach_type);
    // flags at 12: BPF_F_ALLOW_MULTI = 2 for cgroup attach
    put_u32(&mut attr, 12, 2);
    let fd = bpf(BPF_LINK_CREATE, &mut attr)
        .map_err(|e| io::Error::new(e.kind(), format!("cgroup attach {}: {e}", prog.name)))?;
    Ok(BpfLink {
        fd: unsafe { OwnedFd::from_raw_fd(fd as RawFd) },
        description,
    })
}

/// Socket cookie (SO_COOKIE) for own-socket registration.
pub fn socket_cookie(fd: RawFd) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut len = core::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: getsockopt with correctly sized buffer.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            57, // SO_COOKIE
            (&mut cookie as *mut u64).cast(),
            &mut len,
        )
    };
    if ret != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(cookie)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifier acceptance for all three embedded objects. Needs
    /// CAP_BPF/root; run explicitly:
    /// `cargo test -p meow-listener --features listener-ebpf -- --ignored ebpf_objects_load`
    #[test]
    #[ignore = "requires CAP_BPF/root"]
    fn ebpf_objects_load() {
        for (name, bytes) in [
            (
                "shared",
                &include_bytes!(concat!(env!("OUT_DIR"), "/ebpf/shared.o"))[..],
            ),
            (
                "cgroup",
                &include_bytes!(concat!(env!("OUT_DIR"), "/ebpf/cgroup.o"))[..],
            ),
            (
                "fakeip_icmp",
                &include_bytes!(concat!(env!("OUT_DIR"), "/ebpf/fakeip_icmp.o"))[..],
            ),
        ] {
            let obj = load_object(bytes, &HashMap::new())
                .unwrap_or_else(|e| panic!("{name} object failed to load: {e}"));
            assert!(!obj.progs.is_empty(), "{name}: no programs");
            assert!(!obj.maps.is_empty(), "{name}: no maps");
            eprintln!(
                "{name}: {} programs {:?}, {} maps",
                obj.progs.len(),
                obj.progs.keys().collect::<Vec<_>>(),
                obj.maps.len()
            );
        }
    }
}
