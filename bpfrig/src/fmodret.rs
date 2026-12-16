// Copyright (c) 2026 Mikko Tanner. All rights reserved.

/*! `fmod_ret` (`BPF_MODIFY_RETURN`): a program that runs before a kernel
    function and can replace its return value.

    The program runs on the function's BPF trampoline, after the fentry
    programs. A non-zero return skips the function and becomes its return
    value; zero lets the function run. The kernel accepts the attach only
    on a function that is on the error-injection list or whose name starts
    with `security_` (`check_attach_modify_return()` in the verifier, since
    5.7). The second half is what makes it a deny hook that needs no
    reboot: `security_socket_create()` and the like are real functions on
    every kernel, whether or not the `bpf` LSM is in the active list, and
    every caller of the hook goes through them.

    aya 0.14 has no program type for it, so this module loads the program
    itself. It parses the object a second time with aya-obj, relocates it
    against the maps aya already created for the same object (so the
    program shares the tool's maps and its loader-patched globals), and
    drives `BPF_PROG_LOAD`, `BPF_RAW_TRACEPOINT_OPEN` and `BPF_OBJ_PIN`
    directly. No BTF goes with the program, so `bpftool prog dump` shows it
    without source lines.

    On the BPF side the program is declared as an fentry, which is the
    section aya-obj can parse, and returns the verdict:

    ```ignore
    #[unsafe(no_mangle)]
    #[unsafe(link_section = "fentry/security_socket_create")]
    pub fn deny_create(ctx: *mut c_void) -> i32 { ... }
    ```

    aya-ebpf's `#[fentry]` macro will not do: it discards the function's
    return value and returns 0. The arguments are read the fentry way, with
    `FEntryContext::new(ctx).arg(n)`. The tool must not load the program
    through aya's `FEntry` as well.

    Needs BTF and BPF trampolines (x86-64: `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`).
*/

use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use aya::maps::Map;
use aya::{Btf, Ebpf};
use aya_obj::Object;
use aya_obj::btf::BtfKind;
use aya_obj::generated::{bpf_attach_type, bpf_cmd, bpf_insn, bpf_prog_type};
use libc::c_long;

use crate::Attached;
use crate::host::KernelConfig;
use crate::pins::PinTxn;
use crate::probes::{KALLSYMS, ksyms};
use crate::sys::{bpf, bpf_fd};

/// The function-name prefix the verifier accepts without error injection.
pub const SECURITY_PREFIX: &str = "security_";
/// What x86-64 needs for a BPF trampoline on a kernel function.
pub const TRAMPOLINE_CONFIG: &str = "CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS";

/// `BPF_OBJ_NAME_LEN`: a program name with its NUL.
const PROG_NAME_LEN: usize = 16;
/// Verifier log buffer, used only to explain a rejected load.
const LOG_SIZE: usize = 1 << 20;
/// Log level 1: the verifier's own messages, without the per-insn state.
const LOG_LEVEL: u32 = 1;

/// The fmod_ret program a tool attaches, its target function, and its pin.
#[derive(Clone, Copy, Debug)]
pub struct FmodRetTarget {
    pub prog: &'static str,
    pub func: &'static str,
    pub pin: &'static str,
}

/** `union bpf_attr` as `BPF_PROG_LOAD` reads it, up to the attach target.
    The kernel takes a shorter attr than its own as zero-filled.
*/
#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; PROG_NAME_LEN],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
    attach_btf_obj_fd: u32,
    _pad: u32,
}

/// `union bpf_attr` as `BPF_RAW_TRACEPOINT_OPEN` reads it.
#[repr(C)]
#[derive(Default)]
struct RawTpAttr {
    name: u64,
    prog_fd: u32,
    _pad: u32,
}

/// `union bpf_attr` as `BPF_OBJ_PIN` reads it.
#[repr(C)]
struct ObjPinAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

/** Whether `func` can take an fmod_ret program on this kernel, as far as
    can be told without privileges: the function exists as a symbol (so it
    was not inlined away), and vmlinux BTF describes it. Returns its BTF
    id. Whether the kernel allows modifying its return is decided at load;
    a name outside `security_*` needs the error-injection list, which only
    root can read.
*/
pub fn check_target(func: &str) -> Result<u32> {
    if !ksyms()?.contains(func) {
        bail!("{func} is not in {KALLSYMS}: inlined or absent on this kernel");
    }
    let btf = Btf::from_sys_fs().context("reading kernel BTF")?;
    btf.id_by_type_name_kind(func, BtfKind::Func)
        .with_context(|| format!("{func} has no FUNC entry in vmlinux BTF"))
}

/** False when the running kernel's config is readable and lacks the BPF
    trampoline support fmod_ret needs. An unreadable config answers true:
    the load itself is the real test.
*/
pub fn trampolines_configured() -> bool {
    match KernelConfig::running() {
        Ok(config) => config.enabled(TRAMPOLINE_CONFIG),
        Err(_) => true,
    }
}

/** Load `target.prog` from `object` as an fmod_ret program on
    `target.func`, attach it, and pin the link.

    `object` is the same bytes `ebpf` was loaded from, and `ebpf` must
    still hold its maps: the program is relocated against their fds. The
    pinned link then keeps the program, and through it the maps, alive.
*/
pub fn attach_fmod_ret(
    object: &[u8],
    ebpf: &Ebpf,
    target: &FmodRetTarget,
    pins: &PinTxn,
) -> Result<Attached> {
    let btf_id = check_target(target.func)?;
    let (insns, license) = relocated(object, ebpf, target.prog)?;
    let prog = load(target, &insns, &license, btf_id)?;

    let mut attr = RawTpAttr { prog_fd: prog.as_raw_fd() as u32, ..Default::default() };
    let link = bpf_fd(bpf_cmd::BPF_RAW_TRACEPOINT_OPEN as c_long, &mut attr)
        .with_context(|| format!("attaching fmod_ret/{}", target.func))?;
    pins.pin_with(target.pin, |path| pin_fd(&link, path))?;
    Ok(Attached::FmodRet { prog: target.prog, func: target.func })
}

/** Whether `prog` is in `object` and relocates, without loading anything:
    the map fds are placeholders. Returns the instruction count. For a
    tool's unit tests, which run unprivileged.
*/
pub fn check_program(object: &[u8], prog: &str) -> Result<usize> {
    let obj = Object::parse(object).context("parsing the eBPF object")?;
    let fds: Vec<(&str, RawFd)> = obj.maps.keys().map(|name| (name.as_str(), 0)).collect();
    let (insns, _) = relocated_with(object, &fds, prog)?;
    Ok(insns.len())
}

/** The instructions of `prog`, relocated against the maps `ebpf` holds,
    plus the object's license string. Maps are matched by name: both sides
    parsed the same object, so the names agree, data sections (`.rodata`,
    `.bss`) included.
*/
fn relocated(object: &[u8], ebpf: &Ebpf, prog: &str) -> Result<(Vec<bpf_insn>, CString)> {
    let fds: Vec<(&str, RawFd)> = ebpf.maps().map(|(name, map)| (name, map_data_fd(map))).collect();
    relocated_with(object, &fds, prog)
}

/** The instructions of `prog` with its map references pointing at `fds`
    and its calls into other functions linked in. The same steps, in the
    same order, as aya's own load.
*/
fn relocated_with(
    object: &[u8],
    fds: &[(&str, RawFd)],
    prog: &str,
) -> Result<(Vec<bpf_insn>, CString)> {
    let mut obj = Object::parse(object).context("parsing the eBPF object")?;
    let obj_maps = obj.maps.clone();
    let maps = fds
        .iter()
        .filter_map(|(name, fd)| obj_maps.get(*name).map(|map| (*name, *fd, map)));
    let text_sections: HashSet<usize> = obj.functions.keys().map(|(section, _)| *section).collect();
    obj.relocate_maps(maps, &text_sections)
        .with_context(|| format!("relocating the maps of {prog}"))?;
    obj.relocate_calls(&text_sections)
        .with_context(|| format!("linking the calls of {prog}"))?;

    let program = obj
        .programs
        .get(prog)
        .with_context(|| format!("{prog} not found in the object"))?;
    let function = obj
        .functions
        .get(&program.function_key())
        .ok_or_else(|| anyhow!("{prog} has no function body in the object"))?;
    Ok((function.instructions.clone(), obj.license.clone()))
}

/// `BPF_PROG_LOAD` as a tracing program with the fmod_ret attach type.
fn load(target: &FmodRetTarget, insns: &[bpf_insn], license: &CString, btf_id: u32) -> Result<OwnedFd> {
    let mut attr = ProgLoadAttr {
        prog_type: bpf_prog_type::BPF_PROG_TYPE_TRACING as u32,
        expected_attach_type: bpf_attach_type::BPF_MODIFY_RETURN as u32,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        prog_name: prog_name(target.prog),
        attach_btf_id: btf_id,
        ..Default::default()
    };
    let cmd = bpf_cmd::BPF_PROG_LOAD as c_long;
    match bpf_fd(cmd, &mut attr) {
        Ok(fd) => Ok(fd),
        /* Whatever the errno, the verifier's text is the only place that
           says why: a function that is neither `security_*` nor
           error-injectable is a bare EINVAL. */
        Err(_) => load_logged(cmd, attr, target),
    }
}

/// The load again, with the verifier log captured for the error message.
fn load_logged(cmd: c_long, mut attr: ProgLoadAttr, target: &FmodRetTarget) -> Result<OwnedFd> {
    let mut log = vec![0u8; LOG_SIZE];
    attr.log_level = LOG_LEVEL;
    attr.log_size = log.len() as u32;
    attr.log_buf = log.as_mut_ptr() as u64;
    bpf_fd(cmd, &mut attr).map_err(|err| {
        let end = log.iter().position(|b| *b == 0).unwrap_or(log.len());
        let text = String::from_utf8_lossy(&log[..end]);
        anyhow!(
            "the kernel rejected {} as fmod_ret/{}: {err}\n{}",
            target.prog,
            target.func,
            text.trim_end()
        )
    })
}

/// Pin a link fd at a bpffs path.
fn pin_fd(fd: &OwnedFd, path: &Path) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL in the pin path"))?;
    let mut attr =
        ObjPinAttr { pathname: c_path.as_ptr() as u64, bpf_fd: fd.as_raw_fd() as u32, file_flags: 0 };
    bpf(bpf_cmd::BPF_OBJ_PIN as c_long, &mut attr)
}

/// A program name as the kernel stores it: 15 bytes at most, NUL-padded.
fn prog_name(name: &str) -> [u8; PROG_NAME_LEN] {
    let mut out = [0u8; PROG_NAME_LEN];
    let len = name.len().min(PROG_NAME_LEN - 1);
    out[..len].copy_from_slice(&name.as_bytes()[..len]);
    out
}

/// The fd of any aya map. `Map` has no accessor that covers every variant.
fn map_data_fd(map: &Map) -> RawFd {
    let (Map::Array(data)
    | Map::ArrayOfMaps(data)
    | Map::BloomFilter(data)
    | Map::CgroupArray(data)
    | Map::CgroupStorage(data)
    | Map::CgrpStorage(data)
    | Map::CpuMap(data)
    | Map::DevMap(data)
    | Map::DevMapHash(data)
    | Map::HashMap(data)
    | Map::HashOfMaps(data)
    | Map::InodeStorage(data)
    | Map::LpmTrie(data)
    | Map::LruHashMap(data)
    | Map::PerCpuArray(data)
    | Map::PerCpuCgroupStorage(data)
    | Map::PerCpuHashMap(data)
    | Map::PerCpuLruHashMap(data)
    | Map::PerfEventArray(data)
    | Map::ProgramArray(data)
    | Map::Queue(data)
    | Map::ReusePortSockArray(data)
    | Map::RingBuf(data)
    | Map::SockHash(data)
    | Map::SockMap(data)
    | Map::SkStorage(data)
    | Map::Stack(data)
    | Map::StackTraceMap(data)
    | Map::Unsupported(data)
    | Map::XskMap(data)) = map;
    data.fd().as_fd().as_raw_fd()
}

/* ===== tests ===== */

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    use super::*;

    /// The attr layouts are the UAPI's (include/uapi/linux/bpf.h).
    #[test]
    fn attr_layouts_match_the_uapi() {
        assert_eq!(offset_of!(ProgLoadAttr, insns), 8);
        assert_eq!(offset_of!(ProgLoadAttr, log_buf), 32);
        assert_eq!(offset_of!(ProgLoadAttr, prog_name), 48);
        assert_eq!(offset_of!(ProgLoadAttr, expected_attach_type), 68);
        assert_eq!(offset_of!(ProgLoadAttr, func_info), 80);
        assert_eq!(offset_of!(ProgLoadAttr, line_info), 96);
        assert_eq!(offset_of!(ProgLoadAttr, attach_btf_id), 108);
        assert_eq!(offset_of!(ProgLoadAttr, attach_btf_obj_fd), 112);
        assert_eq!(size_of::<ProgLoadAttr>(), 120);
        assert_eq!(offset_of!(RawTpAttr, prog_fd), 8);
        assert_eq!(offset_of!(ObjPinAttr, bpf_fd), 8);
    }

    #[test]
    fn program_names_are_cut_to_fit_with_a_nul() {
        assert_eq!(&prog_name("deny")[..5], b"deny\0");
        let long = prog_name("a_program_name_longer_than_the_kernel_keeps");
        assert_eq!(&long[..15], b"a_program_name_");
        assert_eq!(long[15], 0);
    }

    /// An LSM hook's entry function is a real symbol with BTF everywhere
    /// the security framework is built.
    #[test]
    fn a_security_function_is_a_valid_target() {
        if !Path::new(crate::btf::VMLINUX_BTF).exists() {
            return;
        }
        assert!(check_target("security_socket_create").unwrap() > 0);
        assert!(check_target("no_such_function_anywhere").is_err());
    }
}
