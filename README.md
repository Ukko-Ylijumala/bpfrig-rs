# bpfrig

Shared loading plumbing for [aya](https://aya-rs.dev)-based eBPF tools.
It covers the parts every tool needs: struct offsets from kernel BTF, bpffs
and pin bookkeeping, kprobe tables, `bpf` LSM checks, an `fmod_ret`
loader, pinned maps, batch
map syscalls, XDP and TC helpers, and the `build.rs` that compiles the BPF
crate. Tools keep using aya directly;
bpfrig fills the gaps around it.

| Crate | Side | What it gives a tool |
|---|---|---|
| `bpfrig` | userspace | `btf::Layouts` offsets, `ObjectLoader`, `pins::PinDir` / `PinTxn`, `probes::attach_kprobes`, `lsm::*`, `fmodret::attach_fmod_ret`, `maps::open_pinned` / `map_in_use` / `MapLayout` / `Counters`, `batch::*`, `progs::*`, `host::*`; with the `net` feature, `net::*` (interface facts, XDP mode check, `TcHook`, pinning and swapping an XDP link) |
| `bpfrig-ebpf` | BPF, `no_std` | `read_at` / `deref_at`, `bump`, atomic increments, `prev_verdict`, `consts`, `program!()` |
| `bpfrig-build` | `build.rs` | `build_ebpf("<pkg>")` over aya-build, with rebuild tracking and `SKIP_EBPF_BUILD` |

Requires aya 0.14, aya-ebpf 0.2 and aya-build 0.2. The BPF build needs a
nightly toolchain with `rust-src` and `bpf-linker`, as for any aya
project. `bpfrig-build` needs rustc 1.98 (aya-build 0.2.1's floor).

## Using it

```toml
[dependencies]
bpfrig = { git = "https://github.com/Ukko-Ylijumala/bpfrig-rs", tag = "v0.1.1" }

[build-dependencies]
bpfrig-build = { git = "https://github.com/Ukko-Ylijumala/bpfrig-rs", tag = "v0.1.1" }
```

The tool's BPF crate depends on `bpfrig-ebpf` from the same tag, and on
`aya-ebpf = "0.2"` itself. aya-ebpf's macros name `::aya_ebpf` directly,
so the version has to match the one `bpfrig-ebpf` uses.

`build.rs`:

```rust
fn main() -> anyhow::Result<()> {
    bpfrig_build::build_ebpf("my-tool-ebpf")
}
```

A pin-and-exit load:

```rust
const OFFSETS: &[Offset] = &[Offset::new("OFF_SOCKET_SK", "socket", &["sk"])];
const TRIPWIRE: &[Probe] =
    &[Probe { prog: "my_probe", syms: &["unix_gc"], first_only: true, required: true }];

let pins = PinDir::new("my-tool");
let txn = pins.claim()?; // mounts bpffs, refuses if already loaded
let mut ebpf = ObjectLoader::new(bpfrig::embed!("my_tool_ebpf"))
    .offsets(&Layouts::from_sys_fs()?, OFFSETS)?
    .load()?;
let report = attach_kprobes(&mut ebpf, TRIPWIRE, &txn)?;
pin_maps(&mut ebpf, &[("STATS", "stats")], &txn)?;
// self-test here; returning early drops the transaction and removes its pins
txn.commit();
```

A resident tool that pins maps for its own subcommands holds the
transaction for its whole run instead, and never commits it:

```rust
let pins = PinDir::under(&bpffs, "my-tool");
// clears a dead run's stale pins, refuses while a loaded program uses them
let txn = pins.claim_with(Existing::ReplaceStale)?;
let mut ebpf = ObjectLoader::new(bpfrig::embed!("my_tool_ebpf"))
    .max_entries("FLOWS", flows)
    .load()?;
pin_maps(&mut ebpf, &[("POLICY", "policy")], &txn)?;
// run; the pins go away on any exit, a panic unwind included
```

On the BPF side:

```rust
#[unsafe(no_mangle)]
static OFF_SOCKET_SK: Global<u32> = Global::new(0);

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);

bpfrig_ebpf::program!(); // license section + panic handler
```

### A deny hook without the `bpf` LSM

An LSM program only runs when `bpf` is in the kernel's active LSM list,
which is fixed at boot. An `fmod_ret` program on the hook's `security_*`
function needs neither: it attaches to the function itself and a non-zero
return replaces the function's. aya 0.14 cannot load one, so
`fmodret::attach_fmod_ret` does, from the same object and against the
maps aya created:

```rust
const GUARD: FmodRetTarget = FmodRetTarget {
    prog: "deny_tls_tx",
    func: "security_socket_setsockopt",
    pin: "link_fmod_ret_setsockopt",
};

let object = bpfrig::embed!("my_tool_ebpf");
let mut ebpf = ObjectLoader::new(object).global("DENY_ERRNO", -1i32).load()?;
attach_fmod_ret(object, &ebpf, &GUARD, &txn)?;
```

The BPF side declares it in an fentry section and returns the verdict
(aya-ebpf's `#[fentry]` macro drops the return value, so the section is
spelled out):

```rust
#[unsafe(no_mangle)]
#[unsafe(link_section = "fentry/security_socket_setsockopt")]
pub fn deny_tls_tx(ctx: *mut c_void) -> i32 {
    let ctx = FEntryContext::new(ctx);
    let level: i32 = ctx.arg(1);
    if level != SOL_TLS { return 0; } // 0 runs the kernel function
    DENY_ERRNO.load()
}
```

[doc/design.md](doc/design.md) has the reasoning, the inventory of what
each piece replaces, and the migration plan.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
