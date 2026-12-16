// Copyright (c) 2026 Mikko Tanner. All rights reserved.

//! The `bpf(2)` syscall, for the commands aya does not expose.

use std::io;
use std::mem::size_of;
use std::os::fd::{FromRawFd, OwnedFd};

use libc::{c_long, c_uint, c_void};

/// One `bpf(2)` command over its member of `union bpf_attr`.
pub(crate) fn bpf<A>(cmd: c_long, attr: &mut A) -> io::Result<()> {
    raw(cmd, attr).map(drop)
}

/// One `bpf(2)` command that returns a new file descriptor.
pub(crate) fn bpf_fd<A>(cmd: c_long, attr: &mut A) -> io::Result<OwnedFd> {
    let fd = raw(cmd, attr)?;
    /* Safety: a fresh fd the kernel just returned, owned by nothing else. */
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn raw<A>(cmd: c_long, attr: &mut A) -> io::Result<c_long> {
    /* Safety: attr, and every buffer it points into, outlive the call.
       Callers pass a fully initialised attribute struct for `cmd`. */
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            (attr as *mut A).cast::<c_void>(),
            size_of::<A>() as c_uint,
        )
    };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc) }
}
