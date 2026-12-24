//! `prctl(PR_EXEC_INTERCEPT)`, the interface of the guest kernel patch in `kernel/exec-intercept.patch`.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use crate::InterceptFlags;

const PR_EXEC_INTERCEPT: libc::c_int = 0x4558_4543;
const GET: libc::c_ulong = 0;
const ARM: libc::c_ulong = 1;
const SKIP_NEXT: libc::c_ulong = 2;
const SET_STUB: libc::c_ulong = 3;
const ADD_WRAPPER: libc::c_ulong = 4;
const BEGIN_SESSION: libc::c_ulong = 5;

const ARMED: libc::c_int = 1 << 0;
const SKIPPING: libc::c_int = 1 << 1;
const IN_STUB: libc::c_int = 1 << 2;

fn call(operation: libc::c_ulong, argument: libc::c_ulong) -> io::Result<libc::c_int> {
    let unused: libc::c_ulong = 0;
    // SAFETY: every operation takes integers only, and no memory of this process is involved.
    let result = unsafe { libc::prctl(PR_EXEC_INTERCEPT, operation, argument, unused, unused) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

fn descriptor(fd: BorrowedFd<'_>) -> libc::c_ulong {
    libc::c_ulong::from(fd.as_raw_fd().unsigned_abs())
}

/// Flags of the task `pid`, or of the caller for `None`. Another task needs `CAP_SYS_ADMIN`. The result is `None` on a kernel without the patch.
pub fn flags(pid: Option<u32>) -> io::Result<Option<InterceptFlags>> {
    match call(GET, libc::c_ulong::from(pid.unwrap_or(0))) {
        Ok(bits) => Ok(Some(InterceptFlags {
            intercept_armed: bits & ARMED != 0,
            skip_next_exec: bits & SKIPPING != 0,
            in_stub: bits & IN_STUB != 0,
        })),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Let the next exec of the caller be redirected.
pub fn arm() -> io::Result<()> {
    call(ARM, 0).map(drop)
}

/// Run the next exec of the caller locally.
pub fn skip_next() -> io::Result<()> {
    call(SKIP_NEXT, 0).map(drop)
}

/// Redirect to the static executable open in `fd`. Needs `CAP_SYS_ADMIN`.
pub fn set_stub(fd: BorrowedFd<'_>) -> io::Result<()> {
    call(SET_STUB, descriptor(fd)).map(drop)
}

/// Run the executable open in `fd` locally and keep a task armed that execs it. The kernel compares inodes, so all names of a multi-call binary are one wrapper. Needs `CAP_SYS_ADMIN`.
pub fn add_wrapper(fd: BorrowedFd<'_>) -> io::Result<()> {
    call(ADD_WRAPPER, descriptor(fd)).map(drop)
}

/// Arm the task `pid`, and make its root directory and namespaces the ones that an exec needs to be redirected. This replaces an earlier session. Needs `CAP_SYS_ADMIN`.
pub fn begin_session(pid: u32) -> io::Result<()> {
    call(BEGIN_SESSION, libc::c_ulong::from(pid)).map(drop)
}
