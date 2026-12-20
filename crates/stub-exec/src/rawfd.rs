//! The only `unsafe` in the stub: adopting the descriptor number the kernel installed for
//! `AT_EXECFD`, which cannot be expressed through an owned or borrowed handle.
#![allow(unsafe_code)]

use std::os::fd::{BorrowedFd, RawFd};

/// Mark `fd` close-on-exec.
///
/// The caller passes a descriptor that is open in this process for the whole call: either the
/// `AT_EXECFD` the kernel installed (it is not closed anywhere in this binary) or the raw fd of a
/// `File` that is still alive.
pub fn set_cloexec(fd: RawFd) -> rustix::io::Result<()> {
    // SAFETY: `fd` is open for the duration of the call per the contract above, and the borrow
    // does not outlive this function.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    rustix::io::fcntl_setfd(borrowed, rustix::io::FdFlags::CLOEXEC)
}
