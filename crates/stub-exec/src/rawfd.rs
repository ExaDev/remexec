//! What the stub cannot express through safe interfaces: the descriptor number that the kernel passes in `AT_EXECFD`, and the disposition of `SIGPIPE` that the caller chose.
#![allow(unsafe_code)]

use std::os::fd::{BorrowedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

/// Borrow a descriptor that is open for the rest of the process: the `AT_EXECFD` of the kernel, which nothing here closes, or the descriptor of a `File` that is still alive.
pub fn borrow<'a>(fd: RawFd) -> BorrowedFd<'a> {
    // SAFETY: the callers pass descriptors as described above.
    unsafe { BorrowedFd::borrow_raw(fd) }
}

static SIGPIPE_IGNORED: AtomicBool = AtomicBool::new(false);

/// Runs before the Rust runtime, which ignores `SIGPIPE` on its way to `main`.
#[used]
#[link_section = ".init_array"]
static RECORD_SIGPIPE: extern "C" fn() = {
    extern "C" fn record() {
        let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        // SAFETY: a null new action leaves the disposition as it is, and a successful call fills `action`.
        let ignored = unsafe {
            libc::sigaction(libc::SIGPIPE, std::ptr::null(), action.as_mut_ptr()) == 0
                && action.assume_init().sa_sigaction == libc::SIG_IGN
        };
        SIGPIPE_IGNORED.store(ignored, Ordering::Relaxed);
    }
    record
};

/// Whether the caller ignored `SIGPIPE`.
pub fn sigpipe_ignored() -> bool {
    SIGPIPE_IGNORED.load(Ordering::Relaxed)
}

/// Undo what the Rust runtime did to `SIGPIPE`.
pub fn restore_sigpipe() {
    if !sigpipe_ignored() {
        // SAFETY: the default disposition needs no handler.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
}
