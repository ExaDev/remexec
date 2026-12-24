#![no_std]
#![deny(unsafe_code)]
//! Pure-Rust `#![no_std]` `/run/fabric/stub-exec` binary protocol:
//! - Carries `SO_PEERCRED`, `execfd` + `FD_CLOEXEC` assertion, self-syscall state
//!   (`umask`, `sigprocmask`, ignored signals, dropped capabilities, `tcgetpgrp`, `getrlimit`,
//!   `getgroups`, `cwd`, `fstat(0/1/2)`), and W3C `traceparent`/`tracestate`/`baggage`.

extern crate alloc;
#[cfg(all(feature = "std", target_os = "linux"))]
extern crate std;

#[cfg(all(feature = "std", target_os = "linux"))]
pub mod intercept;

use alloc::string::String;
use alloc::vec::Vec;
use minicbor::{Decode, Encode};

/// Kernel-verified UNIX domain peer credentials (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PeerCred {
    #[n(1)]
    pub pid: u32,
    #[n(2)]
    pub uid: u32,
    #[n(3)]
    pub gid: u32,
}

/// What a standard descriptor is connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
pub enum StdFdKind {
    /// Not reported by the stub itself: the Rust runtime opens `/dev/null` on a closed standard descriptor before `main`, and the binary run locally inherits that descriptor too.
    #[n(0)]
    Closed,
    #[n(1)]
    DevNull,
    /// Regular file. For a readable standard input `content_blake3` covers the bytes from the current offset to the end.
    #[n(2)]
    RegularFile {
        #[cbor(n(0), with = "minicbor::bytes")]
        content_blake3: Option<[u8; 32]>,
    },
    #[n(3)]
    Pipe,
    #[n(4)]
    Tty {
        #[n(0)]
        rows: u16,
        #[n(1)]
        cols: u16,
    },
    #[n(5)]
    Other,
}

/// One `getrlimit` result; `u64::MAX` stands for unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RlimitStat {
    /// Linux `RLIMIT_*` number.
    #[n(1)]
    pub resource: u32,
    #[n(2)]
    pub soft: u64,
    #[n(3)]
    pub hard: u64,
}

/// Capabilities absent from each set, as masks over the capabilities the kernel knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
#[cbor(map)]
pub struct DroppedCaps {
    #[n(1)]
    pub bounding: u64,
    #[n(2)]
    pub inheritable: u64,
    #[n(3)]
    pub ambient: u64,
}

/// Captured standard FD metadata (`fstat(0/1/2)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct StdFdStat {
    #[n(1)]
    pub fd: i32,
    #[n(2)]
    pub mode: u32,
    #[n(3)]
    pub kind: StdFdKind,
    #[n(4)]
    pub o_append: bool,
}

/// Complete handoff request serialized between `/run/fabric/stub-exec` and local agent.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct StubHandoffRequest {
    #[n(1)]
    pub peer_cred: PeerCred,
    #[n(2)]
    pub execfd: i32,
    #[n(3)]
    pub fd_cloexec_verified: bool,
    #[n(4)]
    pub argv: Vec<String>,
    #[n(5)]
    pub env: Vec<(String, String)>,
    #[n(6)]
    pub cwd: String,
    #[n(7)]
    pub umask: u32,
    #[n(8)]
    pub sigprocmask: u64,
    #[n(9)]
    pub dropped_caps: DroppedCaps,
    #[n(10)]
    pub tcgetpgrp: i32,
    #[n(11)]
    pub groups: Vec<u32>,
    #[n(12)]
    pub std_fds: Vec<StdFdStat>,
    #[n(13)]
    pub traceparent: Option<String>,
    #[n(14)]
    pub tracestate: Option<String>,
    #[n(15)]
    pub baggage: Vec<(String, String)>,
    /// BLAKE3 of the binary behind `execfd`, the key of the hermetic memoize cache.
    #[n(16)]
    #[cbor(with = "minicbor::bytes")]
    pub binary_blake3: Vec<u8>,
    /// Signals ignored by the caller, bit `n - 1` for signal `n`; the dispositions that survive `execve`.
    #[n(17)]
    pub ignored_signals: u64,
    #[n(18)]
    pub rlimits: Vec<RlimitStat>,
    /// `AT_PAGESZ` in the guest.
    #[n(19)]
    pub page_size: u32,
    /// `prctl(PR_GET_SECUREBITS)`, which `/proc` does not show.
    #[n(20)]
    pub securebits: u32,
}

/// Reply returned to `/run/fabric/stub-exec` indicating remote vs local fallback.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct StubHandoffReply {
    #[n(1)]
    pub accepted_remote: bool,
    #[n(2)]
    pub exit_code: i32,
    #[n(3)]
    pub reason: Option<String>,
}

/// Encode any `minicbor::Encode` handoff frame in `#![no_std]`.
pub fn encode_handoff<T: Encode<()>>(
    val: &T,
) -> Result<Vec<u8>, minicbor::encode::Error<core::convert::Infallible>> {
    minicbor::to_vec(val)
}

/// Decode a `StubHandoffRequest` enforcing `FD_CLOEXEC` and `execfd >= 0`.
pub fn decode_handoff_request(bytes: &[u8]) -> Result<StubHandoffRequest, &'static str> {
    let req: StubHandoffRequest =
        minicbor::decode(bytes).map_err(|_| "malformed StubHandoffRequest CBOR")?;
    if !req.fd_cloexec_verified || req.execfd < 0 {
        return Err("missing FD_CLOEXEC verification or invalid execfd");
    }
    Ok(req)
}

/// Decode a `StubHandoffReply`.
pub fn decode_handoff_reply(bytes: &[u8]) -> Result<StubHandoffReply, &'static str> {
    minicbor::decode(bytes).map_err(|_| "malformed StubHandoffReply CBOR")
}

/// The three exec flags that the guest kernel keeps for each task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterceptFlags {
    /// The next exec of this task may be redirected.
    pub intercept_armed: bool,
    /// The next exec of this task runs locally, and the flag is cleared by it.
    pub skip_next_exec: bool,
    /// The task runs the stub in place of the binary that it asked for.
    pub in_stub: bool,
}

impl InterceptFlags {
    /// Flags of a task that this one creates (`fork()`, `vfork()`, `posix_spawn()`).
    pub const fn after_copy_process(self) -> Self {
        Self {
            intercept_armed: self.intercept_armed,
            skip_next_exec: false,
            in_stub: false,
        }
    }
}

/// Largest accepted frame payload; bounds what a peer can make the receiver allocate.
pub const MAX_FRAME_LEN: usize = 1 << 20;

/// Length of the big-endian `u32` header preceding every frame payload.
pub const FRAME_HEADER_LEN: usize = 4;

/// Prefix `payload` with its big-endian `u32` length.
pub fn frame(payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    if payload.len() > MAX_FRAME_LEN {
        return Err("frame payload exceeds MAX_FRAME_LEN");
    }
    let len = u32::try_from(payload.len()).map_err(|_| "frame payload exceeds u32")?;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Payload length announced by a frame header, rejected above [`MAX_FRAME_LEN`].
pub fn frame_payload_len(header: [u8; FRAME_HEADER_LEN]) -> Result<usize, &'static str> {
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME_LEN {
        return Err("frame header announces more than MAX_FRAME_LEN");
    }
    Ok(len)
}
