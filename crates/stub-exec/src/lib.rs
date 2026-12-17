#![no_std]
#![forbid(unsafe_code)]
//! Pure-Rust `#![no_std]` `/run/fabric/stub-exec` binary protocol:
//! - Carries `SO_PEERCRED`, `execfd` + `FD_CLOEXEC` assertion, self-syscall state
//!   (`umask`, `sigprocmask`, `dropped_caps`, `tcgetpgrp`, `rlimits`, `getgroups`,
//!   `cwd`, `fstat(0/1/2)`), and W3C `traceparent`/`tracestate`/`baggage`.

extern crate alloc;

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

/// Captured standard FD metadata (`fstat(0/1/2)` & mode/pipe inode hints).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct StdFdStat {
    #[n(1)]
    pub fd: i32,
    #[n(2)]
    pub mode: u32,
    #[n(3)]
    pub is_pipe_or_tty: bool,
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
    pub dropped_caps: u64,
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
pub fn encode_handoff<T: Encode<()>>(val: &T) -> Result<Vec<u8>, minicbor::encode::Error<core::convert::Infallible>> {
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
