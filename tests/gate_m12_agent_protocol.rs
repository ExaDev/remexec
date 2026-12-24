//! Gate M12 (B6), portable half: the framed handoff protocol between a stub and the agent over a
//! real unix socket, including `SO_PEERCRED` verification. Runs on Linux and macOS hosts.
#![cfg(unix)]

mod common;

use std::os::fd::AsRawFd;
use std::sync::Arc;

use common::{agent_config, std_fds, FixedExitRunner};
use fabric_stub_exec::{
    decode_handoff_reply, encode_handoff, frame, frame_payload_len, DroppedCaps, PeerCred,
    StdFdKind, StubHandoffReply, StubHandoffRequest, FRAME_HEADER_LEN, MAX_FRAME_LEN,
};
use remexec::StubAgent;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn request(claimed_pid: u32, execfd: i32, cloexec: bool) -> StubHandoffRequest {
    StubHandoffRequest {
        peer_cred: PeerCred {
            pid: claimed_pid,
            // Linux and macOS both report these in the agent's namespace for a same-process peer.
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
        },
        execfd,
        fd_cloexec_verified: cloexec,
        argv: vec!["/usr/bin/rustc".into(), "--version".into()],
        env: vec![("PATH".into(), "/usr/bin".into())],
        cwd: "/".into(),
        umask: 0o022,
        sigprocmask: 0,
        dropped_caps: DroppedCaps::default(),
        tcgetpgrp: -1,
        groups: vec![],
        std_fds: std_fds([StdFdKind::DevNull; 3]),
        traceparent: None,
        tracestate: None,
        baggage: vec![],
        binary_blake3: vec![0x11; 32],
        ignored_signals: 0,
        rlimits: vec![],
        page_size: 4096,
        securebits: 0,
    }
}

async fn exchange(stream: &mut UnixStream, req: &StubHandoffRequest) -> StubHandoffReply {
    let framed = frame(&encode_handoff(req).expect("encode")).expect("frame");
    stream.write_all(&framed).await.expect("send");
    let mut header = [0u8; FRAME_HEADER_LEN];
    stream.read_exact(&mut header).await.expect("reply header");
    let mut reply = vec![0u8; frame_payload_len(header).expect("reply length")];
    stream.read_exact(&mut reply).await.expect("reply");
    decode_handoff_reply(&reply).expect("decode reply")
}

#[tokio::test(flavor = "multi_thread")]
async fn gate_m12_agent_verifies_peer_cred_and_returns_the_remote_exit_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("agent.sock");
    let agent = StubAgent::new(FixedExitRunner(7), agent_config());
    tokio::spawn(Arc::clone(&agent).serve(UnixListener::bind(&socket).expect("bind")));

    // Honest stub: claims its real pid. On Linux the agent reads the peer's `bprm` context from
    // `/proc`, and this test process is multi-threaded, which the hook must refuse to redirect;
    // the accepting path on Linux is covered with the real single-threaded stub in
    // `gate_m12_stub_live`. Elsewhere there is no `/proc`, so the handoff is dispatched.
    let binary = std::fs::File::open(std::env::current_exe().expect("exe")).expect("open");
    let mut honest = UnixStream::connect(&socket).await.expect("connect");
    let reply = exchange(
        &mut honest,
        &request(std::process::id(), binary.as_raw_fd(), true),
    )
    .await;
    if cfg!(target_os = "linux") {
        assert_eq!(
            reply,
            StubHandoffReply {
                accepted_remote: false,
                exit_code: 0,
                reason: Some("process is multi-threaded during exec".into())
            }
        );
    } else {
        assert_eq!(
            reply,
            StubHandoffReply {
                accepted_remote: true,
                exit_code: 7,
                reason: None
            }
        );
    }

    // A stub claiming another process's pid is refused before anything is dispatched.
    let mut forged = UnixStream::connect(&socket).await.expect("connect");
    let reply = exchange(
        &mut forged,
        &request(std::process::id().wrapping_add(1), 5, true),
    )
    .await;
    assert!(!reply.accepted_remote);
    assert!(
        reply
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("SO_PEERCRED pid")),
        "{reply:?}"
    );

    // Missing FD_CLOEXEC verification and a negative execfd are refused at decode time.
    for (execfd, cloexec) in [(5, false), (-1, true)] {
        let mut stream = UnixStream::connect(&socket).await.expect("connect");
        let reply = exchange(&mut stream, &request(std::process::id(), execfd, cloexec)).await;
        assert!(!reply.accepted_remote, "execfd={execfd} cloexec={cloexec}");
    }

    let handled = agent.handled();
    assert_eq!(handled.len(), 2, "only decodable requests are recorded");
    assert_eq!(handled[0].argv, ["/usr/bin/rustc", "--version"]);
}

#[test]
fn gate_m12_frames_are_length_bounded() {
    assert!(frame(&vec![0u8; MAX_FRAME_LEN + 1]).is_err());
    let max = u32::try_from(MAX_FRAME_LEN).expect("fits").to_be_bytes();
    assert_eq!(frame_payload_len(max), Ok(MAX_FRAME_LEN));
    let over = u32::try_from(MAX_FRAME_LEN + 1)
        .expect("fits")
        .to_be_bytes();
    assert!(frame_payload_len(over).is_err());
}
