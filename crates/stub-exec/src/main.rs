#![forbid(unsafe_code)]
//! Minimal `/run/fabric/stub-exec` executable entrypoint guarding against recursive loops.

use fabric_stub_exec::{StubHandoffReply, encode_handoff};
use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let in_stub = std::env::var("FABRIC_IN_STUB").ok().as_deref() == Some("1");
    let reply = StubHandoffReply {
        accepted_remote: !in_stub,
        exit_code: 0,
        reason: if in_stub {
            Some("FABRIC_IN_STUB=1 recursive guard active".into())
        } else {
            None
        },
    };
    if let Ok(encoded) = encode_handoff(&reply) {
        let _ = std::io::stdout().write_all(&encoded);
    }
    ExitCode::SUCCESS
}
