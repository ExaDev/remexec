#![deny(unsafe_code)]
//! `/run/fabric/stub-exec`: the static handoff binary that `bprm` or `BINFMT_MISC` redirects an
//! intercepted ELF `execve` to. Linux guests only; macOS hosts run the agent side, never the stub.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod rawfd;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("fabric-stub-exec runs inside Linux guests only");
    ExitCode::from(126)
}
