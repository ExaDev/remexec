//! Linux implementation of the stub: gather the caller's self-syscall state, hand it to the
//! local agent over a unix socket, then either exit with the remote result or `exec` the
//! original binary through its `execfd`.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use fabric_stub_exec::{
    decode_handoff_reply, encode_handoff, frame, frame_payload_len, DroppedCaps, PeerCred,
    RlimitStat, StdFdKind, StdFdStat, StubHandoffReply, StubHandoffRequest, FRAME_HEADER_LEN,
};
use rustix::fs::{fstat, major, minor, Mode};
use rustix::process::{getgid, getgroups, getpid, getrlimit, getuid, umask, Resource};
use rustix::stdio::{stderr, stdin, stdout};
use rustix::termios::{isatty, tcgetpgrp, tcgetwinsize};
use rustix::thread::capabilities_secure_bits;

use crate::rawfd;

const DEFAULT_AGENT_SOCKET: &str = "/run/fabric/stub-exec.sock";
const AT_EXECFD: u64 = 2;
const AT_PAGESZ: u64 = 6;
const O_ACCMODE: u32 = 0o3;
const O_WRONLY: u32 = 0o1;
const O_APPEND: u32 = 0o2000;
const O_CLOEXEC: u32 = 0o2_000_000;
const S_IFMT: u32 = 0o170_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFREG: u32 = 0o100_000;
/// Device number of `/dev/null`.
const DEV_NULL: (u32, u32) = (1, 3);
const SIGPIPE: u32 = 13;
const RESOURCES: [Resource; 16] = [
    Resource::Cpu,
    Resource::Fsize,
    Resource::Data,
    Resource::Stack,
    Resource::Core,
    Resource::Rss,
    Resource::Nproc,
    Resource::Nofile,
    Resource::Memlock,
    Resource::As,
    Resource::Locks,
    Resource::Sigpending,
    Resource::Msgqueue,
    Resource::Nice,
    Resource::Rtprio,
    Resource::Rttime,
];

/// The binary being exec'd and the descriptor that holds it open.
struct Target {
    execfd: i32,
    /// Keeps a descriptor opened by the stub itself alive; `None` when the kernel installed it.
    _held: Option<File>,
    argv: Vec<String>,
}

pub fn run() -> ExitCode {
    match run_inner() {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("fabric-stub-exec: {message}");
            ExitCode::from(126)
        }
    }
}

fn run_inner() -> Result<u8, String> {
    let target = resolve_target()?;
    let in_stub = std::env::var_os("FABRIC_IN_STUB").is_some_and(|v| v == "1");
    if !in_stub {
        match handoff(&target) {
            Ok(Some(reply)) if reply.accepted_remote => {
                return Ok(u8::try_from(reply.exit_code.rem_euclid(256)).unwrap_or(1));
            }
            Ok(_) => {}
            Err(e) => eprintln!("fabric-stub-exec: agent unavailable, running locally: {e}"),
        }
    }
    exec_local(&target)
}

/// `--direct <path> [args...]` opens the binary itself; otherwise the kernel's `O` flag has
/// installed it and announced the descriptor in the auxiliary vector (`argv[0]` is this stub).
fn resolve_target() -> Result<Target, String> {
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if args.get(1).map(String::as_str) == Some("--direct") {
        let path = args.get(2).ok_or("--direct needs a path")?;
        let file = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
        return Ok(Target {
            execfd: file.as_raw_fd(),
            _held: Some(file),
            argv: args[2..].to_vec(),
        });
    }
    let execfd = auxv_entry(AT_EXECFD)?
        .ok_or("no AT_EXECFD: not started through BINFMT_MISC with the O flag, use --direct")?;
    let execfd = i32::try_from(execfd).map_err(|_| "AT_EXECFD out of range")?;
    rawfd::set_cloexec(execfd).map_err(|e| format!("FD_CLOEXEC on execfd {execfd}: {e}"))?;
    // With `BINFMT_MISC` flag `P` (preserve-argv[0]), the kernel invokes the interpreter as
    // `[interpreter, filename, orig_argv0, orig_argv1, ...]`, so skip both `args[0]` and the
    // kernel-inserted `filename` at `args[1]`.
    Ok(Target {
        execfd,
        _held: None,
        argv: args.get(2..).unwrap_or_default().to_vec(),
    })
}

fn auxv_entry(wanted: u64) -> Result<Option<u64>, String> {
    let raw = std::fs::read("/proc/self/auxv").map_err(|e| format!("read auxv: {e}"))?;
    for entry in raw.as_chunks::<16>().0 {
        let key = u64::from_ne_bytes(entry[..8].try_into().map_err(|_| "auxv entry")?);
        let value = u64::from_ne_bytes(entry[8..].try_into().map_err(|_| "auxv entry")?);
        if key == wanted {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn fdinfo_field(fd: i32, field: &str) -> Result<String, String> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
        .map_err(|e| format!("fdinfo {fd}: {e}"))?;
    info.lines()
        .find_map(|l| l.strip_prefix(field).and_then(|r| r.strip_prefix(':')))
        .map(|v| v.trim().to_string())
        .ok_or_else(|| format!("fdinfo {fd} has no {field}"))
}

fn fdinfo_flags(fd: i32) -> Result<u32, String> {
    u32::from_str_radix(&fdinfo_field(fd, "flags")?, 8)
        .map_err(|e| format!("fdinfo {fd} flags: {e}"))
}

fn status_field(field: &str) -> Result<String, String> {
    let status =
        std::fs::read_to_string("/proc/self/status").map_err(|e| format!("status: {e}"))?;
    status
        .lines()
        .find_map(|l| l.strip_prefix(field).and_then(|r| r.strip_prefix(':')))
        .map(|v| v.trim().to_string())
        .ok_or_else(|| format!("/proc/self/status has no {field}"))
}

fn std_fd_stat(fd: i32, borrowed: rustix::fd::BorrowedFd<'_>) -> Result<StdFdStat, String> {
    let stat = fstat(borrowed).map_err(|e| format!("fstat {fd}: {e}"))?;
    let mode: u32 = stat.st_mode;
    let flags = fdinfo_flags(fd)?;
    let kind = match mode & S_IFMT {
        S_IFIFO => StdFdKind::Pipe,
        S_IFREG => StdFdKind::RegularFile {
            content_blake3: if fd == 0 && flags & O_ACCMODE != O_WRONLY {
                Some(hash_remaining(fd)?)
            } else {
                None
            },
        },
        S_IFCHR if (major(stat.st_rdev), minor(stat.st_rdev)) == DEV_NULL => StdFdKind::DevNull,
        S_IFCHR if isatty(borrowed) => {
            let size = tcgetwinsize(borrowed).map_err(|e| format!("winsize {fd}: {e}"))?;
            StdFdKind::Tty {
                rows: size.ws_row,
                cols: size.ws_col,
            }
        }
        _ => StdFdKind::Other,
    };
    Ok(StdFdStat {
        fd,
        mode,
        kind,
        o_append: flags & O_APPEND != 0,
    })
}

/// Hash what a reader of `fd` would still get. The file is opened again, so the shared offset does not move.
fn hash_remaining(fd: i32) -> Result<[u8; 32], String> {
    let offset = fdinfo_field(fd, "pos")?
        .parse::<u64>()
        .map_err(|e| format!("fdinfo {fd} pos: {e}"))?;
    let mut file =
        File::open(format!("/proc/self/fd/{fd}")).map_err(|e| format!("reopen fd {fd}: {e}"))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek fd {fd}: {e}"))?;
    let mut hasher = blake3::Hasher::new();
    hasher
        .update_reader(&mut file)
        .map_err(|e| format!("hash fd {fd}: {e}"))?;
    Ok(*hasher.finalize().as_bytes())
}

fn status_mask(field: &str) -> Result<u64, String> {
    u64::from_str_radix(&status_field(field)?, 16).map_err(|e| format!("status {field}: {e}"))
}

fn rlimits() -> Vec<RlimitStat> {
    RESOURCES
        .into_iter()
        .map(|resource| {
            let limit = getrlimit(resource);
            RlimitStat {
                resource: resource as u32,
                soft: limit.current.unwrap_or(u64::MAX),
                hard: limit.maximum.unwrap_or(u64::MAX),
            }
        })
        .collect()
}

fn dropped_caps() -> Result<DroppedCaps, String> {
    let last = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .map_err(|e| format!("cap_last_cap: {e}"))?
        .trim()
        .parse::<u32>()
        .map_err(|e| e.to_string())?;
    let all = 1u64.checked_shl(last + 1).map_or(u64::MAX, |v| v - 1);
    Ok(DroppedCaps {
        bounding: !status_mask("CapBnd")? & all,
        inheritable: !status_mask("CapInh")? & all,
        ambient: !status_mask("CapAmb")? & all,
    })
}

fn hash_execfd(execfd: i32) -> Result<Vec<u8>, String> {
    let mut file =
        File::open(format!("/proc/self/fd/{execfd}")).map_err(|e| format!("reopen execfd: {e}"))?;
    let mut hasher = blake3::Hasher::new();
    hasher
        .update_reader(&mut file)
        .map_err(|e| format!("hash execfd: {e}"))?;
    Ok(hasher.finalize().as_bytes().to_vec())
}

fn baggage_from_env() -> Vec<(String, String)> {
    std::env::var("BAGGAGE")
        .map(|b| {
            b.split(',')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn build_request(target: &Target) -> Result<StubHandoffRequest, String> {
    let cloexec = fdinfo_flags(target.execfd)? & O_CLOEXEC != 0;
    // `umask(2)` can only be read by setting it, so restore it straight away.
    let mask = umask(Mode::empty());
    umask(mask);
    let page_size = auxv_entry(AT_PAGESZ)?.ok_or("no AT_PAGESZ")?;
    Ok(StubHandoffRequest {
        peer_cred: PeerCred {
            pid: u32::try_from(getpid().as_raw_nonzero().get()).map_err(|e| e.to_string())?,
            uid: getuid().as_raw(),
            gid: getgid().as_raw(),
        },
        execfd: target.execfd,
        fd_cloexec_verified: cloexec,
        argv: target.argv.clone(),
        env: std::env::vars_os()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .filter(|(k, _)| k != "FABRIC_IN_STUB")
            .collect(),
        cwd: std::env::current_dir()
            .map_err(|e| format!("getcwd: {e}"))?
            .to_string_lossy()
            .into_owned(),
        umask: mask.bits(),
        sigprocmask: status_mask("SigBlk")?,
        dropped_caps: dropped_caps()?,
        tcgetpgrp: tcgetpgrp(stdin()).map_or(-1, |p| p.as_raw_nonzero().get()),
        groups: getgroups()
            .map_err(|e| format!("getgroups: {e}"))?
            .iter()
            .map(|g| g.as_raw())
            .collect(),
        std_fds: vec![
            std_fd_stat(0, stdin())?,
            std_fd_stat(1, stdout())?,
            std_fd_stat(2, stderr())?,
        ],
        traceparent: std::env::var("TRACEPARENT").ok(),
        tracestate: std::env::var("TRACESTATE").ok(),
        baggage: baggage_from_env(),
        binary_blake3: hash_execfd(target.execfd)?,
        ignored_signals: status_mask("SigIgn")? & !(1 << (SIGPIPE - 1)),
        rlimits: rlimits(),
        page_size: u32::try_from(page_size).map_err(|e| e.to_string())?,
        securebits: capabilities_secure_bits()
            .map_err(|e| format!("securebits: {e}"))?
            .bits(),
    })
}

fn handoff(target: &Target) -> Result<Option<StubHandoffReply>, String> {
    let socket =
        std::env::var("FABRIC_STUB_SOCK").unwrap_or_else(|_| DEFAULT_AGENT_SOCKET.to_string());
    let mut stream = UnixStream::connect(&socket).map_err(|e| format!("connect {socket}: {e}"))?;
    let payload = encode_handoff(&build_request(target)?).map_err(|e| e.to_string())?;
    stream
        .write_all(&frame(&payload).map_err(str::to_string)?)
        .map_err(|e| format!("send handoff: {e}"))?;
    let mut header = [0u8; FRAME_HEADER_LEN];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("read reply header: {e}"))?;
    let mut reply = vec![0u8; frame_payload_len(header).map_err(str::to_string)?];
    stream
        .read_exact(&mut reply)
        .map_err(|e| format!("read reply: {e}"))?;
    decode_handoff_reply(&reply)
        .map(Some)
        .map_err(str::to_string)
}

/// Replace this process with the original binary, in the environment that the caller passed less `FABRIC_IN_STUB`. That variable only tells this stub to skip the handoff. The kernel hook marks a redirected task with a flag and leaves the environment alone.
fn exec_local(target: &Target) -> Result<u8, String> {
    let (argv0, rest) = target
        .argv
        .split_first()
        .ok_or("empty argv for the target")?;
    let error = Command::new(format!("/proc/self/fd/{}", target.execfd))
        .arg0(argv0)
        .args(rest)
        .env_remove("FABRIC_IN_STUB")
        .exec();
    Err(format!("exec {argv0}: {error}"))
}
