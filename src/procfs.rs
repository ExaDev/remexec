//! Live `/proc` readers (Linux): the `bprm` safety context of a stubbed process and the holders
//! of a pipe, the userspace form of the `bpf_iter` `i_pipe` / `f_ref == 1` / `kcmp` inputs.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use crate::bprm::{BprmExecContext, ELF_MAGIC};
use crate::pipefs::PipeEndpointInspection;

const O_ACCMODE: u32 = 0o3;
const O_WRONLY: u32 = 0o1;
const O_RDONLY: u32 = 0o0;

fn with_path(e: io::Error, path: &Path) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

fn proc_path(pid: u32, rest: &str) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/{rest}"))
}

fn status_fields(pid: u32) -> io::Result<BTreeMap<String, String>> {
    let status = std::fs::read_to_string(proc_path(pid, "status"))?;
    Ok(status
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect())
}

fn field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> io::Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("status lacks {key}")))
}

fn parse_u32(text: &str) -> io::Result<u32> {
    text.parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{text:?}: {e}")))
}

impl BprmExecContext {
    /// Derive the safety context of process `pid` (the stub that replaced the intercepted
    /// process) from `/proc`.
    ///
    /// Kernel-internal inputs a `/proc` reader cannot see keep their permissive default
    /// (`files->count`, `fs->users`, `PR_SET_MM_MAP`, `load_elf_binary` failure, `would_dump`).
    /// `non_root_nsproxy_or_chroot` is a root directory differing from the reader's own.
    pub fn from_procfs(pid: u32, binary_name: &str) -> io::Result<Self> {
        let fields = status_fields(pid)?;
        let uids: Vec<&str> = field(&fields, "Uid")?.split_whitespace().collect();
        let (real, effective) = match uids.as_slice() {
            [real, effective, ..] => (parse_u32(real)?, parse_u32(effective)?),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "Uid field")),
        };
        let own_root = std::fs::read_link("/proc/self/root")?;
        let peer_root = std::fs::read_link(proc_path(pid, "root"))?;
        Ok(Self {
            binary_name: binary_name.to_string(),
            magic_header: ELF_MAGIC,
            ptraced: parse_u32(field(&fields, "TracerPid")?)? != 0,
            multi_threaded: parse_u32(field(&fields, "Threads")?)? > 1,
            is_suid_or_sgid: real != effective,
            no_new_privs: parse_u32(field(&fields, "NoNewPrivs")?)? != 0,
            has_seccomp: parse_u32(field(&fields, "Seccomp")?)? != 0,
            non_root_nsproxy_or_chroot: own_root != peer_root,
            ..Self::default()
        })
    }
}

/// How a descriptor holds a pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PipeEnd {
    Read,
    Write,
}

/// One descriptor (`pid`, `fd`) open on a pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PipeHolder {
    pub pid: u32,
    pub fd: i32,
    pub end: PipeEnd,
}

fn pipe_inode(link: &Path) -> Option<u64> {
    let target = std::fs::read_link(link).ok()?;
    let name = target.to_str()?;
    name.strip_prefix("pipe:[")?.strip_suffix(']')?.parse().ok()
}

fn fd_flags(pid: u32, fd: i32) -> io::Result<u32> {
    let path = proc_path(pid, &format!("fdinfo/{fd}"));
    let info = std::fs::read_to_string(&path).map_err(|e| with_path(e, &path))?;
    let flags = info
        .lines()
        .find_map(|l| l.strip_prefix("flags:"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "fdinfo lacks flags"))?;
    u32::from_str_radix(flags.trim(), 8).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Inode of the pipe behind descriptor `fd` of `pid`.
pub fn pipe_inode_of(pid: u32, fd: i32) -> io::Result<u64> {
    pipe_inode(&proc_path(pid, &format!("fd/{fd}"))).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("fd {fd} of pid {pid} is not a pipe"),
        )
    })
}

/// Which processes a holder scan must be able to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// Every process. A process whose descriptors cannot be listed (another user's, or a
    /// non-dumpable one) is an error: skipping it could hide a holder and wrongly allow a
    /// cut-through. This is what the guest agent, which runs as root, uses.
    Complete,
    /// Only the processes this reader may inspect. The result can miss holders in the rest, so it
    /// proves nothing about their absence: for tests and diagnostics run unprivileged.
    Visible,
}

/// Every descriptor open on pipe `inode` in the processes `coverage` requires reading.
///
/// Processes that exit mid-scan are skipped under both modes.
pub fn pipe_holders(inode: u64, coverage: Coverage) -> io::Result<Vec<PipeHolder>> {
    let mut holders = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let fd_dir = proc_path(pid, "fd");
        let fds = match std::fs::read_dir(&fd_dir) {
            Ok(fds) => fds,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e)
                if e.kind() == io::ErrorKind::PermissionDenied && coverage == Coverage::Visible =>
            {
                continue;
            }
            Err(e) => return Err(with_path(e, &fd_dir)),
        };
        for fd_entry in fds {
            let Ok(fd_entry) = fd_entry else { continue };
            let Some(fd) = fd_entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<i32>().ok())
            else {
                continue;
            };
            if pipe_inode(&fd_entry.path()) != Some(inode) {
                continue;
            }
            let flags = match fd_flags(pid, fd) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let end = match flags & O_ACCMODE {
                O_RDONLY => PipeEnd::Read,
                O_WRONLY => PipeEnd::Write,
                _ => continue,
            };
            holders.push(PipeHolder { pid, fd, end });
        }
    }
    holders.sort();
    Ok(holders)
}

fn namespaces(pid: u32) -> io::Result<Vec<(String, PathBuf)>> {
    let mut links = Vec::new();
    for entry in std::fs::read_dir(proc_path(pid, "ns"))? {
        let entry = entry?;
        links.push((
            entry.file_name().to_string_lossy().into_owned(),
            std::fs::read_link(entry.path())?,
        ));
    }
    links.sort();
    Ok(links)
}

/// Inspect the pipeline `writer -> reader` where `writer` is the producer's stdout-side
/// descriptor and `reader` the consumer's stdin-side one, both given as (`pid`, `fd`).
///
/// - `i_pipe_readers` / `i_pipe_writers`: descriptors open on each end across all processes.
/// - `file_ref_count`: the larger of the two, since each extra holder (`dup`, `fork`) is one
///   more reference on the open file description; reopening a pipe through `/proc` is the only
///   way to get a second description on one end, and it shows up as a second holder too.
/// - `kcmp_file_equal`: both descriptors resolve to the same pipe inode and each is the sole
///   holder of its end, so no third descriptor can alias either half.
/// - `ns_match`: every `/proc/<pid>/ns/*` link agrees between the two processes.
/// - `same_direction`: the writer descriptor is write-only and the reader descriptor read-only.
pub fn inspect_pipeline(
    writer: (u32, i32),
    reader: (u32, i32),
    coverage: Coverage,
    cost_rtt_b_to_c_us: u64,
    cost_rtt_b_a_c_us: u64,
) -> io::Result<PipeEndpointInspection> {
    let inode = pipe_inode_of(writer.0, writer.1)?;
    let reader_inode = pipe_inode_of(reader.0, reader.1)?;
    let holders = pipe_holders(inode, coverage)?;
    let readers: Vec<&PipeHolder> = holders.iter().filter(|h| h.end == PipeEnd::Read).collect();
    let writers: Vec<&PipeHolder> = holders.iter().filter(|h| h.end == PipeEnd::Write).collect();
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let writer_is_write = writers.iter().any(|h| (h.pid, h.fd) == writer);
    let reader_is_read = readers.iter().any(|h| (h.pid, h.fd) == reader);
    let sole = |side: &[&PipeHolder], who: (u32, i32)| matches!(side, [h] if (h.pid, h.fd) == who);
    Ok(PipeEndpointInspection {
        i_pipe_readers: count(readers.len()),
        i_pipe_writers: count(writers.len()),
        file_ref_count: count(readers.len().max(writers.len())),
        kcmp_file_equal: inode == reader_inode && sole(&writers, writer) && sole(&readers, reader),
        ns_match: namespaces(writer.0)? == namespaces(reader.0)?,
        same_direction: writer_is_write && reader_is_read,
        cost_rtt_b_to_c_us,
        cost_rtt_b_a_c_us,
    })
}
