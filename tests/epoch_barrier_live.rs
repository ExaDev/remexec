//! The barrier on a real FUSE mount: a program that the session changed runs in its new form, and names that appeared or went are seen.
//!
//! Needs root and Linux 6.16, the first with `FUSE_NOTIFY_INC_EPOCH`. The server caches as hard as the protocol allows, so everything that the guest sees anew comes from the barrier.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use async_trait::async_trait;
use fabric_schema::lease::Digest32;
use fabric_traits::FabricResult;
use remexec::barrier::{FuseConnection, FuseNotify, RootfsView, SnapshotStore};
use remexec::peer::RootfsSnapshot;
use rustix::mount::{mount, unmount, MountFlags, UnmountFlags};
use tempfile::TempDir;

const ROOT: u64 = 1;
const TOOL: u64 = 2;
const HOUR_S: u64 = 3600;

const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const ENOENT: i32 = 2;
const ENOSYS: i32 = 38;

/// Opcodes and flags of `include/uapi/linux/fuse.h`.
const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_RELEASE: u32 = 18;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_INTERRUPT: u32 = 36;
const FUSE_BATCH_FORGET: u32 = 42;
const FUSE_EXPLICIT_INVAL_DATA: u32 = 1 << 25;
const FOPEN_KEEP_CACHE: u32 = 1 << 1;
const FUSE_MINOR: u32 = 31;
const IN_HEADER_LEN: usize = 40;
/// Longest write of the kernel, and room for the headers of a request.
const MAX_WRITE: usize = 128 * 1024;

/// Executable files of the root directory by name, each with its inode and content.
type Files = BTreeMap<&'static str, (u64, &'static str)>;

fn before() -> Files {
    [
        ("tool", (TOOL, "#!/bin/sh\necho one\n")),
        ("removed", (3, "#!/bin/sh\necho old\n")),
    ]
    .into()
}

/// The new `tool` has the size of the old one, so its size does not give it away.
fn after() -> Files {
    [
        ("tool", (TOOL, "#!/bin/sh\necho two\n")),
        ("added", (4, "#!/bin/sh\necho new\n")),
    ]
    .into()
}

/// A mount of `files`, and the thread that serves it.
struct Mounted {
    dir: TempDir,
    files: Arc<Mutex<Files>>,
    device: File,
    server: Option<JoinHandle<()>>,
}

impl Mounted {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .unwrap();
        let options = format!(
            "fd={},rootmode=40000,user_id=0,group_id=0",
            device.as_raw_fd()
        );
        let options = CString::new(options).unwrap();
        mount(
            "remexec-test",
            dir.path(),
            "fuse",
            MountFlags::empty(),
            Some(options.as_c_str()),
        )
        .unwrap();
        let files = Arc::new(Mutex::new(before()));
        let server = thread::spawn({
            let (device, files) = (device.try_clone().unwrap(), Arc::clone(&files));
            move || serve(device, &files)
        });
        Self {
            dir,
            files,
            device,
            server: Some(server),
        }
    }

    fn connection(&self) -> FuseConnection {
        FuseConnection::new(self.device.try_clone().unwrap())
    }

    /// What the program `name` prints, or `None` if there is no such file.
    fn run(&self, name: &str) -> Option<String> {
        match Command::new(self.dir.path().join(name)).output() {
            Ok(output) => {
                assert!(output.status.success(), "{output:?}");
                Some(String::from_utf8(output.stdout).unwrap().trim().to_owned())
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => panic!("run {name}: {error}"),
        }
    }

    /// Open `tool`, as a command that still runs would. The kernel keeps the content of a file only while something uses the file.
    fn hold_tool(&self) -> File {
        File::open(self.dir.path().join("tool")).unwrap()
    }

    fn run_all(&self) -> [Option<String>; 3] {
        ["tool", "added", "removed"].map(|name| self.run(name))
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let unmounted = unmount(self.dir.path(), UnmountFlags::empty());
        if thread::panicking() {
            return;
        }
        unmounted.unwrap();
        self.server.take().unwrap().join().unwrap();
    }
}

struct Store(Arc<Mutex<Files>>);

#[async_trait]
impl SnapshotStore for Store {
    async fn switch_to(&self, rootfs: &RootfsSnapshot) -> FabricResult<Vec<u64>> {
        assert_eq!(rootfs.epoch, 2);
        *self.0.lock().unwrap() = after();
        Ok(vec![TOOL])
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Bytes of a structure whose fields are all of one width.
fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

fn longs(longs: &[u64]) -> Vec<u8> {
    longs.iter().flat_map(|long| long.to_ne_bytes()).collect()
}

/// `struct fuse_attr` of the root directory or of a file with `content`.
fn attributes(inode: u64, content: Option<&str>) -> Vec<u8> {
    let (mode, size) = match content {
        Some(content) => (S_IFREG | 0o755, content.len() as u64),
        None => (S_IFDIR | 0o755, 0),
    };
    let mut attr = longs(&[inode, size, 0, 0, 0, 0]);
    attr.extend(words(&[0, 0, 0, mode, 1, 0, 0, 0, 4096, 0]));
    attr
}

/// Answer the requests of the kernel until the file system is unmounted.
fn serve(mut device: File, files: &Mutex<Files>) {
    let mut request = vec![0; MAX_WRITE + 4096];
    loop {
        let length = match device.read(&mut request) {
            Ok(length) => length,
            // The mount is gone.
            Err(error) if error.raw_os_error() == Some(19) => return,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            // The caller gave up while the request waited.
            Err(error) if error.raw_os_error() == Some(ENOENT) => continue,
            Err(error) => panic!("read a request: {error}"),
        };
        let (header, body) = request[..length].split_at(IN_HEADER_LEN);
        let (opcode, unique, inode) = (u32_at(header, 4), u64_at(header, 8), u64_at(header, 16));
        let files = files.lock().unwrap().clone();
        let content = files
            .values()
            .find(|(id, _)| *id == inode)
            .map(|(_, content)| *content);
        let answer = match opcode {
            FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT => continue,
            FUSE_INIT => {
                let mut init = words(&[7, FUSE_MINOR, 0, FUSE_EXPLICIT_INVAL_DATA, 0]);
                init.extend(words(&[MAX_WRITE as u32, 1]));
                init.resize(64, 0);
                Ok(init)
            }
            FUSE_LOOKUP => {
                let name = std::str::from_utf8(body.strip_suffix(b"\0").unwrap()).unwrap();
                // An inode of zero says that the name does not exist, and lets the kernel remember that.
                let (inode, content) = files.get(name).map_or((0, None), |(id, c)| (*id, Some(*c)));
                let mut entry = longs(&[inode, 0, HOUR_S, HOUR_S, 0]);
                entry.extend(attributes(inode, content));
                Ok(entry)
            }
            FUSE_GETATTR if inode == ROOT || content.is_some() => {
                let mut answer = longs(&[HOUR_S, 0]);
                answer.extend(attributes(inode, content));
                Ok(answer)
            }
            FUSE_OPEN if content.is_some() => {
                let mut open = longs(&[0]);
                open.extend(words(&[FOPEN_KEEP_CACHE, 0]));
                Ok(open)
            }
            FUSE_READ => content.map_or(Err(ENOENT), |content| {
                let start = usize::try_from(u64_at(body, 8)).unwrap().min(content.len());
                let end = (start + u32_at(body, 16) as usize).min(content.len());
                Ok(content.as_bytes()[start..end].to_vec())
            }),
            FUSE_RELEASE | FUSE_FLUSH => Ok(Vec::new()),
            FUSE_GETATTR | FUSE_OPEN => Err(ENOENT),
            _ => Err(ENOSYS),
        };
        let (error, body) = match answer {
            Ok(body) => (0, body),
            Err(errno) => (-errno, Vec::new()),
        };
        let mut message = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        message.extend(error.to_ne_bytes());
        message.extend(unique.to_ne_bytes());
        message.extend(body);
        match device.write(&message) {
            Ok(written) => assert_eq!(written, message.len()),
            // The caller gave up while its request was answered.
            Err(error) if error.raw_os_error() == Some(ENOENT) => {}
            Err(error) => panic!("answer request {opcode}: {error}"),
        }
    }
}

const fn snapshot(epoch: u64) -> RootfsSnapshot {
    RootfsSnapshot {
        digest: Digest32([epoch as u8; 32]),
        epoch,
    }
}

fn some(text: &str) -> Option<String> {
    Some(text.to_owned())
}

#[tokio::test]
#[ignore = "needs root and Linux 6.16"]
async fn a_command_after_the_barrier_sees_every_change_of_the_session() {
    assert!(Path::new("/dev/fuse").exists());
    let mounted = Mounted::new();
    let _held = mounted.hold_tool();
    assert_eq!(mounted.run_all(), [some("one"), None, some("old")]);

    let store = Store(Arc::clone(&mounted.files));
    let view = RootfsView::new(store, mounted.connection(), snapshot(1));
    assert_eq!(view.advance(&snapshot(2)).await, Ok(2));
    assert_eq!(mounted.run_all(), [some("two"), some("new"), None]);
}

/// Each step is needed: without the barrier the kernel answers from what it cached, and the epoch alone renews the names but not the content of a file in use.
#[tokio::test]
#[ignore = "needs root and Linux 6.16"]
async fn without_a_step_of_the_barrier_a_command_sees_the_past() {
    let mounted = Mounted::new();
    let _held = mounted.hold_tool();
    assert_eq!(mounted.run_all(), [some("one"), None, some("old")]);

    *mounted.files.lock().unwrap() = after();
    let connection = mounted.connection();
    assert_eq!(mounted.run("added"), None);
    assert_eq!(mounted.run("tool"), some("one"));

    connection.increment_epoch().unwrap();
    assert_eq!(mounted.run_all(), [some("one"), some("new"), None]);
    connection.invalidate_inode(TOOL).unwrap();
    assert_eq!(mounted.run("tool"), some("two"));

    // An inode that the kernel never saw has nothing to drop.
    connection.invalidate_inode(99).unwrap();
}
