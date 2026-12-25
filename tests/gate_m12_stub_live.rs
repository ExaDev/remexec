//! Gate M12 (B6), Linux half: the real `fabric-stub-exec` binary against the agent, and live
//! `/proc` pipe inspection feeding the depth-1 `pipefs` cut-through decision.
//!
//! The pipe scans use `Coverage::Visible` because the test runs unprivileged and cannot list
//! other processes' descriptors; the pipeline's own processes are all visible.
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use common::{agent_config, with_standard_descriptors, FixedExitRunner};
use fabric_stub_exec::{StdFdKind, StubHandoffRequest};
use remexec::procfs::{inspect_pipeline, pipe_holders, pipe_inode_of, Coverage, PipeEnd};
use remexec::{
    evaluate_pipefs_cutthrough, BprmExecContext, PipeRejectReason, PipefsCutThroughDecision,
    StubAgent,
};
use tokio::net::UnixListener;

/// Build `fabric-stub-exec` and return its path (the root package owns no binary of it, so
/// `CARGO_BIN_EXE_*` is not available).
fn stub_binary() -> PathBuf {
    let output = Command::new(std::env::var("CARGO").expect("CARGO"))
        .args(["build", "-p", "fabric-stub-exec", "--message-format=json"])
        .output()
        .expect("cargo build");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("utf8")
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find_map(|v| {
            (v["reason"] == "compiler-artifact" && v["target"]["name"] == "fabric-stub-exec")
                .then(|| v["executable"].as_str().map(PathBuf::from))
                .flatten()
        })
        .expect("stub executable in cargo output")
}

fn blake3_of(path: &Path) -> Vec<u8> {
    blake3::hash(&std::fs::read(path).expect("read"))
        .as_bytes()
        .to_vec()
}

struct Harness {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    stub: PathBuf,
    agent: Arc<StubAgent<FixedExitRunner>>,
}

fn harness(remote_exit: i32) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("stub-exec.sock");
    let agent = StubAgent::new(FixedExitRunner(remote_exit), agent_config());
    let listener = UnixListener::bind(&socket).expect("bind");
    tokio::spawn(Arc::clone(&agent).serve(listener));
    Harness {
        _dir: dir,
        socket,
        stub: stub_binary(),
        agent,
    }
}

async fn run_stub(h: &Harness, socket: &Path, direct: &[&str]) -> std::process::Output {
    let (stub, socket, direct) = (
        h.stub.clone(),
        socket.to_path_buf(),
        direct.iter().map(ToString::to_string).collect::<Vec<_>>(),
    );
    tokio::task::spawn_blocking(move || {
        with_standard_descriptors(stub)
            .arg("--direct")
            .args(direct)
            .env("FABRIC_STUB_SOCK", socket)
            .env(
                "TRACEPARENT",
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            )
            .output()
            .expect("run stub")
    })
    .await
    .expect("join")
}

#[tokio::test(flavor = "multi_thread")]
async fn gate_m12_stub_hands_off_to_the_agent_and_exits_with_the_remote_code() {
    let h = harness(7);
    let out = run_stub(&h, &h.socket, &["/bin/true"]).await;
    assert_eq!(
        out.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let handled = h.agent.handled();
    let [req]: [StubHandoffRequest; 1] = handled.try_into().expect("exactly one handoff");
    assert_eq!(req.argv, ["/bin/true"]);
    assert!(
        req.fd_cloexec_verified,
        "stub must hold the exec fd close-on-exec"
    );
    assert_eq!(req.binary_blake3, blake3_of(Path::new("/bin/true")));
    assert_eq!(
        req.traceparent.as_deref(),
        Some("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
    );
    assert_eq!(
        req.cwd,
        std::env::current_dir().expect("cwd").to_string_lossy()
    );
    assert_eq!(
        req.std_fds.iter().map(|s| s.fd).collect::<Vec<_>>(),
        [0, 1, 2]
    );
    assert!(req.env.iter().all(|(k, _)| k != "FABRIC_IN_STUB"));
    assert_eq!(req.peer_cred.uid, rustix::process::getuid().as_raw());
}

#[tokio::test(flavor = "multi_thread")]
async fn gate_m12_stub_reports_the_self_syscall_state_of_its_caller() {
    let h = harness(7);
    let files = tempfile::tempdir().expect("tempdir");
    let input_path = files.path().join("input");
    std::fs::write(&input_path, b"consumed|remaining").expect("write input");
    let mut input = std::fs::File::open(&input_path).expect("open input");
    input.seek(SeekFrom::Start(9)).expect("seek");
    let output = std::fs::File::create(files.path().join("output")).expect("create output");

    let (stub, socket) = (h.stub.clone(), h.socket.clone());
    let status = tokio::task::spawn_blocking(move || {
        with_standard_descriptors("/bin/sh")
            .args([
                "-c",
                "umask 027; ulimit -Sn 64; trap '' USR1; exec \"$0\" --direct /bin/true",
            ])
            .arg(stub)
            .env("FABRIC_STUB_SOCK", socket)
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .status()
            .expect("run stub")
    })
    .await
    .expect("join");
    assert_eq!(status.code(), Some(7));

    let handled = h.agent.handled();
    let [req]: [StubHandoffRequest; 1] = handled.try_into().expect("exactly one handoff");
    assert_eq!(
        req.std_fds.iter().map(|s| s.kind).collect::<Vec<_>>(),
        [
            StdFdKind::RegularFile {
                content_blake3: Some(*blake3::hash(b"remaining").as_bytes())
            },
            StdFdKind::RegularFile {
                content_blake3: None
            },
            StdFdKind::DevNull,
        ]
    );
    assert_eq!(req.umask, 0o027);
    // SIGUSR1 is signal 10 and SIGPIPE signal 13 on x86-64 and arm64.
    assert_eq!(req.ignored_signals & (1 << 9 | 1 << 12), 1 << 9);
    // RLIMIT_NOFILE is resource 7 on x86-64 and arm64.
    let nofile = req.rlimits.iter().find(|limit| limit.resource == 7);
    assert_eq!(nofile.expect("RLIMIT_NOFILE").soft, 64);
    assert_eq!(req.page_size as usize, rustix::param::page_size());
}

#[tokio::test(flavor = "multi_thread")]
async fn gate_m12_wrapper_shell_and_unreachable_agent_run_the_original_binary_locally() {
    let h = harness(7);

    // A registered wrapper shell is never offloaded: the agent declines, the stub execs the
    // original binary through its exec fd and its own exit code (5) comes back.
    let out = run_stub(&h, &h.socket, &["/bin/sh", "-c", "exit 5"]).await;
    assert_eq!(
        out.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // With no agent listening the stub still runs the binary instead of failing the exec.
    let missing = h.socket.with_file_name("absent.sock");
    let out = run_stub(&h, &missing, &["/bin/sh", "-c", "exit 6"]).await;
    assert_eq!(out.status.code(), Some(6));
    assert!(String::from_utf8_lossy(&out.stderr).contains("agent unavailable"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_that_inherits_a_descriptor_runs_locally_and_any_other_is_offloaded() {
    let h = harness(7);
    // `false` exits with 1 when it runs here. A shell opens its redirections without close-on-exec, so the command gets them.
    for (redirections, expected) in [
        ("", 7),
        ("exec 3</dev/null;", 1),
        ("exec 100</dev/null;", 1),
        ("exec 3</dev/null 3<&-;", 7),
    ] {
        let mut shell = with_standard_descriptors("bash");
        shell
            .args([
                "-c",
                &format!("{redirections} exec \"$0\" --direct /bin/false"),
            ])
            .arg(&h.stub)
            .env("FABRIC_STUB_SOCK", &h.socket);
        let out = tokio::task::spawn_blocking(move || shell.output().expect("run stub"))
            .await
            .expect("join");
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{redirections:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// A process that has `executable` as its standard input and no descriptor above standard error.
struct Sleeper(std::process::Child);

impl Sleeper {
    fn start(executable: std::fs::File) -> Self {
        let mut child = with_standard_descriptors("bash")
            .args(["-c", "echo ready; exec sleep 600"])
            .stdin(Stdio::from(executable))
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn");
        let mut ready = [0; 6];
        child
            .stdout
            .as_mut()
            .expect("stdout")
            .read_exact(&mut ready)
            .expect("ready");
        Self(child)
    }

    fn context(&self) -> BprmExecContext {
        BprmExecContext::from_procfs(self.0.id(), 0, std::process::id(), "/usr/bin/rustc")
            .expect("procfs context")
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn gate_m12_bprm_context_is_read_from_the_live_process() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("command");
    std::fs::copy("/bin/true", &path).expect("copy");
    let sleeper = Sleeper::start(std::fs::File::open(&path).expect("open"));
    let plain = sleeper.context();
    assert_eq!(
        plain,
        BprmExecContext {
            binary_name: "/usr/bin/rustc".into(),
            ..BprmExecContext::default()
        }
    );

    for (mode, expected) in [(0o4755, true), (0o2755, true), (0o2745, false)] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let ctx = sleeper.context();
        assert_eq!(ctx.is_suid_or_sgid, expected, "{mode:o}");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    std::fs::remove_file(&path).expect("unlink");
    assert_eq!(
        sleeper.context(),
        BprmExecContext {
            executable_unlinked: true,
            ..plain
        }
    );
}

/// `producer | consumer` with the pipe held only by the two halves.
fn pipeline() -> (
    std::process::Child,
    std::process::Child,
    std::process::ChildStdin,
) {
    let mut producer = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("producer");
    let feed = producer.stdin.take().expect("producer stdin");
    let pipe_read: OwnedFd = producer.stdout.take().expect("producer stdout").into();
    let consumer = Command::new("cat")
        .stdin(Stdio::from(pipe_read))
        .stdout(Stdio::piped())
        .spawn()
        .expect("consumer");
    (producer, consumer, feed)
}

#[tokio::test(flavor = "multi_thread")]
async fn gate_m12_pipefs_cutthrough_upgrades_only_when_each_half_has_one_holder() {
    let (mut producer, mut consumer, feed) = pipeline();
    let writer = (producer.id(), 1);
    let reader = (consumer.id(), 0);

    let inode = pipe_inode_of(writer.0, writer.1).expect("writer pipe inode");
    assert_eq!(
        inode,
        pipe_inode_of(reader.0, reader.1).expect("reader pipe inode")
    );
    let holders = pipe_holders(inode, Coverage::Visible).expect("holders");
    assert_eq!(
        holders
            .iter()
            .map(|h| (h.pid, h.fd, h.end))
            .collect::<Vec<_>>(),
        {
            let mut expected = vec![
                (writer.0, writer.1, PipeEnd::Write),
                (reader.0, reader.1, PipeEnd::Read),
            ];
            expected.sort();
            expected
        }
    );

    let clean = inspect_pipeline(writer, reader, Coverage::Visible, 100, 400).expect("inspect");
    assert_eq!(
        (
            clean.i_pipe_readers,
            clean.i_pipe_writers,
            clean.file_ref_count
        ),
        (1, 1, 1)
    );
    assert!(clean.kcmp_file_equal && clean.ns_match && clean.same_direction);
    assert_eq!(
        evaluate_pipefs_cutthrough(&clean),
        PipefsCutThroughDecision::UpgradeDirectBToC
    );

    // A cheaper relayed path keeps the relay even for a clean pipe.
    let dear = inspect_pipeline(writer, reader, Coverage::Visible, 900, 400).expect("inspect");
    assert!(matches!(
        evaluate_pipefs_cutthrough(&dear),
        PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::DirectPathMoreExpensive { .. })
    ));

    drop(feed);
    let _ = producer.wait();
    let _ = consumer.wait();
}

#[tokio::test(flavor = "multi_thread")]
async fn gate_m12_pipefs_cutthrough_is_refused_when_a_third_descriptor_aliases_a_half() {
    let mut producer = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("producer");
    let feed = producer.stdin.take().expect("feed");
    let pipe_read: OwnedFd = producer.stdout.take().expect("pipe").into();
    // The test process keeps a duplicate of the read end, as a `dup()` or forked holder would.
    let spare = pipe_read.try_clone().expect("dup");
    let mut consumer = Command::new("cat")
        .stdin(Stdio::from(pipe_read))
        .stdout(Stdio::piped())
        .spawn()
        .expect("consumer");

    let me = std::process::id();
    let inspection = inspect_pipeline(
        (producer.id(), 1),
        (consumer.id(), 0),
        Coverage::Visible,
        100,
        400,
    )
    .expect("inspect");
    assert_eq!(
        inspection.i_pipe_readers, 2,
        "consumer plus the duplicate in pid {me}"
    );
    assert_eq!(inspection.file_ref_count, 2);
    assert!(!inspection.kcmp_file_equal);
    assert!(matches!(
        evaluate_pipefs_cutthrough(&inspection),
        PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::MultiReaderOrWriter {
            readers: 2,
            ..
        })
    ));
    assert!(spare.as_raw_fd() >= 0);

    drop(feed);
    drop(spare);
    let _ = producer.wait();
    let mut sink = Vec::new();
    let _ = consumer.stdout.take().map(|mut s| s.read_to_end(&mut sink));
    let _ = consumer.wait();
}

#[test]
fn gate_m12_complete_coverage_fails_closed_when_a_process_cannot_be_listed() {
    if rustix::process::getuid().is_root() {
        return;
    }
    // pid 1's descriptors are unreadable to an unprivileged reader, so a scan that must cover
    // every process errors instead of returning a possibly smaller holder set.
    let err =
        pipe_holders(1, Coverage::Complete).expect_err("unreadable process must fail the scan");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}
