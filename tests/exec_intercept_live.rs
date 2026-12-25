//! The guest kernel patch in `kernel/exec-intercept.patch`, against its model in `src/bprm.rs`, the real stub and the real agent. The kernel keeps one session, so the tests take turns.
//!
//! Run as root on a kernel with the patch, with these files in `EXEC_LIVE_DIR`: `stub` (`fabric-stub-exec`) and `probe` (its example `exec_probe`), both static, and a static `busybox`. CI does so in a virtual machine:
//! `cargo test --test exec_intercept_live -- --ignored`.
#![cfg(target_os = "linux")]

mod common;

use std::collections::BTreeMap;
use std::fs::{File, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};

use common::{agent_config, FixedExitRunner};
use fabric_stub_exec::intercept;
use remexec::{
    BprmExecContext, BprmInterceptor, InterceptDecision, InterceptFlags, StubAgent,
    StubAgentConfig, StubHandoffRequest,
};
use tokio::net::UnixListener;
use tokio::runtime::Runtime;

/// Exit code of every command that the agent accepts.
const REMOTE: i32 = 7;
/// Exit code of the command when it runs locally.
const LOCAL: i32 = 5;
const UNPRIVILEGED: u32 = 1000;

static KERNEL_SESSION: Mutex<()> = Mutex::new(());

/// The programs of one test, each with an inode of its own, below a directory that every user can enter.
struct Programs {
    dir: tempfile::TempDir,
    stub: PathBuf,
    probe: PathBuf,
    /// A copy of the probe that is registered as a wrapper.
    wrapper: PathBuf,
    /// A shell that is no wrapper. The agent knows wrappers by their names, so this one has a name that is not among them.
    shell: PathBuf,
    _turn: MutexGuard<'static, ()>,
}

fn programs() -> Programs {
    let turn = KERNEL_SESSION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let source = PathBuf::from(std::env::var_os("EXEC_LIVE_DIR").expect("EXEC_LIVE_DIR"));
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).expect("chmod");
    let copy = |from: &str, to: &str| {
        let path = dir.path().join(to);
        std::fs::copy(source.join(from), &path).expect("copy");
        std::fs::set_permissions(&path, Permissions::from_mode(0o755)).expect("chmod");
        path
    };
    let programs = Programs {
        stub: copy("stub", "stub"),
        probe: copy("probe", "probe"),
        wrapper: copy("probe", "wrapper"),
        shell: copy("busybox", "ash"),
        dir,
        _turn: turn,
    };
    let open = |path: &Path| File::open(path).expect("open");
    intercept::set_stub(open(&programs.stub).as_fd()).expect("set_stub");
    intercept::add_wrapper(open(&programs.wrapper).as_fd()).expect("add_wrapper");
    programs
}

/// An agent that accepts every command and reports [`REMOTE`].
struct Agent {
    agent: Arc<StubAgent<FixedExitRunner>>,
    socket: PathBuf,
    _runtime: Runtime,
}

impl Agent {
    fn start(programs: &Programs, session_pid: u32) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_io()
            .build()
            .expect("runtime");
        let socket = programs.dir.path().join("agent.sock");
        let listener = {
            let _context = runtime.enter();
            UnixListener::bind(&socket).expect("bind")
        };
        std::fs::set_permissions(&socket, Permissions::from_mode(0o777)).expect("chmod");
        let config = StubAgentConfig {
            session_pid,
            require_in_stub: true,
            ..agent_config()
        };
        let agent = StubAgent::new(FixedExitRunner(REMOTE), config);
        runtime.spawn(Arc::clone(&agent).serve(listener));
        Self {
            agent,
            socket,
            _runtime: runtime,
        }
    }

    fn handled(&self) -> Vec<StubHandoffRequest> {
        self.agent.handled()
    }
}

/// `probe run STATE ARGS`, waiting to be armed. The environment names the socket of `agent`, or one that nobody serves.
fn launcher(programs: &Programs, agent: Option<&Agent>, state: &str, args: &[&str]) -> Command {
    let mut command = Command::new(&programs.probe);
    let socket = agent.map_or_else(|| programs.dir.path().join("absent"), |a| a.socket.clone());
    command
        .args(["run", state])
        .args(args)
        .env_clear()
        .env("FABRIC_STUB_SOCK", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn go(child: &mut Child) {
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"g")
        .expect("go");
}

/// Exit code, standard output and standard error of a launcher that is armed and in the session.
fn run_armed(mut command: Command) -> (Option<i32>, String, String) {
    let mut child = command.spawn().expect("spawn");
    intercept::begin_session(child.id()).expect("begin_session");
    go(&mut child);
    finish(child)
}

fn finish(child: Child) -> (Option<i32>, String, String) {
    let output = child.wait_with_output().expect("wait");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn text(path: &Path) -> &str {
    path.to_str().expect("utf8")
}

type Edit = fn(&mut BprmExecContext);

/// States that the launcher enters before the exec, with what the model has to know about them.
fn states(jail: &str) -> Vec<(String, Edit)> {
    let mut states: Vec<(String, Edit)> = vec![
        ("plain".into(), |_| {}),
        ("vfork".into(), |c| {
            c.mm_users = 2;
            c.vfork_done = true;
        }),
        ("skip-next".into(), |c| c.skip_next_exec = true),
        ("ptrace".into(), |c| c.ptraced = true),
        ("threads".into(), |c| c.multi_threaded = true),
        ("shared=files".into(), |c| c.files_count = 2),
        ("shared=fs".into(), |c| c.fs_users = 2),
        ("shared=mm".into(), |c| c.mm_users = 2),
        ("no-new-privs".into(), |c| c.no_new_privs = true),
        ("seccomp".into(), |c| c.has_seccomp = true),
        ("unshare=net".into(), |c| c.nsproxy_differs = true),
        ("unshare=user".into(), |c| c.user_ns_differs = true),
        (format!("chroot={jail}"), |c| c.root_differs = true),
        ("nofile".into(), |c| c.rlimit_nofile_exhausted = true),
        ("inherit=3".into(), |c| c.inherits_descriptor = true),
        ("close-on-exec=3".into(), |_| {}),
        (format!("uid={UNPRIVILEGED}"), |_| {}),
    ];
    // Every securebit that is defined, apart from SECBIT_KEEP_CAPS, which an exec clears.
    for bit in [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11] {
        states.push((format!("securebits={}", 1 << bit), |c| c.securebits = 1));
    }
    states
}

fn decide(name: &Path, edit: Edit) -> InterceptDecision {
    let mut ctx = BprmExecContext {
        binary_name: text(name).into(),
        ..BprmExecContext::default()
    };
    edit(&mut ctx);
    BprmInterceptor::default().evaluate_exec(&ctx)
}

/// A second name for the root directory: the same inode, reached through another mount.
struct Jail(tempfile::TempDir);

impl Jail {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let bound = Command::new("mount")
            .args(["-o", "bind", "/"])
            .arg(dir.path())
            .status();
        assert!(bound.expect("mount").success());
        Self(dir)
    }

    fn path(&self) -> &str {
        text(self.0.path())
    }
}

impl Drop for Jail {
    fn drop(&mut self) {
        let unmounted = Command::new("umount").arg(self.0.path()).status();
        assert!(unmounted.expect("umount").success());
    }
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn the_kernel_redirects_exactly_what_the_model_redirects() {
    let programs = programs();
    let agent = Agent::start(&programs, std::process::id());
    let jail = Jail::new();
    let script = format!("exit {LOCAL}");
    for (state, edit) in states(jail.path()) {
        let command = launcher(
            &programs,
            Some(&agent),
            &state,
            &[text(&programs.shell), "-c", &script],
        );
        let expected = match decide(Path::new("command"), edit) {
            InterceptDecision::RedirectToStub { .. } => REMOTE,
            InterceptDecision::RunLocal { .. } => LOCAL,
        };
        let (code, _, stderr) = run_armed(command);
        assert_eq!(code, Some(expected), "{state}: {stderr}");
        println!("{state}: {code:?}");
    }
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn a_wrapper_keeps_the_flag_exactly_when_the_model_does() {
    let programs = programs();
    let jail = Jail::new();
    for (state, edit) in states(jail.path()) {
        // `flags` opens no descriptor, so it also works at the limit of open files.
        let command = launcher(&programs, None, &state, &[text(&programs.wrapper), "flags"]);
        let expected = decide(Path::new("sh"), edit).flags_after();
        let (code, stdout, stderr) = run_armed(command);
        assert_eq!(
            stdout.trim(),
            format!(
                "armed={} skip_next={} in_stub={}",
                expected.intercept_armed, expected.skip_next_exec, expected.in_stub
            ),
            "{state}: {code:?} {stderr}"
        );
        println!("{state}: {}", stdout.trim());
    }
}

/// `VFS_CAP_REVISION_2` with `CAP_NET_RAW` permitted and effective.
const NET_RAW: [u8; 20] = [
    1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn a_binary_that_raises_privilege_or_that_nobody_can_open_runs_locally() {
    let programs = programs();
    let agent = Agent::start(&programs, std::process::id());
    let script = format!("exit {LOCAL}");
    let exec = |state: &str, path: &Path| {
        let args = [text(path), "-c", &script];
        let (code, _, stderr) = run_armed(launcher(&programs, Some(&agent), state, &args));
        code.unwrap_or_else(|| panic!("{state}: {stderr}"))
    };
    let copy = |mode: u32| {
        let path = programs
            .dir
            .path()
            .join(format!("mode-{mode:o}"))
            .join("ash");
        std::fs::create_dir(path.parent().expect("parent")).expect("mkdir");
        std::fs::copy(&programs.shell, &path).expect("copy");
        std::fs::set_permissions(&path, Permissions::from_mode(mode)).expect("chmod");
        path
    };
    let user = format!("uid={UNPRIVILEGED}");
    assert_eq!(exec(&user, &copy(0o755)), REMOTE);
    assert_eq!(exec(&user, &copy(0o4755)), LOCAL, "setuid");
    assert_eq!(exec(&user, &copy(0o2755)), LOCAL, "setgid");
    assert_eq!(exec(&user, &copy(0o2745)), REMOTE, "mandatory locking");
    assert_eq!(exec(&user, &copy(0o711)), LOCAL, "unreadable");

    let capable = copy(0o555);
    assert_eq!(exec(&user, &capable), REMOTE);
    rustix::fs::setxattr(
        &capable,
        "security.capability",
        &NET_RAW,
        rustix::fs::XattrFlags::empty(),
    )
    .expect("setxattr");
    assert_eq!(exec(&user, &capable), LOCAL, "file capabilities");

    let removed = copy(0o750);
    assert_eq!(exec("descriptor", &removed), REMOTE);
    assert_eq!(exec("descriptor=unlink", &removed), LOCAL);
    // The stub itself runs in place: a redirect would hand the stub to the stub.
    let args = [
        text(&programs.stub),
        "--direct",
        text(&programs.shell),
        "-c",
        &script,
    ];
    let (code, _, stderr) = run_armed(launcher(&programs, None, "plain", &args));
    assert_eq!(code, Some(LOCAL), "{stderr}");
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn a_command_that_inherits_a_descriptor_never_reaches_the_stub() {
    let programs = programs();
    let agent = Agent::start(&programs, std::process::id());
    let script = format!("exit {LOCAL}");
    // 63 and 64 are on both sides of the first word of the descriptor table.
    for number in [3, 63, 64, 100] {
        for (kind, expected, handoffs) in [("inherit", LOCAL, 0), ("close-on-exec", REMOTE, 1)] {
            let state = format!("{kind}={number}");
            let before = agent.handled().len();
            let args = [text(&programs.shell), "-c", &script];
            let (code, _, stderr) = run_armed(launcher(&programs, Some(&agent), &state, &args));
            assert_eq!(code, Some(expected), "{state}: {stderr}");
            assert_eq!(agent.handled().len() - before, handoffs, "{state}");
        }
    }
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn the_agent_gets_the_command_that_the_caller_asked_for() {
    let programs = programs();
    let agent = Agent::start(&programs, std::process::id());
    let mut command = launcher(
        &programs,
        Some(&agent),
        "plain",
        &[text(&programs.shell), "--direct", "", "two words"],
    );
    command.env("TRACEPARENT", "00-1-2-01").current_dir("/proc");
    let (code, stdout, stderr) = run_armed(command);
    assert_eq!((code, stdout.as_str()), (Some(REMOTE), ""), "{stderr}");
    assert_eq!(stderr, "");

    let [request]: [StubHandoffRequest; 1] =
        agent.handled().try_into().expect("exactly one handoff");
    assert_eq!(
        request.argv,
        [text(&programs.shell), "--direct", "", "two words"]
    );
    assert_eq!(request.traceparent.as_deref(), Some("00-1-2-01"));
    assert_eq!(request.cwd, "/proc");
    assert!(request.fd_cloexec_verified);
    let binary = std::fs::read(&programs.shell).expect("read");
    assert_eq!(request.binary_blake3, blake3::hash(&binary).as_bytes());

    // The binary and the stub are free to be written again.
    for path in [&programs.shell, &programs.stub] {
        File::options().append(true).open(path).expect("writable");
    }

    // A stub that the kernel did not start proves nothing about its binary.
    let direct = Command::new(&programs.stub)
        .arg("--direct")
        .arg(&programs.shell)
        .args(["-c", &format!("exit {LOCAL}")])
        .env("FABRIC_STUB_SOCK", &agent.socket)
        .status()
        .expect("stub");
    assert_eq!(direct.code(), Some(LOCAL));
}

/// The lines `PREFIX.KEY=VALUE` of a report.
fn report(output: &str, prefix: &str) -> BTreeMap<String, String> {
    output
        .lines()
        .filter_map(|l| l.strip_prefix(prefix)?.strip_prefix('.')?.split_once('='))
        .map(|(key, value)| (key.into(), value.into()))
        .collect()
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn a_redirect_marks_the_task_and_leaves_its_environment_alone() {
    let programs = programs();
    intercept::set_stub(File::open(&programs.probe).expect("open").as_fd()).expect("set_stub");
    let target = text(&programs.shell);
    let mut command = launcher(&programs, None, "blocked-signal", &[target, "one"]);
    command.env_clear().env("ONLY", "variable");
    let (code, stdout, stderr) = run_armed(command);
    assert_eq!(code, Some(0), "{stderr}");
    let stub = report(&stdout, "stub");
    let get = |key: &str| stub.get(key).map(String::as_str);
    // `FABRIC_IN_STUB=1` in here would make the stub skip the handoff.
    assert_eq!(get("env"), Some(r#""ONLY=variable\0""#), "{stdout}");
    assert_eq!(get("argv"), Some(format!("[{target:?}, \"one\"]").as_str()));
    assert_eq!(get("execfn"), Some(format!("{target:?}").as_str()));
    assert_eq!(get("comm"), Some("ash"));
    // SIGUSR2 is signal 12.
    assert_eq!(get("blocked"), Some("0000000000000800"));
    assert_eq!(get("secure"), Some("0"));
    assert_eq!(get("at_flags"), Some("0"));
    assert_eq!(get("execfd"), Some(target));
    assert_eq!(get("execfd_cloexec"), Some("true"));
    assert_eq!(
        get("flags"),
        Some("armed=false skip_next=false in_stub=true")
    );
    assert_eq!(
        get("child_flags"),
        Some("armed=false skip_next=false in_stub=false")
    );
}

/// Run `args` in `state` twice, without the hook and through a stub that gets no agent, and return both reports.
fn natively_and_through_the_stub(
    programs: &Programs,
    state: &str,
    args: &[&str],
) -> [BTreeMap<String, String>; 2] {
    let command = || {
        let mut command = launcher(programs, None, state, args);
        command.env("ONLY", "variable").current_dir("/proc");
        command
    };
    let mut native = command().spawn().expect("spawn");
    go(&mut native);
    let native = finish(native);
    let stubbed = run_armed(command());
    assert_eq!(native.0, Some(0), "{}", native.2);
    assert_eq!(native.2, "");
    assert_eq!(stubbed.0, Some(0), "{}", stubbed.2);
    // Proof that the second run went through the stub.
    assert!(stubbed.2.contains("agent unavailable"), "{}", stubbed.2);
    [native, stubbed].map(|(_, stdout, _)| {
        let report = report(&stdout, "local");
        assert!(!report.is_empty(), "{stdout}");
        report
    })
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn a_binary_that_the_stub_runs_locally_sees_what_it_sees_without_the_hook() {
    let programs = programs();
    let probe = text(&programs.probe);
    for state in ["plain", "vfork", "blocked-signal", "descriptor"] {
        let args = [probe, "report", "", "two words"];
        let [native, stubbed] = natively_and_through_the_stub(&programs, state, &args);
        assert_eq!(stubbed, native, "{state}");
    }

    // The kernel redirects the interpreter of a script, which keeps the name of the script.
    let script = programs.dir.path().join("a-script");
    std::fs::write(&script, format!("#!{probe} report\n")).expect("write");
    std::fs::set_permissions(&script, Permissions::from_mode(0o755)).expect("chmod");
    let [native, stubbed] =
        natively_and_through_the_stub(&programs, "plain", &[text(&script), "argument"]);
    assert_eq!(stubbed, native);
    assert_eq!(native["comm"], "a-script");
}

/// Run `command` armed with the probe as the stub, and call `look` while the stub waits.
fn while_a_stub_waits(mut command: Command, look: impl FnOnce(u32)) {
    let mut child = command.env("PROBE_HOLD", "1").spawn().expect("spawn");
    intercept::begin_session(child.id()).expect("begin_session");
    go(&mut child);
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    assert!(
        lines.any(|l| l.expect("line") == "stub.holds"),
        "the stub never started"
    );
    look(child.id());
    drop(child.stdin.take());
    // Read to the end, or the stub could block on a full pipe.
    lines.for_each(drop);
    assert!(child.wait().expect("wait").success());
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn only_a_privileged_process_can_look_into_a_stub() {
    let programs = programs();
    intercept::set_stub(File::open(&programs.probe).expect("open").as_fd()).expect("set_stub");
    let user = format!("uid={UNPRIVILEGED}");
    // The same user reads `/proc/PID/environ`, which takes the right to trace the process.
    let can_read = |pid: u32| {
        let mut reader = launcher(
            &programs,
            None,
            &user,
            &[
                text(&programs.shell),
                "-c",
                &format!("exec 3< /proc/{pid}/environ"),
            ],
        )
        .spawn()
        .expect("spawn");
        go(&mut reader);
        finish(reader).0 == Some(0)
    };

    let command = launcher(&programs, None, &user, &[text(&programs.shell)]);
    while_a_stub_waits(command, |pid| {
        assert_eq!(
            intercept::flags(Some(pid)).expect("flags"),
            Some(InterceptFlags {
                intercept_armed: false,
                skip_next_exec: false,
                in_stub: true,
            })
        );
        assert!(std::fs::read(format!("/proc/{pid}/environ")).is_ok());
        assert!(!can_read(pid), "a stub can be traced");
        // The stub is executing, so nobody can write to it.
        let busy = File::options().append(true).open(&programs.probe);
        assert_eq!(
            busy.expect_err("text file busy").raw_os_error(),
            Some(rustix::io::Errno::TXTBSY.raw_os_error())
        );
    });

    let mut ordinary = launcher(
        &programs,
        None,
        &user,
        &[text(&programs.shell), "-c", "echo ready; read -r _"],
    )
    .spawn()
    .expect("spawn");
    go(&mut ordinary);
    let mut ready = [0; 6];
    ordinary
        .stdout
        .as_mut()
        .expect("stdout")
        .read_exact(&mut ready)
        .expect("ready");
    assert!(can_read(ordinary.id()), "the check itself is broken");
    drop(ordinary.stdin.take());
    ordinary.wait().expect("wait");
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn setting_up_a_session_takes_privilege_and_an_executable_file() {
    let programs = programs();
    let errno = |result: std::io::Result<()>| result.expect_err("error").raw_os_error();
    let null = File::open("/dev/null").expect("open");
    assert_eq!(
        errno(intercept::set_stub(null.as_fd())),
        Some(rustix::io::Errno::INVAL.raw_os_error())
    );
    let plain = programs.dir.path().join("plain");
    std::fs::write(&plain, "text").expect("write");
    std::fs::set_permissions(&plain, Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(
        errno(intercept::add_wrapper(
            File::open(&plain).expect("open").as_fd()
        )),
        Some(rustix::io::Errno::ACCESS.raw_os_error())
    );
    // The last pid that the kernel can assign is far above any that is in use here.
    assert_eq!(
        errno(intercept::begin_session(4_194_303)),
        Some(rustix::io::Errno::SRCH.raw_os_error())
    );

    // A thread has credentials of its own, so only that one gives up its capabilities.
    let binary = File::open(&programs.probe).expect("open");
    let denied = std::thread::spawn(move || {
        rustix::thread::set_capabilities(
            None,
            rustix::thread::CapabilitySets {
                effective: rustix::thread::CapabilitySet::empty(),
                permitted: rustix::thread::CapabilitySet::empty(),
                inheritable: rustix::thread::CapabilitySet::empty(),
            },
        )
        .expect("drop capabilities");
        [
            intercept::set_stub(binary.as_fd()),
            intercept::add_wrapper(binary.as_fd()),
            intercept::begin_session(std::process::id()),
            intercept::flags(Some(1)).map(drop),
        ]
        .map(|r| r.expect_err("denied").raw_os_error())
    })
    .join()
    .expect("join");
    assert_eq!(denied, [Some(rustix::io::Errno::PERM.raw_os_error()); 4]);
}

#[test]
#[ignore = "needs root and the patched kernel; run with --ignored"]
fn a_shell_session_redirects_each_command_once() {
    let programs = programs();
    let agent = Agent::start(&programs, std::process::id());
    let shell = programs.dir.path().join("login").join("sh");
    std::fs::create_dir(shell.parent().expect("parent")).expect("mkdir");
    std::fs::copy(&programs.shell, &shell).expect("copy");
    intercept::add_wrapper(File::open(&shell).expect("open").as_fd()).expect("add_wrapper");
    // Each round is one command that goes to the agent, one that a missing file ends, and one nested shell that stays armed.
    const ROUNDS: usize = 100;
    let command = programs.shell.display();
    let nested = shell.display();
    let script = format!(
        "i=0; while [ $i -lt {ROUNDS} ]; do {command} a; [ $? = {REMOTE} ] || exit 1; {command}.absent 2>/dev/null; [ $? = 127 ] || exit 2; {nested} -c '{command} b; [ $? = {REMOTE} ]' || exit 3; i=$((i+1)); done"
    );
    let (code, _, stderr) = run_armed(launcher(
        &programs,
        Some(&agent),
        "plain",
        &[text(&shell), "-c", &script],
    ));
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(agent.handled().len(), 2 * ROUNDS);
}
