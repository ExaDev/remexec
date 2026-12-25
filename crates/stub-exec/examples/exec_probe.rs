//! Helper of `tests/exec_intercept_live.rs`: a program that execs others in awkward states, and that reports what an exec gave it, as a command or in the place of the stub.
#![allow(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::io::{Error, Read};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    use fabric_stub_exec::intercept;

    pub fn main() {
        let in_stub = intercept::flags(None)
            .expect("flags")
            .is_some_and(|f| f.in_stub);
        if in_stub {
            report("stub");
            println!("stub.child_flags={}", flags_of_a_child());
            let mut hold = Vec::new();
            if std::env::var_os("PROBE_HOLD").is_some() {
                println!("stub.holds");
                std::io::stdin().read_to_end(&mut hold).expect("stdin");
            }
            return;
        }
        let args: Vec<OsString> = std::env::args_os().collect();
        match args.get(1).and_then(|a| a.to_str()) {
            Some("report") => report("local"),
            Some("flags") => println!("{}", flags()),
            Some("run") => {
                // The test arms this process while it waits.
                let mut go = [0];
                std::io::stdin().read_exact(&mut go).expect("go");
                run(args[2].to_str().expect("state"), &args[3..]);
            }
            other => panic!("unknown command {other:?}"),
        }
    }

    fn flags() -> String {
        match intercept::flags(None).expect("flags") {
            None => "unsupported".into(),
            Some(f) => format!(
                "armed={} skip_next={} in_stub={}",
                f.intercept_armed, f.skip_next_exec, f.in_stub
            ),
        }
    }

    fn flags_of_a_child() -> String {
        let (mut reader, writer) = std::io::pipe().expect("pipe");
        // SAFETY: this process has one thread, so the child can run any code.
        if unsafe { libc::fork() } == 0 {
            std::io::Write::write_all(&mut &writer, flags().as_bytes()).expect("write");
            // SAFETY: ends the child without the exit handlers of the parent.
            unsafe { libc::_exit(0) };
        }
        drop(writer);
        let mut text = String::new();
        reader.read_to_string(&mut text).expect("read");
        text
    }

    fn auxv(key: libc::c_ulong) -> libc::c_ulong {
        // SAFETY: reads a value that the kernel passed at the start of the process.
        unsafe { libc::getauxval(key) }
    }

    fn report(who: &str) {
        let status = std::fs::read_to_string("/proc/self/status").expect("status");
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(":\t"))
                .expect("field")
                .to_string()
        };
        // SAFETY: AT_EXECFN points to a string that lives as long as the process.
        let execfn = unsafe { CStr::from_ptr(auxv(libc::AT_EXECFN) as *const libc::c_char) };
        println!("{who}.argv={:?}", std::env::args_os().collect::<Vec<_>>());
        let environment = std::fs::read("/proc/self/environ").expect("environ");
        println!("{who}.env={:?}", OsStr::from_bytes(&environment));
        println!("{who}.execfn={execfn:?}");
        println!("{who}.comm={}", field("Name"));
        println!("{who}.blocked={}", field("SigBlk"));
        println!("{who}.secure={}", auxv(libc::AT_SECURE));
        println!("{who}.at_flags={}", auxv(libc::AT_FLAGS));
        println!("{who}.cwd={:?}", std::env::current_dir().expect("cwd"));
        println!("{who}.flags={}", flags());
        let mut open: Vec<_> = std::fs::read_dir("/proc/self/fd")
            .expect("fd")
            .map(|e| e.expect("entry").path())
            .filter(|p| std::fs::read_link(p).is_ok_and(|l| !l.ends_with("fd")))
            .collect();
        open.sort();
        println!("{who}.fds={open:?}");
        if who == "stub" {
            let execfd = i32::try_from(auxv(libc::AT_EXECFD)).expect("execfd");
            // SAFETY: only reads the flags of a descriptor.
            let fd_flags = unsafe { libc::fcntl(execfd, libc::F_GETFD) };
            println!("stub.execfd_cloexec={}", fd_flags == libc::FD_CLOEXEC);
            let link = std::fs::read_link(format!("/proc/self/fd/{execfd}")).expect("execfd");
            println!("stub.execfd={}", link.display());
        }
    }

    fn check(result: libc::c_int, what: &str) {
        assert!(result >= 0, "{what}: {}", Error::last_os_error());
    }

    fn c_strings(args: &[OsString]) -> Vec<CString> {
        args.iter()
            .map(|a| CString::new(a.clone().into_vec()).expect("nul"))
            .collect()
    }

    fn exec(args: &[OsString]) -> ! {
        let argv = c_strings(args);
        let Err(error) = nix::unistd::execv(&argv[0], &argv);
        eprintln!("exec {args:?}: {error}");
        std::process::exit(99);
    }

    extern "C" fn wait_for_the_end_of_the_parent(_: *mut libc::c_void) -> libc::c_int {
        // SAFETY: neither call touches memory.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            libc::pause()
        }
    }

    extern "C" fn exec_in_clone(args: *mut libc::c_void) -> libc::c_int {
        // SAFETY: `clone_with` got a pointer to the arguments, and the parent waits for the exec.
        let args = unsafe { &*args.cast::<&[OsString]>() };
        exec(args)
    }

    /// Start a task that shares what `shared` names, and return its pid.
    fn clone_with(
        shared: libc::c_int,
        run: extern "C" fn(*mut libc::c_void) -> libc::c_int,
        argument: *mut libc::c_void,
    ) -> libc::pid_t {
        const STACK: usize = 1 << 20;
        let stack: &mut [u128] = Vec::leak(vec![0; STACK / size_of::<u128>()]);
        // SAFETY: the stack is never freed, and the end of it is aligned.
        let pid = unsafe {
            libc::clone(
                run,
                stack.as_mut_ptr_range().end.cast(),
                shared | libc::SIGCHLD,
                argument,
            )
        };
        check(pid, "clone");
        pid
    }

    fn exit_like(pid: libc::pid_t) -> ! {
        loop {
            let mut state = 0;
            // SAFETY: `state` outlives the calls, and `pid` is a child of this process.
            unsafe {
                check(libc::waitpid(pid, &mut state, 0), "waitpid");
                if libc::WIFEXITED(state) {
                    std::process::exit(libc::WEXITSTATUS(state));
                }
                assert!(libc::WIFSTOPPED(state), "child ended with {state:#x}");
                libc::ptrace(libc::PTRACE_CONT, pid, 0, 0);
            }
        }
    }

    /// Bring this process into `state`, and exec `args` in it.
    fn run(state: &str, args: &[OsString]) -> ! {
        // SAFETY: the calls below change the state of this process only, which has one thread, and every pointer outlives its call.
        unsafe {
            match state.split_once('=').unwrap_or((state, "")) {
                ("plain", _) => {}
                ("skip-next", _) => intercept::skip_next().expect("skip_next"),
                ("ptrace", _) => {
                    let pid = libc::fork();
                    if pid != 0 {
                        exit_like(pid);
                    }
                    check(
                        libc::c_int::try_from(libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0))
                            .expect("ptrace"),
                        "ptrace",
                    );
                }
                ("threads", _) => {
                    std::thread::spawn(|| loop {
                        std::thread::park();
                    });
                }
                ("shared", what) => {
                    let shared = match what {
                        "files" => libc::CLONE_FILES,
                        "fs" => libc::CLONE_FS,
                        "mm" => libc::CLONE_VM,
                        _ => panic!("shared {what}"),
                    };
                    clone_with(shared, wait_for_the_end_of_the_parent, std::ptr::null_mut());
                }
                ("vfork", _) => {
                    let mut argument = args;
                    exit_like(clone_with(
                        libc::CLONE_VM | libc::CLONE_VFORK,
                        exec_in_clone,
                        (&raw mut argument).cast(),
                    ));
                }
                ("no-new-privs", _) => {
                    check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "nnp");
                }
                ("securebits", bits) => {
                    let bits: libc::c_ulong = bits.parse().expect("bits");
                    check(libc::prctl(libc::PR_SET_SECUREBITS, bits), "securebits");
                }
                ("seccomp", _) => {
                    let mut allow = libc::sock_filter {
                        code: 0x06, // BPF_RET | BPF_K
                        jt: 0,
                        jf: 0,
                        k: libc::SECCOMP_RET_ALLOW,
                    };
                    let program = libc::sock_fprog {
                        len: 1,
                        filter: &raw mut allow,
                    };
                    check(
                        libc::prctl(
                            libc::PR_SET_SECCOMP,
                            libc::SECCOMP_MODE_FILTER,
                            &raw const program,
                        ),
                        "seccomp",
                    );
                }
                ("unshare", what) => {
                    let namespace = match what {
                        "net" => libc::CLONE_NEWNET,
                        "user" => libc::CLONE_NEWUSER,
                        _ => panic!("unshare {what}"),
                    };
                    check(libc::unshare(namespace), "unshare");
                }
                ("chroot", dir) => std::os::unix::fs::chroot(dir).expect("chroot"),
                ("nofile", _) => {
                    let limit = libc::rlimit {
                        rlim_cur: 3,
                        rlim_max: 3,
                    };
                    check(
                        libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit),
                        "rlimit",
                    );
                }
                ("uid", uid) => {
                    let uid = uid.parse().expect("uid");
                    check(libc::setgroups(0, std::ptr::null()), "setgroups");
                    check(libc::setresgid(uid, uid, uid), "setresgid");
                    check(libc::setresuid(uid, uid, uid), "setresuid");
                }
                ("descriptor", unlink) => {
                    let file = std::fs::File::open(&args[0]).expect("open");
                    if unlink == "unlink" {
                        std::fs::remove_file(&args[0]).expect("unlink");
                    }
                    let argv = c_strings(args);
                    let env = c_strings(
                        &std::env::vars_os()
                            .map(|(k, v)| {
                                let mut entry = k;
                                entry.push("=");
                                entry.push(v);
                                entry
                            })
                            .collect::<Vec<_>>(),
                    );
                    let Err(error) = nix::unistd::fexecve(&file, &argv, &env);
                    panic!("fexecve {}: {error}", file.as_raw_fd());
                }
                (kind @ ("inherit" | "close-on-exec"), number) => {
                    let number: libc::c_int = number.parse().expect("descriptor");
                    let file = std::fs::File::open("/dev/null").expect("open");
                    let flags = if kind == "inherit" {
                        0
                    } else {
                        libc::O_CLOEXEC
                    };
                    // `dup3` refuses two equal numbers, and the first free one can be `number`.
                    let spare = libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, number + 1);
                    check(spare, "dupfd");
                    drop(file);
                    check(libc::dup3(spare, number, flags), "dup3");
                }
                ("blocked-signal", _) => {
                    let mut set = std::mem::zeroed();
                    libc::sigemptyset(&raw mut set);
                    libc::sigaddset(&raw mut set, libc::SIGUSR2);
                    check(
                        libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut()),
                        "sigprocmask",
                    );
                }
                (other, _) => panic!("unknown state {other}"),
            }
        }
        exec(args)
    }
}
