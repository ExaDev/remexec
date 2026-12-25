//! The exec state machine of the guest kernel hook: which `execve` it redirects, and what it leaves in the three flags of the task.

use remexec::{
    BprmExecContext, BprmInterceptor, BypassReason, InterceptDecision, InterceptFlags, ELF_MAGIC,
};

const ARMED: InterceptFlags = InterceptFlags {
    intercept_armed: true,
    skip_next_exec: false,
    in_stub: false,
};
const DISARMED: InterceptFlags = InterceptFlags {
    intercept_armed: false,
    ..ARMED
};

fn command() -> BprmExecContext {
    BprmExecContext::default()
}

fn wrapper() -> BprmExecContext {
    BprmExecContext {
        binary_name: "/bin/bash".into(),
        ..command()
    }
}

/// Why `ctx` runs locally, `None` for a redirect.
fn reason(ctx: &BprmExecContext) -> Option<BypassReason> {
    match BprmInterceptor::default().evaluate_exec(ctx) {
        InterceptDecision::RedirectToStub { .. } => None,
        InterceptDecision::RunLocal { reason, .. } => Some(reason),
    }
}

/// [`reason`], and the flags after the exec.
fn exec(ctx: &BprmExecContext) -> (Option<BypassReason>, InterceptFlags) {
    let decision = BprmInterceptor::default().evaluate_exec(ctx);
    (reason(ctx), decision.flags_after())
}

type Edit = fn(&mut BprmExecContext);

/// The privilege, namespace and ptrace gates.
const GATES: [(Edit, BypassReason); 10] = [
    (|c| c.ptraced = true, BypassReason::Ptraced),
    (|c| c.is_suid_or_sgid = true, BypassReason::SuidOrSgid),
    (|c| c.has_file_caps = true, BypassReason::FileCapabilities),
    (|c| c.secureexec = true, BypassReason::SecureExec),
    (|c| c.no_new_privs = true, BypassReason::NoNewPrivs),
    (|c| c.securebits = 1, BypassReason::Securebits),
    (|c| c.has_seccomp = true, BypassReason::SeccompActive),
    (
        |c| c.nsproxy_differs = true,
        BypassReason::NamespaceMismatch,
    ),
    (
        |c| c.user_ns_differs = true,
        BypassReason::NamespaceMismatch,
    ),
    (|c| c.root_differs = true, BypassReason::ChrootMismatch),
];

/// What stops a redirect without being a reason to distrust the program.
const HAZARDS: [(Edit, BypassReason); 11] = [
    (|c| c.load_elf_failed = true, BypassReason::LoadElfFailed),
    (
        |c| c.would_dump_unreadable = true,
        BypassReason::EnforceNondump,
    ),
    (
        |c| c.executable_unlinked = true,
        BypassReason::UnlinkedExecutable,
    ),
    (|c| c.multi_threaded = true, BypassReason::MultiThreaded),
    (|c| c.files_count = 2, BypassReason::SharedFilesTable),
    (|c| c.fs_users = 2, BypassReason::SharedFsStruct),
    (|c| c.mm_users = 2, BypassReason::SharedMm),
    (
        |c| c.rlimit_nofile_exhausted = true,
        BypassReason::RlimitNofileExhausted,
    ),
    (
        |c| c.inherits_descriptor = true,
        BypassReason::InheritedDescriptor,
    ),
    (|c| c.std_fd_o_append = true, BypassReason::StdFdOAppend),
    (
        |c| c.pr_set_mm_map_exe_fd = true,
        BypassReason::PrSetMmMapExeFd,
    ),
];

#[test]
fn a_redirect_enters_the_stub_and_disarms() {
    let decision = BprmInterceptor::default().evaluate_exec(&BprmExecContext {
        bprm_write_denied_released: true,
        ..command()
    });
    assert_eq!(
        decision,
        InterceptDecision::RedirectToStub {
            execfd_cloexec: true,
            set_in_stub: true,
            clear_intercept_armed: true,
            comm_from_dentry_zero: true,
            allow_write_access_restored: true,
        }
    );
    let (reason, flags) = exec(&command());
    assert_eq!(reason, None);
    assert_eq!(
        flags,
        InterceptFlags {
            intercept_armed: false,
            skip_next_exec: false,
            in_stub: true,
        }
    );
}

#[test]
fn every_gate_and_hazard_keeps_a_command_local_and_disarms_it() {
    for (edit, reason) in GATES.into_iter().chain(HAZARDS) {
        let mut ctx = command();
        edit(&mut ctx);
        assert_eq!(exec(&ctx), (Some(reason), DISARMED), "{reason:?}");
    }
}

#[test]
fn a_shared_mm_is_local_unless_the_parent_waits_in_vfork() {
    let shared = BprmExecContext {
        mm_users: 2,
        ..command()
    };
    assert_eq!(reason(&shared), Some(BypassReason::SharedMm));
    let vfork_child = BprmExecContext {
        vfork_done: true,
        ..shared
    };
    assert_eq!(reason(&vfork_child), None);
}

#[test]
fn any_securebit_keeps_the_exec_local() {
    // SECBIT_NOROOT, SECBIT_NO_SETUID_FIXUP, SECBIT_KEEP_CAPS and SECBIT_NO_CAP_AMBIENT_RAISE, each followed by its lock.
    for bit in 0..8 {
        let ctx = BprmExecContext {
            securebits: 1 << bit,
            ..command()
        };
        assert_eq!(reason(&ctx), Some(BypassReason::Securebits), "bit {bit}");
    }
}

#[test]
fn namespaces_and_the_root_directory_are_separate_predicates() {
    let cases: [(Edit, BypassReason); 3] = [
        (
            |c| c.nsproxy_differs = true,
            BypassReason::NamespaceMismatch,
        ),
        (
            |c| c.user_ns_differs = true,
            BypassReason::NamespaceMismatch,
        ),
        (|c| c.root_differs = true, BypassReason::ChrootMismatch),
    ];
    for (edit, expected) in cases {
        let mut ctx = command();
        edit(&mut ctx);
        assert_eq!(reason(&ctx), Some(expected));
    }
}

#[test]
fn a_registered_wrapper_stays_armed_through_a_hazard_and_loses_it_at_a_gate() {
    assert_eq!(
        exec(&wrapper()),
        (Some(BypassReason::WrapperShellPenetration), ARMED)
    );
    for (edit, reason) in HAZARDS {
        let mut ctx = wrapper();
        edit(&mut ctx);
        assert_eq!(
            exec(&ctx),
            (Some(BypassReason::WrapperShellPenetration), ARMED),
            "{reason:?}"
        );
    }
    for (edit, reason) in GATES {
        let mut ctx = wrapper();
        edit(&mut ctx);
        assert_eq!(exec(&ctx), (Some(reason), DISARMED), "{reason:?}");
    }
}

#[test]
fn a_local_exec_clears_skip_next_exec_and_in_stub() {
    // The stub runs a command locally: it asked to skip the next exec.
    let fallback = BprmExecContext {
        in_stub: true,
        skip_next_exec: true,
        intercept_armed: false,
        ..command()
    };
    assert_eq!(
        exec(&fallback),
        (Some(BypassReason::AlreadyInStub), DISARMED)
    );
    // SKIP_NEXT_EXEC disarms a wrapper too.
    let skipped = BprmExecContext {
        skip_next_exec: true,
        ..wrapper()
    };
    assert_eq!(exec(&skipped), (Some(BypassReason::SkipNextExec), DISARMED));
}

#[test]
fn a_wrapper_that_the_stub_armed_again_stays_armed() {
    let rearmed = BprmExecContext {
        in_stub: true,
        ..wrapper()
    };
    assert_eq!(exec(&rearmed), (Some(BypassReason::AlreadyInStub), ARMED));
    // Only a registered wrapper keeps the flag.
    let command = BprmExecContext {
        in_stub: true,
        ..command()
    };
    assert_eq!(
        exec(&command),
        (Some(BypassReason::AlreadyInStub), DISARMED)
    );
    // An unarmed wrapper is not armed by its exec.
    let unarmed = BprmExecContext {
        intercept_armed: false,
        ..wrapper()
    };
    assert_eq!(exec(&unarmed), (Some(BypassReason::NotArmed), DISARMED));
}

#[test]
fn a_new_task_inherits_only_the_armed_flag() {
    for intercept_armed in [false, true] {
        let parent = InterceptFlags {
            intercept_armed,
            skip_next_exec: true,
            in_stub: true,
        };
        assert_eq!(
            parent.after_copy_process(),
            InterceptFlags {
                intercept_armed,
                skip_next_exec: false,
                in_stub: false,
            }
        );
    }
}

#[test]
fn only_an_unreadable_binary_enforces_nondump() {
    let nondump = |ctx: &BprmExecContext| match BprmInterceptor::default().evaluate_exec(ctx) {
        InterceptDecision::RunLocal {
            enforce_nondump_flag,
            ..
        } => enforce_nondump_flag,
        InterceptDecision::RedirectToStub { .. } => false,
    };
    for base in [command(), wrapper()] {
        for (edit, reason) in GATES.into_iter().chain(HAZARDS) {
            let mut ctx = base.clone();
            edit(&mut ctx);
            assert_eq!(
                nondump(&ctx),
                reason == BypassReason::EnforceNondump,
                "{} {reason:?}",
                ctx.binary_name
            );
        }
    }
}

#[test]
fn a_file_without_the_elf_magic_is_never_intercepted() {
    for magic_header in [*b"#!/b", [0; 4], [ELF_MAGIC[0], b'E', b'L', 0]] {
        let ctx = BprmExecContext {
            magic_header,
            ..command()
        };
        assert_eq!(exec(&ctx), (Some(BypassReason::NonElfMagic), DISARMED));
    }
}
