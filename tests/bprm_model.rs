//! The exec state machine of the guest kernel hook: which `execve` it redirects, and what it leaves in the three flags of the task.

use remexec::{BprmExecContext, BprmInterceptor, BypassReason, InterceptDecision};

fn command() -> BprmExecContext {
    BprmExecContext::default()
}

/// Why `ctx` runs locally, `None` for a redirect.
fn reason(ctx: &BprmExecContext) -> Option<BypassReason> {
    match BprmInterceptor::default().evaluate_exec(ctx) {
        InterceptDecision::RedirectToStub { .. } => None,
        InterceptDecision::RunLocal { reason, .. } => Some(reason),
    }
}

type Edit = fn(&mut BprmExecContext);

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
fn a_privilege_raising_exec_is_local() {
    let ctx = BprmExecContext {
        secureexec: true,
        ..command()
    };
    assert_eq!(reason(&ctx), Some(BypassReason::SecureExec));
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
