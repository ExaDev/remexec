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
