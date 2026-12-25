//! The comparison of a stub with its session, on live processes in another root directory or namespace. Run as root:
//! `cargo test --test session_baseline_live -- --ignored`.
#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Stdio};

use common::with_standard_descriptors;
use remexec::{BprmExecContext, BprmInterceptor, BypassReason, InterceptDecision};

/// A shell script that prints pids and then waits until it is killed.
struct Script(Child);

impl Script {
    /// Run `script` in a mount namespace of its own, and return the pids on its first line.
    fn start(script: &str, dir: &Path) -> (Self, Vec<u32>) {
        let mut child = with_standard_descriptors("unshare")
            .args([
                "--mount",
                "--propagation",
                "private",
                "--kill-child",
                "--fork",
            ])
            .args(["bash", "-ec", script])
            .env("dir", dir)
            .stdout(Stdio::piped())
            .spawn()
            .expect("unshare");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("pids");
        let pids = line
            .split_whitespace()
            .map(|pid| pid.parse().expect("pid"))
            .collect();
        (Self(child), pids)
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        // `--kill-child` ends the script with its parent.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The context of `pid` in the session of `session_pid`, with standard input as the binary.
fn context(pid: u32, session_pid: u32) -> BprmExecContext {
    BprmExecContext::from_procfs(pid, 0, session_pid, "/bin/sleep").expect("procfs context")
}

fn reason(ctx: &BprmExecContext) -> Option<BypassReason> {
    match BprmInterceptor::default().evaluate_exec(ctx) {
        InterceptDecision::RedirectToStub { .. } => None,
        InterceptDecision::RunLocal { reason, .. } => Some(reason),
    }
}

#[test]
#[ignore = "needs root; run with --ignored"]
fn a_process_in_another_root_or_namespace_is_told_from_the_session() {
    assert_eq!(
        rustix::process::getuid().as_raw(),
        0,
        "run this test as root"
    );
    // The session has a mount namespace of its own, which the agent is not in. The bind mount gives the chroot the inode of the root directory of the session.
    let dir = tempfile::tempdir().expect("tempdir");
    let (_script, pids) = Script::start(
        r#"
        mount --rbind / "$dir"
        sleep 600 </bin/sleep & same=$!
        chroot "$dir" sleep 600 </bin/sleep & chrooted=$!
        unshare --net sleep 600 </bin/sleep & net=$!
        unshare --user sleep 600 </bin/sleep & user=$!
        for pid in $same $chrooted $net $user; do
            until [ "$(cat /proc/$pid/comm)" = sleep ]; do sleep 0.05; done
        done
        echo $$ $same $chrooted $net $user
        wait
        "#,
        dir.path(),
    );
    let [session, same, chrooted, net, user] = pids[..] else {
        panic!("pids: {pids:?}");
    };

    let baseline = context(same, session);
    assert_eq!(reason(&baseline), None);
    assert_eq!(
        context(chrooted, session),
        BprmExecContext {
            root_differs: true,
            ..baseline.clone()
        }
    );
    assert_eq!(
        context(net, session),
        BprmExecContext {
            nsproxy_differs: true,
            ..baseline.clone()
        }
    );
    assert_eq!(
        context(user, session),
        BprmExecContext {
            user_ns_differs: true,
            ..baseline.clone()
        }
    );
    // The agent stands outside the mount namespace of the session.
    assert!(context(same, std::process::id()).nsproxy_differs);
}
