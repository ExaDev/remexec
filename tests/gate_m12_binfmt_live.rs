//! Gate M12 (B6), privileged half: a real `BINFMT_MISC` rule routing an ELF `execve` through the
//! real stub and agent. Run explicitly as root on Linux 6.7 or newer:
//! `cargo test --test gate_m12_binfmt_live -- --ignored`.
//!
//! The rule lives in a binfmt_misc instance mounted inside a fresh user and mount namespace, so
//! it matches only a marker in the ELF identification padding and only for processes started
//! inside that namespace; the host's rules are never touched.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use common::{agent_config, with_standard_descriptors, FixedExitRunner};
use remexec::{StubAgent, StubAgentConfig};
use tokio::net::UnixListener;

/// Bytes 9..15 of `e_ident` are padding the kernel ignores, so a marker there leaves the binary
/// runnable while giving the rule something narrower than `\x7fELF` to match.
const MARKER: &[u8; 6] = b"FABRIC";
const MARKER_OFFSET: usize = 9;

fn cargo_bin(package_args: &[&str], name: &str) -> PathBuf {
    let output = Command::new(std::env::var("CARGO").expect("CARGO"))
        .arg("build")
        .args(package_args)
        .arg("--message-format=json")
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
            (v["reason"] == "compiler-artifact" && v["target"]["name"] == name)
                .then(|| v["executable"].as_str().map(PathBuf::from))
                .flatten()
        })
        .unwrap_or_else(|| panic!("{name} executable in cargo output"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and Linux >= 6.7 (per-user-namespace binfmt_misc); run with --ignored"]
async fn gate_m12_binfmt_misc_rule_routes_an_elf_exec_through_stub_and_agent() {
    assert_eq!(
        rustix::process::getuid().as_raw(),
        0,
        "run this test as root"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("stub-exec.sock");
    let listener = UnixListener::bind(&socket).expect("bind");

    let stub_src = cargo_bin(&["-p", "fabric-stub-exec"], "fabric-stub-exec");
    let binfmt_src = cargo_bin(&["--bin", "remexec-binfmt"], "remexec-binfmt");
    // `--map-root-user` maps only uid 0, so a target directory under another user's `0700`/`0750`
    // home or worktree is unreachable inside the child user namespace. Copy both executables into
    // the root-owned tempdir.
    let stub = dir.path().join("fabric-stub-exec");
    let binfmt = dir.path().join("remexec-binfmt");
    for (src, dst) in [(&stub_src, &stub), (&binfmt_src, &binfmt)] {
        std::fs::copy(src, dst).expect("copy executable into tempdir");
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let mut elf = std::fs::read("/bin/true").expect("read /bin/true");
    elf[MARKER_OFFSET..MARKER_OFFSET + MARKER.len()].copy_from_slice(MARKER);
    let marked = dir.path().join("marked-true");
    std::fs::write(&marked, &elf).expect("write marked");
    std::fs::set_permissions(&marked, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let script = format!(
        "set -e; mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc; \
         trap '{binfmt} unregister /proc/sys/fs/binfmt_misc fabric-marker {stub} {MARKER_OFFSET} 464142524943 || true' EXIT; \
         {binfmt} register /proc/sys/fs/binfmt_misc fabric-marker {stub} {MARKER_OFFSET} 464142524943; \
         cat /proc/sys/fs/binfmt_misc/fabric-marker; \
         exec -a marked-name {marked} one two",
        binfmt = binfmt.display(),
        stub = stub.display(),
        marked = marked.display(),
    );
    let child = with_standard_descriptors("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
        ])
        .args(["bash", "-c", &script])
        .env("FABRIC_STUB_SOCK", &socket)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("unshare");
    // The namespaces that the script enters are those of the session.
    let config = StubAgentConfig {
        session_pid: child.id(),
        ..agent_config()
    };
    let agent = StubAgent::new(FixedExitRunner(7), config);
    tokio::spawn(Arc::clone(&agent).serve(listener));
    let out = tokio::task::spawn_blocking(move || child.wait_with_output().expect("wait"))
        .await
        .expect("join");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(7),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("enabled") && stdout.contains("interpreter"),
        "{stdout}"
    );

    let handled = agent.handled();
    let [req] = handled.as_slice() else {
        panic!("expected exactly one handoff, got {handled:?}\nstderr:\n{stderr}");
    };
    assert_eq!(req.argv, ["marked-name", "one", "two"]);
    assert!(req.fd_cloexec_verified);
    assert_eq!(req.binary_blake3, blake3::hash(&elf).as_bytes().to_vec());
}
