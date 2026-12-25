//! Helpers shared by the M12 gate tests.
#![allow(dead_code)]

use async_trait::async_trait;
#[cfg(unix)]
use ed25519_dalek::SigningKey;
use fabric_schema::exec::{HermeticMemoizeKey, MemoizeEntry};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{ExecProcessHandle, ExecSpec, FabricResult, RemoteRunner};
#[cfg(unix)]
use remexec::StubAgentConfig;
use remexec::{GuestProfile, StdFdKind, StdFdStat};

/// A runner whose every remote process exits with a fixed code.
pub struct FixedExitRunner(pub i32);

#[async_trait]
impl RemoteRunner for FixedExitRunner {
    async fn spawn(&self, _session: [u8; 16], _spec: ExecSpec) -> FabricResult<ExecProcessHandle> {
        Ok(ExecProcessHandle {
            exec_id: [9; 16],
            remote_host_id: HostId([0x44; 32]),
            cutthrough_upgraded: false,
        })
    }
    async fn signal_pgroup(&self, _exec_id: [u8; 16], _sig: i32) -> FabricResult<()> {
        Ok(())
    }
    async fn resize_pty(&self, _exec_id: [u8; 16], _rows: u16, _cols: u16) -> FabricResult<()> {
        Ok(())
    }
    async fn wait(&self, _exec_id: [u8; 16]) -> FabricResult<i32> {
        Ok(self.0)
    }
    async fn upgrade_pipefs_cutthrough(&self, _exec_id: [u8; 16], _pid: u32) -> FabricResult<bool> {
        Ok(true)
    }
    async fn lookup_hermetic_memoize(
        &self,
        _key: &HermeticMemoizeKey,
    ) -> FabricResult<Vec<MemoizeEntry>> {
        Ok(Vec::new())
    }
}

pub fn guest_profile() -> GuestProfile {
    GuestProfile {
        arch: "aarch64".into(),
        cpu_isa: "generic".into(),
        cpu_abi_profile: "sysv".into(),
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).expect("core.kvm"),
        artifact_root: Digest32([0x0a; 32]),
    }
}

/// Descriptors 0, 1 and 2 connected to the given kinds.
pub fn std_fds(kinds: [StdFdKind; 3]) -> Vec<StdFdStat> {
    (0..)
        .zip(kinds)
        .map(|(fd, kind)| StdFdStat {
            fd,
            mode: 0,
            kind,
            o_append: false,
        })
        .collect()
}

/// `program` without the descriptors above standard error that this process inherited. What starts the tests can leave some open, as a CI runner does with pipes of its own.
#[cfg(target_os = "linux")]
pub fn with_standard_descriptors(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut command = std::process::Command::new("bash");
    command
        .args([
            "-c",
            r#"for fd in /proc/$$/fd/*; do fd=${fd##*/}; [ "$fd" -le 2 ] || exec {fd}>&-; done; exec "$0" "$@""#,
        ])
        .arg(program);
    command
}

#[cfg(unix)]
pub fn agent_config() -> StubAgentConfig {
    StubAgentConfig {
        guest: guest_profile(),
        verifying_key: SigningKey::from_bytes(&[3u8; 32]).verifying_key(),
        memoize_hermetic: false,
        input_tree_root: Digest32([0; 32]),
        session_id: [1; 16],
        session_pid: std::process::id(),
        require_in_stub: false,
    }
}
