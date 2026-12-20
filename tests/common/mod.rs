//! Helpers shared by the M12 gate tests.
#![allow(dead_code)]

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{ExecProcessHandle, ExecSpec, FabricResult, RemoteRunner};
use remexec::StubAgentConfig;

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
    async fn lookup_hermetic_memoize(&self, _key: Digest32) -> FabricResult<Option<Digest32>> {
        Ok(None)
    }
}

pub fn agent_config() -> StubAgentConfig {
    StubAgentConfig {
        arch: "aarch64".into(),
        cpu_isa_profile: "generic".into(),
        verifying_key: SigningKey::from_bytes(&[3u8; 32]).verifying_key(),
        memoize_hermetic: false,
        input_tree_root: Digest32([0; 32]),
        session_id: [1; 16],
    }
}
