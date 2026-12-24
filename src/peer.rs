//! What a peer runs for a session, and where on that peer it runs.

use async_trait::async_trait;
use fabric_schema::gpu::GpuSandbox;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{ExecSpec, FabricResult};

/// Root filesystem of a session after everything that the session has written up to `epoch` is in the shared store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootfsSnapshot {
    pub digest: Digest32,
    pub epoch: u64,
}

/// Where a command of a session runs on a peer. No variant stands for the bare host, so nothing can fall back to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerEnvironment {
    /// A warm microVM that has the root filesystem of the session.
    WarmVm { rootfs: RootfsSnapshot },
    /// A process sandbox that shares the GPU of the host.
    GpuSandbox { sandbox: GpuSandbox },
}

/// Result of a command that has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Runs commands on the hosts of the fleet, this one included.
#[async_trait]
pub trait PeerRunner: Send + Sync {
    /// Run `spec` in `environment` on `peer` and wait for its end. An error means that the command has no result. A runner never replaces an environment that `peer` does not have by another one.
    async fn run(
        &self,
        peer: HostId,
        environment: PeerEnvironment,
        spec: &ExecSpec,
    ) -> FabricResult<ExecOutput>;
}
