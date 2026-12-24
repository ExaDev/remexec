//! Carries out the GPU dispatch decision of `devlease`.
//!
//! The decision names the host and the path. This module chooses neither, asks no host for its GPUs, and gives up when a step fails.

use async_trait::async_trait;
use fabric_schema::gpu::{GpuDispatchDecision, GpuDispatchPath};
use fabric_schema::identity::HostId;
use fabric_traits::{ExecSpec, FabricError, FabricResult};

use crate::fleet::InflightOffloads;
use crate::peer::{ExecOutput, PeerEnvironment, PeerRunner};

/// How a command inside the session's microVM reaches its GPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionGpu {
    /// Its CUDA calls are carried to `device_host`.
    CudaApi { device_host: HostId },
    /// Its explicit Metal requests are carried to `device_host`.
    MetalRpc { device_host: HostId },
    /// The device is passed through to the microVM.
    PassedThrough,
}

/// The session that a GPU command belongs to.
#[async_trait]
pub trait GpuSessionRunner: Send + Sync {
    /// Run `spec` inside the session's microVM and wait for its end.
    async fn run(&self, gpu: SessionGpu, spec: &ExecSpec) -> FabricResult<ExecOutput>;

    /// Bring the session to `device_host` and pass the leased device through to it. A session that is there already only gets the device.
    async fn attach_device_on(&self, device_host: HostId) -> FabricResult<()>;
}

/// Run `spec` the way `decision` says.
///
/// # Errors
///
/// [`FabricError::Denied`] when the decision refuses the workload, and any error of the one path that it names. The command then has not run on another path.
pub async fn run_gpu_exec(
    decision: &GpuDispatchDecision,
    session: &impl GpuSessionRunner,
    peers: &impl PeerRunner,
    inflight: &InflightOffloads,
    spec: &ExecSpec,
) -> FabricResult<ExecOutput> {
    let (device_host, path) = match *decision {
        GpuDispatchDecision::Dispatch { device_host, path } => (device_host, path),
        GpuDispatchDecision::Refuse { reason } => {
            return Err(FabricError::Denied(format!(
                "no GPU for this workload: {reason:?}"
            )));
        }
    };
    match path {
        GpuDispatchPath::CudaApiRemoting => {
            session.run(SessionGpu::CudaApi { device_host }, spec).await
        }
        GpuDispatchPath::MetalComputeRpc => {
            session
                .run(SessionGpu::MetalRpc { device_host }, spec)
                .await
        }
        GpuDispatchPath::NodeBoundVfioMigration => {
            session.attach_device_on(device_host).await?;
            session.run(SessionGpu::PassedThrough, spec).await
        }
        GpuDispatchPath::TrustedPoolSandbox { sandbox } => {
            let _inflight = inflight.begin(device_host);
            peers
                .run(device_host, PeerEnvironment::GpuSandbox { sandbox }, spec)
                .await
        }
    }
}
