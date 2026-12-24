//! The offload carries out the GPU dispatch decisions that the policy of `devlease` makes, and nothing else.

mod fake_fleet;

use std::sync::Mutex;

use async_trait::async_trait;
use devlease::gpu_policy::{
    decide_gpu_dispatch, CudaApiSurface, GpuApi, GpuBinding, GpuOffer, GpuSession, GpuWorkload,
};
use devlease_schema::runtime::{
    AttestationProfile, CheckpointAbi, LivenessAndIdleSource, RuntimeCapabilities, RuntimeId,
};
use fabric_schema::gpu::{GpuDispatchDecision, GpuDispatchPath, GpuDispatchRefusal, GpuSandbox};
use fabric_schema::identity::HostId;
use fabric_traits::{ExecSpec, FabricError, FabricResult};
use fake_fleet::{host_id, spec, FakeFleet};
use remexec::gpu::{run_gpu_exec, GpuSessionRunner, SessionGpu};
use remexec::peer::{ExecOutput, PeerEnvironment};

#[derive(Debug, PartialEq, Eq)]
enum SessionStep {
    Attach(HostId),
    Run(SessionGpu),
}

/// A session that records what it is asked to do, and whose attachment of a device may fail.
#[derive(Default)]
struct FakeSession {
    attach_error: Option<FabricError>,
    steps: Mutex<Vec<SessionStep>>,
}

#[async_trait]
impl GpuSessionRunner for FakeSession {
    async fn run(&self, gpu: SessionGpu, _spec: &ExecSpec) -> FabricResult<ExecOutput> {
        self.steps.lock().unwrap().push(SessionStep::Run(gpu));
        Ok(ExecOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    async fn attach_device_on(&self, device_host: HostId) -> FabricResult<()> {
        self.steps
            .lock()
            .unwrap()
            .push(SessionStep::Attach(device_host));
        self.attach_error.clone().map_or(Ok(()), Err)
    }
}

/// What the session and the peers are asked to do for `decision`, with the result.
async fn carry_out(
    decision: GpuDispatchDecision,
    session: &FakeSession,
    fleet: &FakeFleet,
) -> FabricResult<ExecOutput> {
    run_gpu_exec(
        &decision,
        session,
        fleet,
        &fleet.inflight,
        &spec(&["train"]),
    )
    .await
}

fn dispatch(path: GpuDispatchPath) -> GpuDispatchDecision {
    GpuDispatchDecision::Dispatch {
        device_host: host_id(9),
        path,
    }
}

/// Each path uses its own mechanism and touches no other one.
#[tokio::test]
async fn each_path_is_carried_out_by_its_own_mechanism_alone() {
    let device_host = host_id(9);
    let in_session = [
        (
            GpuDispatchPath::CudaApiRemoting,
            vec![SessionStep::Run(SessionGpu::CudaApi { device_host })],
        ),
        (
            GpuDispatchPath::MetalComputeRpc,
            vec![SessionStep::Run(SessionGpu::MetalRpc { device_host })],
        ),
        (
            GpuDispatchPath::NodeBoundVfioMigration,
            vec![
                SessionStep::Attach(device_host),
                SessionStep::Run(SessionGpu::PassedThrough),
            ],
        ),
    ];
    for (path, steps) in in_session {
        let (session, fleet) = (FakeSession::default(), FakeFleet::default());
        carry_out(dispatch(path), &session, &fleet).await.unwrap();
        assert_eq!(*session.steps.lock().unwrap(), steps, "{path:?}");
        assert_eq!(*fleet.runs.lock().unwrap(), [], "{path:?}");
    }

    for sandbox in [GpuSandbox::LinuxBubblewrap, GpuSandbox::MacosSeatbelt] {
        let (session, fleet) = (FakeSession::default(), FakeFleet::default());
        let path = GpuDispatchPath::TrustedPoolSandbox { sandbox };
        let output = carry_out(dispatch(path), &session, &fleet).await.unwrap();
        assert_eq!(output.exit_code, 9);
        let environment = PeerEnvironment::GpuSandbox { sandbox };
        assert_eq!(
            *fleet.runs.lock().unwrap(),
            [(device_host, environment, spec(&["train"]), 1)]
        );
        assert_eq!(*session.steps.lock().unwrap(), []);
        assert_eq!(fleet.inflight.on(device_host), 0);
    }
}

#[tokio::test]
async fn a_refused_workload_runs_nowhere() {
    for reason in [
        GpuDispatchRefusal::NoEligibleDevice,
        GpuDispatchRefusal::ConfidentialWorkload,
        GpuDispatchRefusal::PoolNotTrusted,
        GpuDispatchRefusal::SandboxUnavailable,
    ] {
        let (session, fleet) = (FakeSession::default(), FakeFleet::default());
        let refused = carry_out(GpuDispatchDecision::Refuse { reason }, &session, &fleet).await;
        let Err(FabricError::Denied(message)) = refused else {
            panic!("{reason:?} gave {refused:?}");
        };
        assert!(message.contains(&format!("{reason:?}")), "{message}");
        assert_eq!(*session.steps.lock().unwrap(), []);
        assert_eq!(*fleet.runs.lock().unwrap(), []);
    }
}

#[tokio::test]
async fn a_path_that_fails_is_not_replaced_by_another_one() {
    let held = FabricError::HeldNodeBound("the device is leased".into());
    let session = FakeSession {
        attach_error: Some(held.clone()),
        ..FakeSession::default()
    };
    let fleet = FakeFleet::default();
    let decision = dispatch(GpuDispatchPath::NodeBoundVfioMigration);
    assert_eq!(
        carry_out(decision, &session, &fleet).await,
        Err(held.clone())
    );
    assert_eq!(
        *session.steps.lock().unwrap(),
        [SessionStep::Attach(host_id(9))]
    );
    assert_eq!(*fleet.runs.lock().unwrap(), []);

    let session = FakeSession::default();
    let fleet = FakeFleet {
        failing: [(host_id(9), held.clone())].into(),
        ..FakeFleet::default()
    };
    let sandbox = GpuSandbox::LinuxBubblewrap;
    let decision = dispatch(GpuDispatchPath::TrustedPoolSandbox { sandbox });
    assert_eq!(carry_out(decision, &session, &fleet).await, Err(held));
    assert_eq!(*session.steps.lock().unwrap(), []);
    assert_eq!(fleet.runs.lock().unwrap().len(), 1);
}

/// The policy of `devlease` decides about a workload whose only device is bound as `binding`, and the bytes of the decision are read back here.
fn decide(workload: GpuWorkload, binding: GpuBinding, native_opt_in: bool) -> GpuDispatchDecision {
    let runtime = RuntimeCapabilities {
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
        supported_media_types: Vec::new(),
        state_presenters: Vec::new(),
        liveness_and_idle_source: LivenessAndIdleSource::HostFlowAndProxy,
        attestation_profile: AttestationProfile::SignedArtifactOnly,
        max_concurrent_claims: 1,
        extra: Default::default(),
    }
    .with_checkpoint_abi(CheckpointAbi::KvmDirtyRam);
    let session = GpuSession {
        host_id: devlease_schema::identity::HostId([1; 32]),
        runtime: &runtime,
        attestation: &AttestationProfile::SignedArtifactOnly,
        pool_trusted: true,
        native_opt_in,
        confidential_state_importable: false,
    };
    let offer = GpuOffer {
        host_id: devlease_schema::identity::HostId([9; 32]),
        api: match workload {
            GpuWorkload::Cuda(_) => GpuApi::Cuda,
            GpuWorkload::MetalCompute | GpuWorkload::MetalProcess => GpuApi::Metal,
        },
        binding,
        free_vram_bytes: 1 << 30,
        inflight: 0,
    };
    let decision = decide_gpu_dispatch(workload, 1 << 20, &session, &[offer]).unwrap();
    minicbor::decode(&minicbor::to_vec(decision).unwrap()).unwrap()
}

#[tokio::test]
async fn the_decisions_of_the_devlease_policy_are_followed() {
    let explicit = GpuWorkload::Cuda(CudaApiSurface::ExplicitCopy);
    let full_stack = GpuWorkload::Cuda(CudaApiSurface::FullStack);
    let sandboxed = GpuBinding::HostDriver {
        sandbox: Some(devlease_schema::gpu::GpuSandbox::LinuxBubblewrap),
    };
    let shared = GpuBinding::HostDriver { sandbox: None };
    let passthrough = GpuBinding::VfioPci { attested: false };
    let device_host = host_id(9);

    let in_session = [
        (
            decide(explicit, shared, false),
            vec![SessionStep::Run(SessionGpu::CudaApi { device_host })],
        ),
        (
            decide(GpuWorkload::MetalCompute, shared, false),
            vec![SessionStep::Run(SessionGpu::MetalRpc { device_host })],
        ),
        (
            decide(full_stack, passthrough, false),
            vec![
                SessionStep::Attach(device_host),
                SessionStep::Run(SessionGpu::PassedThrough),
            ],
        ),
    ];
    for (decision, steps) in in_session {
        let (session, fleet) = (FakeSession::default(), FakeFleet::default());
        carry_out(decision, &session, &fleet).await.unwrap();
        assert_eq!(*session.steps.lock().unwrap(), steps, "{decision:?}");
        assert_eq!(fleet.runs.lock().unwrap().len(), 0, "{decision:?}");
    }

    let (session, fleet) = (FakeSession::default(), FakeFleet::default());
    let decision = decide(full_stack, sandboxed, true);
    carry_out(decision, &session, &fleet).await.unwrap();
    assert_eq!(fleet.runs.lock().unwrap()[0].0, device_host);
    assert_eq!(*session.steps.lock().unwrap(), []);

    // A host without a sandbox would have to run this process on its bare host.
    let (session, fleet) = (FakeSession::default(), FakeFleet::default());
    let refused = carry_out(decide(full_stack, shared, true), &session, &fleet).await;
    assert!(
        matches!(refused, Err(FabricError::Denied(_))),
        "{refused:?}"
    );
    assert_eq!(fleet.runs.lock().unwrap().len(), 0);
}
