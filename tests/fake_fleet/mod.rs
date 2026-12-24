//! Fakes that the tests of the offload share.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use fabric_schema::exec::{
    DroppedCapabilities, ResourceLimit, SelfSyscallState, SignalState, StdioMode,
};
use fabric_schema::identity::HostId;
use fabric_traits::{ExecSpec, FabricError, FabricResult};
use remexec::fleet::InflightOffloads;
use remexec::peer::{ExecOutput, PeerEnvironment, PeerRunner};

pub fn host_id(id: u8) -> HostId {
    HostId([id; 32])
}

pub fn spec(argv: &[&str]) -> ExecSpec {
    ExecSpec {
        argv: argv.iter().map(ToString::to_string).collect(),
        env: vec![("LANG".into(), "C".into())],
        cwd: "/workspace".into(),
        uid: 1000,
        gid: 1001,
        pty: false,
        memoize_hermetic: false,
        trace: None,
        state: SelfSyscallState {
            umask: 0o027,
            groups: vec![1001, 44],
            signals: SignalState {
                blocked: 0,
                ignored: 1 << 12,
            },
            rlimits: vec![ResourceLimit {
                resource: 7,
                soft: 256,
                hard: 512,
            }],
            dropped_caps: DroppedCapabilities::default(),
            foreground_pgid: None,
            stdin: StdioMode::DevNull,
            stdout: StdioMode::Capture,
            stderr: StdioMode::Capture,
        },
    }
}

/// A fleet that records what it is asked to run, and how many commands were in flight on the peer at that time.
#[derive(Default)]
pub struct FakeFleet {
    pub inflight: InflightOffloads,
    pub failing: BTreeMap<HostId, FabricError>,
    pub runs: Mutex<Vec<(HostId, PeerEnvironment, ExecSpec, u32)>>,
}

#[async_trait]
impl PeerRunner for FakeFleet {
    async fn run(
        &self,
        peer: HostId,
        environment: PeerEnvironment,
        spec: &ExecSpec,
    ) -> FabricResult<ExecOutput> {
        let inflight = self.inflight.on(peer);
        self.runs
            .lock()
            .unwrap()
            .push((peer, environment, spec.clone(), inflight));
        tokio::task::yield_now().await;
        match self.failing.get(&peer) {
            Some(error) => Err(error.clone()),
            None => Ok(ExecOutput {
                exit_code: i32::from(peer.0[0]),
                stdout: b"out".to_vec(),
                stderr: b"err".to_vec(),
            }),
        }
    }
}
