//! Commands of a session in the warm microVMs of a peer.

mod fake_fleet;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use async_trait::async_trait;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, GuestExecId};
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use fake_fleet::{host_id, spec, FakeFleet};
use remexec::barrier::ParentStaging;
use remexec::fleet::HostLoad;
use remexec::peer::{PeerEnvironment, RootfsSnapshot};
use remexec::warm::{needs_memory, offload_exec, WarmExec, WarmPool, WarmVmHost};
use tokio::sync::Semaphore;

const GIB: u64 = 1 << 30;
const SESSION: [u8; 16] = [7; 16];

const fn snapshot(epoch: u64) -> RootfsSnapshot {
    RootfsSnapshot {
        digest: Digest32([epoch as u8; 32]),
        epoch,
    }
}

fn command(epoch: u64) -> WarmExec {
    WarmExec {
        session: SESSION,
        rootfs: snapshot(epoch),
        spec: spec(&["make", "all"]),
        stdin: b"input".to_vec(),
        exec_id: Some(GuestExecId([3; 16])),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Boot(u64, u64),
    Advance(u64, u64),
    Call(u64, Box<GuestAgentReq>),
    Stop(u64),
}

/// A host whose microVMs are numbers.
struct FakeHost {
    events: Mutex<Vec<Event>>,
    booted: AtomicU64,
    dead: Mutex<BTreeSet<u64>>,
    answer: Mutex<GuestAgentResp>,
    advance: Mutex<FabricResult<Option<u64>>>,
    stop_fails: Mutex<bool>,
    /// A command ends when it gets a permit.
    permits: Semaphore,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self {
            events: Mutex::default(),
            booted: AtomicU64::new(0),
            dead: Mutex::default(),
            answer: Mutex::new(GuestAgentResp::ExecResult {
                exit_code: 3,
                stdout: b"out".to_vec(),
                stderr: b"err".to_vec(),
            }),
            advance: Mutex::new(Ok(None)),
            stop_fails: Mutex::new(false),
            permits: Semaphore::new(1000),
        }
    }
}

impl FakeHost {
    fn push(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }

    fn take(&self) -> Vec<Event> {
        std::mem::take(&mut self.events.lock().unwrap())
    }
}

#[async_trait]
impl WarmVmHost for FakeHost {
    type Vm = u64;

    async fn boot(&self, session: [u8; 16], rootfs: &RootfsSnapshot) -> FabricResult<u64> {
        assert_eq!(session, SESSION);
        let vm = self.booted.fetch_add(1, Ordering::SeqCst);
        self.push(Event::Boot(vm, rootfs.epoch));
        tokio::task::yield_now().await;
        Ok(vm)
    }

    async fn is_running(&self, vm: &u64) -> bool {
        !self.dead.lock().unwrap().contains(vm)
    }

    async fn advance(&self, vm: &u64, rootfs: &RootfsSnapshot) -> FabricResult<u64> {
        self.push(Event::Advance(*vm, rootfs.epoch));
        let answer = self.advance.lock().unwrap().clone()?;
        Ok(answer.unwrap_or(rootfs.epoch))
    }

    async fn call(&self, vm: &u64, request: GuestAgentReq) -> FabricResult<GuestAgentResp> {
        self.push(Event::Call(*vm, Box::new(request.clone())));
        if matches!(request, GuestAgentReq::Signal { .. }) {
            return Ok(GuestAgentResp::Ack);
        }
        self.permits.acquire().await.unwrap().forget();
        Ok(self.answer.lock().unwrap().clone())
    }

    async fn stop(&self, vm: &u64) -> FabricResult<()> {
        self.push(Event::Stop(*vm));
        if *self.stop_fails.lock().unwrap() {
            return Err(FabricError::Transport("the VMM does not answer".into()));
        }
        self.dead.lock().unwrap().insert(*vm);
        Ok(())
    }
}

/// `make all` of [`command`], as the guest agent gets it.
fn request(epoch: u64) -> GuestAgentReq {
    let exec = command(epoch);
    GuestAgentReq::ExecIsolatedProcess {
        argv: exec.spec.argv.clone(),
        cwd: Some("/workspace".into()),
        env: vec![("LANG".into(), "C".into())],
        stdin: b"input".to_vec(),
        rootfs_epoch: epoch,
        exec_id: Some(GuestExecId([3; 16])),
        process: Some(exec.spec.process_attributes()),
    }
}

/// The identity, groups, umask, signals and limits of the caller reach the process, and a microVM serves the next command of its session too.
#[tokio::test]
async fn a_command_starts_with_its_process_state_after_its_root_filesystem_is_visible() {
    let pool = WarmPool::new(FakeHost::default());
    let output = pool.exec(&command(5)).await.unwrap();
    assert_eq!(
        (output.exit_code, output.stdout, output.stderr),
        (3, b"out".to_vec(), b"err".to_vec())
    );
    pool.exec(&command(6)).await.unwrap();
    assert_eq!(
        pool.host().take(),
        [
            Event::Boot(0, 5),
            Event::Advance(0, 5),
            Event::Call(0, Box::new(request(5))),
            Event::Advance(0, 6),
            Event::Call(0, Box::new(request(6))),
        ]
    );
}

#[tokio::test]
async fn a_command_does_not_start_in_a_microvm_that_sees_an_older_root_filesystem() {
    let pool = WarmPool::new(FakeHost::default());
    for answer in [
        Ok(Some(4)),
        Err(FabricError::Transport("no connection".into())),
    ] {
        *pool.host().advance.lock().unwrap() = answer.clone();
        assert!(pool.exec(&command(5)).await.is_err(), "{answer:?}");
        let events = pool.host().take();
        assert!(
            !events.iter().any(|e| matches!(e, Event::Call(..))),
            "{events:?}"
        );
    }
    *pool.host().advance.lock().unwrap() = Ok(Some(9));
    pool.exec(&command(5)).await.unwrap();
    assert_eq!(pool.host().booted.load(Ordering::SeqCst), 1);
}

/// `Exec`, which older agents know, would run the command as root.
#[tokio::test]
async fn a_command_that_the_guest_refuses_is_not_sent_in_another_form() {
    let pool = WarmPool::new(FakeHost::default());
    pool.prepare(SESSION, &snapshot(5)).await.unwrap();
    for answer in [
        GuestAgentResp::Error {
            message: "unknown request".into(),
        },
        GuestAgentResp::Ack,
    ] {
        pool.host().take();
        *pool.host().answer.lock().unwrap() = answer;
        assert!(pool.exec(&command(5)).await.is_err());
        assert_eq!(
            pool.host().take(),
            [Event::Advance(0, 5), Event::Call(0, Box::new(request(5)))]
        );
    }

    let mut impossible = command(5);
    impossible.spec.uid = u32::MAX;
    pool.host().take();
    assert!(matches!(
        pool.exec(&impossible).await,
        Err(FabricError::Schema(_))
    ));
    assert_eq!(pool.host().take(), []);
}

#[tokio::test]
async fn commands_that_start_together_share_one_microvm() {
    let pool = WarmPool::new(FakeHost::default());
    let (first, second, third) = (command(5), command(5), command(5));
    let (a, b, c) = tokio::join!(pool.exec(&first), pool.exec(&second), pool.exec(&third));
    assert!(a.is_ok() && b.is_ok() && c.is_ok());
    assert_eq!(pool.host().booted.load(Ordering::SeqCst), 1);
    assert_eq!(pool.idle().await, 1);
}

#[tokio::test]
async fn a_microvm_that_died_is_released_and_replaced() {
    let pool = WarmPool::new(FakeHost::default());
    pool.prepare(SESSION, &snapshot(5)).await.unwrap();
    pool.host().dead.lock().unwrap().insert(0);
    pool.host().take();
    pool.prepare(SESSION, &snapshot(6)).await.unwrap();
    assert_eq!(
        pool.host().take(),
        [Event::Stop(0), Event::Boot(1, 6), Event::Advance(1, 6)]
    );
}

fn load(mem_total_bytes: u64, mem_free_bytes: u64, psi_mem_bp: u32) -> HostLoad {
    HostLoad {
        host_id: host_id(1),
        node_name: "node-1".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        vcpus: 8,
        mem_total_bytes,
        mem_free_bytes,
        psi_cpu_bp: 0,
        psi_mem_bp,
        warm_slots: 0,
    }
}

#[test]
fn a_host_needs_its_memory_under_pressure_or_when_little_is_free() {
    let cases = [
        (load(32 * GIB, 16 * GIB, 999), false),
        (load(32 * GIB, 16 * GIB, 1_000), true),
        (load(32 * GIB, 4 * GIB, 0), false),
        (load(32 * GIB, 4 * GIB - 1, 0), true),
        (load(16 * GIB, 3 * GIB, 0), false),
        (load(16 * GIB, 2 * GIB, 0), true),
    ];
    for (host, expected) in cases {
        assert_eq!(needs_memory(&host), expected, "{host:?}");
    }
}

#[tokio::test]
async fn a_host_that_needs_memory_stops_a_microvm_only_after_its_last_command() {
    let (plenty, scarce) = (load(32 * GIB, 16 * GIB, 0), load(32 * GIB, GIB, 0));
    let host = FakeHost {
        permits: Semaphore::new(0),
        ..FakeHost::default()
    };
    let pool = WarmPool::new(host);
    let exec = command(5);
    let running = pool.exec(&exec);
    tokio::pin!(running);
    assert!(futures_util::poll!(running.as_mut()).is_pending());
    assert!(futures_util::poll!(running.as_mut()).is_pending());
    assert!(matches!(pool.host().take()[..], [.., Event::Call(..)]));

    pool.adjust(&scarce).await.unwrap();
    assert_eq!(pool.host().take(), []);
    assert_eq!(pool.idle().await, 0);
    assert!(matches!(
        pool.exec(&command(5)).await,
        Err(FabricError::Unsupported(_))
    ));

    pool.host().permits.add_permits(1);
    running.await.unwrap();
    assert_eq!(pool.idle().await, 1);
    pool.host().take();
    *pool.host().stop_fails.lock().unwrap() = true;
    assert!(pool.adjust(&scarce).await.is_err());
    *pool.host().stop_fails.lock().unwrap() = false;
    pool.adjust(&scarce).await.unwrap();
    assert_eq!(pool.host().take(), [Event::Stop(0), Event::Stop(0)]);
    assert_eq!(pool.idle().await, 0);

    pool.adjust(&plenty).await.unwrap();
    pool.prepare(SESSION, &snapshot(5)).await.unwrap();
    assert_eq!(
        pool.host().take(),
        [Event::Boot(1, 5), Event::Advance(1, 5)]
    );
}

#[tokio::test]
async fn a_signal_reaches_the_microvm_of_the_session_and_an_ended_session_has_none() {
    let pool = WarmPool::new(FakeHost::default());
    let id = GuestExecId([3; 16]);
    let missing = pool.signal(SESSION, id, 15, false).await;
    assert!(matches!(missing, Err(FabricError::NotFound(_))));
    pool.forget(SESSION).await.unwrap();
    assert_eq!(pool.sessions(), 0);

    pool.prepare(SESSION, &snapshot(5)).await.unwrap();
    pool.host().take();
    pool.signal(SESSION, id, 15, true).await.unwrap();
    pool.forget(SESSION).await.unwrap();
    let signal = GuestAgentReq::Signal {
        exec_id: id,
        signal: 15,
        all: true,
    };
    assert_eq!(
        pool.host().take(),
        [Event::Call(0, Box::new(signal)), Event::Stop(0)]
    );
    assert!(pool.signal(SESSION, id, 15, true).await.is_err());
    assert_eq!(pool.sessions(), 0);
}

/// The parent records how many commands had been sent when it flushed.
struct Parent<'a> {
    fleet: &'a FakeFleet,
    result: FabricResult<RootfsSnapshot>,
    sent_before_flush: Mutex<Vec<usize>>,
}

#[async_trait]
impl ParentStaging for Parent<'_> {
    async fn flush(&self) -> FabricResult<RootfsSnapshot> {
        let sent = self.fleet.runs.lock().unwrap().len();
        self.sent_before_flush.lock().unwrap().push(sent);
        self.result.clone()
    }
}

#[tokio::test]
async fn a_command_is_sent_with_the_snapshot_of_a_flush_that_came_first() {
    let fleet = FakeFleet::default();
    let parent = |result| Parent {
        fleet: &fleet,
        result,
        sent_before_flush: Mutex::default(),
    };
    let peers = [HostLoad {
        host_id: host_id(4),
        ..load(32 * GIB, 16 * GIB, 0)
    }];
    let command = spec(&["cargo", "build"]);

    let flushed = parent(Ok(snapshot(8)));
    let (peer, output) = offload_exec(
        &flushed,
        &fleet,
        &fleet.inflight,
        &peers,
        "x86_64",
        &command,
    )
    .await
    .unwrap();
    assert_eq!((peer, output.exit_code), (host_id(4), 4));
    assert_eq!(*flushed.sent_before_flush.lock().unwrap(), [0]);
    let environment = PeerEnvironment::WarmVm {
        rootfs: snapshot(8),
    };
    assert_eq!(
        *fleet.runs.lock().unwrap(),
        [(host_id(4), environment, command.clone(), 1)]
    );

    let error = FabricError::Transport("the store is not reachable".into());
    let failed = parent(Err(error.clone()));
    let result = offload_exec(&failed, &fleet, &fleet.inflight, &peers, "x86_64", &command).await;
    assert_eq!(result, Err(error));
    let foreign = parent(Ok(snapshot(8)));
    let result = offload_exec(
        &foreign,
        &fleet,
        &fleet.inflight,
        &peers,
        "aarch64",
        &command,
    )
    .await;
    assert!(matches!(result, Err(FabricError::NotFound(_))));
    assert_eq!(fleet.runs.lock().unwrap().len(), 1);
    assert_eq!(fleet.inflight.on(host_id(4)), 0);
}
