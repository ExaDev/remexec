//! Warm microVMs of a peer, each with the root filesystem of one session.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use fabric_schema::guest_rpc::{GuestAgentReq, GuestAgentResp, GuestExecId};
use fabric_schema::identity::HostId;
use fabric_traits::{ExecSpec, FabricError, FabricResult};

use crate::barrier::ParentStaging;
use crate::fleet::{HostLoad, InflightOffloads};
use crate::peer::{ExecOutput, PeerEnvironment, PeerRunner, RootfsSnapshot};
use crate::placement::PRESSURE_LIMIT_BP;

/// Free memory below which a host may give up its warm microVMs, if it is also below [`SCARCE_MEMORY_PERCENT`].
const SCARCE_MEMORY_BYTES: u64 = 4 << 30;
/// Free share of the memory below which a host may give up its warm microVMs, if it is also below [`SCARCE_MEMORY_BYTES`].
const SCARCE_MEMORY_PERCENT: u64 = 15;

/// Whether a host with this load needs the memory of its warm microVMs.
pub fn needs_memory(host: &HostLoad) -> bool {
    let free = u128::from(host.mem_free_bytes);
    let total = u128::from(host.mem_total_bytes);
    host.psi_mem_bp >= PRESSURE_LIMIT_BP
        || (host.mem_free_bytes < SCARCE_MEMORY_BYTES
            && free * 100 < total * u128::from(SCARCE_MEMORY_PERCENT))
}

/// The microVMs of a host, and the guest agents in them.
#[async_trait]
pub trait WarmVmHost: Send + Sync {
    type Vm: Clone + Send + Sync;

    /// Start a microVM whose root filesystem is `rootfs`, and wait until its guest agent answers. When the caller stops waiting, nothing of the microVM may be left, because the pool does not know it yet.
    async fn boot(&self, session: [u8; 16], rootfs: &RootfsSnapshot) -> FabricResult<Self::Vm>;

    /// Whether the microVM still runs.
    async fn is_running(&self, vm: &Self::Vm) -> bool;

    /// Make `rootfs` visible in the microVM, with [`crate::barrier::RootfsView::advance`] at the server of its FUSE mount, and return the epoch that the guest then sees.
    async fn advance(&self, vm: &Self::Vm, rootfs: &RootfsSnapshot) -> FabricResult<u64>;

    /// Send `request` to the guest agent and wait for the answer.
    async fn call(&self, vm: &Self::Vm, request: GuestAgentReq) -> FabricResult<GuestAgentResp>;

    /// Stop the microVM and release what it holds. One that has stopped already only has that released.
    async fn stop(&self, vm: &Self::Vm) -> FabricResult<()>;
}

/// One command of a session for a warm microVM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmExec {
    pub session: [u8; 16],
    /// Root filesystem that the command has to see at least.
    pub rootfs: RootfsSnapshot,
    pub spec: ExecSpec,
    pub stdin: Vec<u8>,
    /// Id for signals to the command.
    pub exec_id: Option<GuestExecId>,
}

/// Warm microVMs of this host by the session whose root filesystem they have.
#[derive(Debug)]
pub struct WarmPool<H: WarmVmHost> {
    host: H,
    slots: Mutex<BTreeMap<[u8; 16], SharedSlot<H::Vm>>>,
    /// The host needs the memory, so no microVM is started and the idle ones are stopped.
    collapsed: AtomicBool,
}

#[derive(Debug)]
struct Slot<V> {
    /// Held while the microVM starts, moves to another snapshot or stops, so that each of these happens once at a time.
    vm: futures_util::lock::Mutex<Option<V>>,
    /// Commands in the microVM. It only rises while `vm` is held.
    running: AtomicUsize,
}

type SharedSlot<V> = Arc<Slot<V>>;

/// A command in a microVM. Dropping it ends the count, also when the caller gave up waiting.
struct Running<V>(SharedSlot<V>);

impl<V> Running<V> {
    fn new(slot: &SharedSlot<V>) -> Self {
        slot.running.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(slot))
    }
}

impl<V> Drop for Running<V> {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<H: WarmVmHost> WarmPool<H> {
    pub fn new(host: H) -> Self {
        Self {
            host,
            slots: Mutex::new(BTreeMap::new()),
            collapsed: AtomicBool::new(false),
        }
    }

    /// Number of sessions that the pool keeps a place for.
    pub fn sessions(&self) -> usize {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.len()
    }

    pub const fn host(&self) -> &H {
        &self.host
    }

    fn slot(&self, session: [u8; 16]) -> SharedSlot<H::Vm> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = slots.entry(session).or_insert_with(|| {
            Arc::new(Slot {
                vm: futures_util::lock::Mutex::new(None),
                running: AtomicUsize::new(0),
            })
        });
        Arc::clone(slot)
    }

    /// The slot of `session`, if it ever had a command here and has not ended.
    fn existing_slot(&self, session: [u8; 16]) -> Option<SharedSlot<H::Vm>> {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.get(&session).map(Arc::clone)
    }

    /// Whether `slot` is still the one of `session`, and [`Self::forget`] has not removed it.
    fn is_current(&self, session: [u8; 16], slot: &SharedSlot<H::Vm>) -> bool {
        self.existing_slot(session)
            .is_some_and(|current| Arc::ptr_eq(&current, slot))
    }

    /// The microVM of `session` with `rootfs` visible in it, counted as busy until the second value is dropped.
    async fn claim(
        &self,
        session: [u8; 16],
        rootfs: &RootfsSnapshot,
    ) -> FabricResult<(H::Vm, Running<H::Vm>)> {
        let slot = self.slot(session);
        let mut held = slot.vm.lock().await;
        if self.collapsed.load(Ordering::SeqCst) {
            return Err(FabricError::Unsupported(
                "this host is short of memory and has no warm microVM".into(),
            ));
        }
        if !self.is_current(session, &slot) {
            return Err(FabricError::NotFound("the session has ended".into()));
        }
        if let Some(vm) = held.as_ref() {
            if !self.host.is_running(vm).await {
                self.host.stop(vm).await?;
                *held = None;
            }
        }
        let vm = match held.as_ref() {
            Some(vm) => vm.clone(),
            None => {
                let vm = self.host.boot(session, rootfs).await?;
                held.insert(vm).clone()
            }
        };
        let visible = self.host.advance(&vm, rootfs).await?;
        if visible < rootfs.epoch {
            return Err(FabricError::InvalidState(format!(
                "the warm microVM sees epoch {visible} of the root filesystem, and the command needs {}",
                rootfs.epoch
            )));
        }
        Ok((vm, Running::new(&slot)))
    }

    /// Start the microVM of `session` before a command needs it.
    ///
    /// # Errors
    ///
    /// Those of [`Self::exec`] before the command starts.
    pub async fn prepare(&self, session: [u8; 16], rootfs: &RootfsSnapshot) -> FabricResult<()> {
        self.claim(session, rootfs).await.map(drop)
    }

    /// Run a command in the warm microVM of its session, which starts if there is none, once the microVM sees the root filesystem that the command needs. The command gets the identity and process state of its [`ExecSpec`].
    ///
    /// # Errors
    ///
    /// [`FabricError::Unsupported`] when this host is short of memory, [`FabricError::Schema`] for process state that no process can have, and any error of the microVM. Up to the request to the guest agent the command has not started. No error is answered by running the command elsewhere or with less than its state.
    pub async fn exec(&self, exec: &WarmExec) -> FabricResult<ExecOutput> {
        let process = exec.spec.process_attributes();
        process.validate()?;
        let (vm, _running) = self.claim(exec.session, &exec.rootfs).await?;
        let request = GuestAgentReq::ExecIsolatedProcess {
            argv: exec.spec.argv.clone(),
            cwd: Some(exec.spec.cwd.clone()),
            env: exec.spec.env.clone(),
            stdin: exec.stdin.clone(),
            rootfs_epoch: exec.rootfs.epoch,
            exec_id: exec.exec_id,
            process: Some(process),
        };
        match self.host.call(&vm, request).await? {
            GuestAgentResp::ExecResult {
                exit_code,
                stdout,
                stderr,
            } => Ok(ExecOutput {
                exit_code,
                stdout,
                stderr,
            }),
            GuestAgentResp::Error { message } => Err(FabricError::Transport(format!(
                "the guest agent of the warm microVM: {message}"
            ))),
            other => Err(FabricError::InvalidState(format!(
                "the guest agent answered a command with {other:?}"
            ))),
        }
    }

    /// Signal a command that [`Self::exec`] runs for `session`, or with `all` its whole process group.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] when the session has no microVM here, and the error of the guest agent, which knows whether the command still runs.
    pub async fn signal(
        &self,
        session: [u8; 16],
        exec_id: GuestExecId,
        signal: u32,
        all: bool,
    ) -> FabricResult<()> {
        let vm = match self.existing_slot(session) {
            Some(slot) => slot.vm.lock().await.clone(),
            None => None,
        };
        let vm = vm.ok_or_else(|| {
            FabricError::NotFound("the session has no warm microVM on this host".into())
        })?;
        let request = GuestAgentReq::Signal {
            exec_id,
            signal,
            all,
        };
        match self.host.call(&vm, request).await? {
            GuestAgentResp::Ack => Ok(()),
            GuestAgentResp::Error { message } => Err(FabricError::NotFound(message)),
            other => Err(FabricError::InvalidState(format!(
                "the guest agent answered a signal with {other:?}"
            ))),
        }
    }

    /// MicroVMs that wait for a command.
    pub async fn idle(&self) -> u32 {
        let mut idle = 0;
        for slot in self.all_slots() {
            let held = slot.vm.lock().await;
            if held.is_some() && slot.running.load(Ordering::SeqCst) == 0 {
                idle += 1;
            }
        }
        idle
    }

    fn all_slots(&self) -> Vec<SharedSlot<H::Vm>> {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.values().map(Arc::clone).collect()
    }

    /// Give up the idle microVMs if `host` needs their memory, and take commands again when it no longer does. A microVM with a command in it is left alone, and stopped by a later call once it is idle. The host calls this for every report of its load.
    ///
    /// # Errors
    ///
    /// The first error of a microVM that did not stop. The others are stopped all the same, and the next call tries again.
    pub async fn adjust(&self, host: &HostLoad) -> FabricResult<()> {
        let collapse = needs_memory(host);
        self.collapsed.store(collapse, Ordering::SeqCst);
        if !collapse {
            return Ok(());
        }
        let mut result = Ok(());
        for slot in self.all_slots() {
            let mut held = slot.vm.lock().await;
            if slot.running.load(Ordering::SeqCst) > 0 {
                continue;
            }
            if let Some(vm) = held.as_ref() {
                match self.host.stop(vm).await {
                    Ok(()) => *held = None,
                    Err(error) => result = result.and(Err(error)),
                }
            }
        }
        result
    }

    /// Stop the microVM of a session that has ended, with any command in it.
    ///
    /// # Errors
    ///
    /// The error of the microVM that did not stop. It then stays in the pool.
    pub async fn forget(&self, session: [u8; 16]) -> FabricResult<()> {
        let Some(slot) = self.existing_slot(session) else {
            return Ok(());
        };
        let mut held = slot.vm.lock().await;
        if let Some(vm) = held.as_ref() {
            self.host.stop(vm).await?;
        }
        *held = None;
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&session);
        Ok(())
    }
}

/// Run a command of a session in a warm microVM of the best of `peers` for `arch`, and return that peer with the output.
///
/// The command is sent only after everything that the session has written is in the shared store, and the peer starts it only after its microVM sees that.
///
/// # Errors
///
/// [`FabricError::NotFound`] when no peer has the instruction set, the error of the flush, and that of `runner`. The command was not sent in the first two cases.
pub async fn offload_exec(
    parent: &impl ParentStaging,
    runner: &impl PeerRunner,
    inflight: &InflightOffloads,
    peers: &[HostLoad],
    arch: &str,
    spec: &ExecSpec,
) -> FabricResult<(HostId, ExecOutput)> {
    let (peer, _inflight) = inflight
        .reserve(peers, arch)
        .ok_or_else(|| FabricError::NotFound(format!("no peer runs {arch}")))?;
    let rootfs = parent.flush().await?;
    let output = runner
        .run(peer.host_id, PeerEnvironment::WarmVm { rootfs }, spec)
        .await?;
    Ok((peer.host_id, output))
}
