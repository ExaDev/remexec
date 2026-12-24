#![forbid(unsafe_code)]
//! `remexec` — Kernel-Implicit Depth-1 `execve` Interceptor & Dispatcher for Fabric
//!
//! Coordinates:
//! - Minimal guest `fs/exec.c` `bprm` hook + stock `BINFMT_MISC` (`F`/`O`/`P`) & wrapper shells
//! - `#![no_std]` `/run/fabric/stub-exec` handoff (`SO_PEERCRED`, `FD_CLOEXEC`, `traceparent`)
//! - Async `bpf_iter` `i_pipe` + `f_ref == 1` + `kcmp` `pipefs` cut-through upgrade
//! - 2-level `memoize = hermetic` caching with clean-exit `COSE_Sign1` receipts
//! - Depth-1 dispatching over `fabric_traits::RemoteRunner`

#[cfg(unix)]
pub mod agent;
pub mod barrier;
pub mod binfmt;
pub mod bprm;
pub mod fleet;
pub mod gpu;
pub mod memoize;
pub mod peer;
pub mod pipefs;
pub mod placement;
pub mod pool;
#[cfg(target_os = "linux")]
pub mod procfs;
pub mod warm;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::exec::{
    DroppedCapabilities, HermeticMemoizeKey, MemoizeEntry, MemoizeTarget, ResourceLimit,
    SelfSyscallState, SignalState, StdioMode,
};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::otel::W3cTraceContext;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{ExecProcessHandle, ExecSpec, FabricError, FabricResult, RemoteRunner};

#[cfg(unix)]
pub use agent::{StubAgent, StubAgentConfig};
pub use binfmt::{BinfmtError, BinfmtMiscRegistration};
pub use bprm::{
    BinfmtMiscSpec, BprmExecContext, BprmInterceptor, BypassReason, InterceptDecision, ELF_MAGIC,
};
pub use fabric_stub_exec::{
    decode_handoff_request, encode_handoff, DroppedCaps, InterceptFlags, PeerCred, RlimitStat,
    StdFdKind, StdFdStat, StubHandoffReply, StubHandoffRequest,
};
pub use memoize::{CachedExecution, HermeticMemoizeCache, HermeticReceiptPayload};
pub use pipefs::{
    evaluate_pipefs_cutthrough, PipeEndpointInspection, PipeRejectReason, PipefsCutThroughDecision,
};

/// Crate revision aligned with Milestone M12 (B6 live stub-exec, handoff agent, `BINFMT_MISC`
/// registration and `/proc` pipe inspection).
pub const CONTRACT_REVISION: &str = "m12-remexec-b6";

/// Properties of the guest that enter the Level-1 memoize key and that a handoff does not carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestProfile {
    pub arch: String,
    pub cpu_isa: String,
    pub cpu_abi_profile: String,
    pub runtime_id: RuntimeId,
    pub artifact_root: Digest32,
}

/// Self-syscall state a handoff reports, in the form the remote side restores.
fn process_state(handoff: &StubHandoffRequest) -> FabricResult<SelfSyscallState> {
    let stdio = |fd: i32| {
        let stat = handoff.std_fds.iter().find(|stat| stat.fd == fd);
        let stat = stat.ok_or_else(|| {
            FabricError::InvalidState(format!("handoff does not describe descriptor {fd}"))
        })?;
        Ok::<_, FabricError>(match stat.kind {
            StdFdKind::Closed => StdioMode::Closed,
            StdFdKind::DevNull => StdioMode::DevNull,
            StdFdKind::RegularFile { content_blake3 } => StdioMode::RegularFile {
                content: content_blake3.map(Digest32),
            },
            StdFdKind::Pipe => StdioMode::Pipe,
            StdFdKind::Tty { rows, cols } => StdioMode::Tty { rows, cols },
            StdFdKind::Other => StdioMode::Other,
        })
    };
    Ok(SelfSyscallState {
        umask: handoff.umask,
        groups: handoff.groups.clone(),
        signals: SignalState {
            blocked: handoff.sigprocmask,
            ignored: handoff.ignored_signals,
        },
        rlimits: handoff
            .rlimits
            .iter()
            .map(|limit| ResourceLimit {
                resource: limit.resource,
                soft: limit.soft,
                hard: limit.hard,
            })
            .collect(),
        dropped_caps: DroppedCapabilities {
            bounding: handoff.dropped_caps.bounding,
            inheritable: handoff.dropped_caps.inheritable,
            ambient: handoff.dropped_caps.ambient,
        },
        foreground_pgid: (handoff.tcgetpgrp >= 0).then_some(handoff.tcgetpgrp),
        stdin: stdio(0)?,
        stdout: stdio(1)?,
        stderr: stdio(2)?,
    })
}

/// Execution request for `handoff`, and its Level-1 key unless its standard streams rule out memoization.
fn exec_request(
    handoff: &StubHandoffRequest,
    guest: &GuestProfile,
) -> FabricResult<(ExecSpec, Option<HermeticMemoizeKey>)> {
    let binary_hash = <[u8; 32]>::try_from(handoff.binary_blake3.as_slice())
        .map_err(|_| FabricError::InvalidState("binary_blake3 must be 32 bytes".into()))?;
    let trace = handoff
        .traceparent
        .as_deref()
        .and_then(|tp| W3cTraceContext::from_traceparent(tp).ok())
        .map(|trace| W3cTraceContext {
            tracestate: handoff.tracestate.clone(),
            baggage: handoff.baggage.clone(),
            ..trace
        });
    let spec = ExecSpec {
        argv: handoff.argv.clone(),
        env: handoff.env.clone(),
        cwd: handoff.cwd.clone(),
        uid: handoff.peer_cred.uid,
        gid: handoff.peer_cred.gid,
        pty: handoff.tcgetpgrp >= 0,
        memoize_hermetic: false,
        trace,
        state: process_state(handoff)?,
    };
    let key = spec.memoize_key(MemoizeTarget {
        arch: guest.arch.clone(),
        cpu_isa: guest.cpu_isa.clone(),
        cpu_abi_profile: guest.cpu_abi_profile.clone(),
        guest_page_size: handoff.page_size,
        runtime_id: guest.runtime_id.clone(),
        artifact_root: guest.artifact_root,
        binary_hash: Digest32(binary_hash),
    });
    Ok((spec, key))
}

/// Result of dispatching a depth-1 intercepted process through `remexec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchOutcome {
    ExecutedLocally { reason: BypassReason },
    HermeticCacheHit { output_cas_root: Digest32 },
    DispatchedRemote { handle: ExecProcessHandle },
}

/// Depth-1 orchestrator stitching `BprmInterceptor`, `HermeticMemoizeCache`, `PipefsCutThrough`,
/// and any backing [`RemoteRunner`].
#[derive(Debug)]
pub struct RemexecDispatcher<R: RemoteRunner> {
    runner: R,
    interceptor: BprmInterceptor,
    memo_cache: Arc<Mutex<HermeticMemoizeCache>>,
}

impl<R: RemoteRunner> RemexecDispatcher<R> {
    pub fn new(runner: R) -> Self {
        Self {
            runner,
            interceptor: BprmInterceptor::default(),
            memo_cache: Arc::new(Mutex::new(HermeticMemoizeCache::default())),
        }
    }

    /// Evaluate `bprm`, validate `#![no_std]` `stub-exec` handoff packet, check 2-level hermetic memoize,
    /// and dispatch remotely via [`RemoteRunner`] when eligible.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_handoff(
        &self,
        session_id: [u8; 16],
        ctx: &BprmExecContext,
        handoff: &StubHandoffRequest,
        guest: &GuestProfile,
        input_tree_root: Digest32,
        verifying_key: &VerifyingKey,
        memoize_hermetic: bool,
    ) -> FabricResult<DispatchOutcome> {
        match self.interceptor.evaluate_exec(ctx) {
            InterceptDecision::RunLocal { reason, .. } => {
                return Ok(DispatchOutcome::ExecutedLocally { reason });
            }
            InterceptDecision::RedirectToStub {
                execfd_cloexec,
                set_in_stub,
                ..
            } => {
                if !execfd_cloexec
                    || !set_in_stub
                    || !handoff.fd_cloexec_verified
                    || handoff.execfd < 0
                {
                    return Err(FabricError::Denied(
                        "stub-exec handoff missing FD_CLOEXEC or invalid execfd".into(),
                    ));
                }
            }
        }

        let (mut spec, key) = exec_request(handoff, guest)?;
        if let Some(key) = key.filter(|_| memoize_hermetic) {
            {
                let cache = self
                    .memo_cache
                    .lock()
                    .map_err(|_| FabricError::InvalidState("memoize cache poisoned".into()))?;
                if let Some(hit) = cache.lookup(&key, input_tree_root, verifying_key)? {
                    return Ok(DispatchOutcome::HermeticCacheHit {
                        output_cas_root: hit.output_cas_root,
                    });
                }
            }
            let recorded = self.runner.lookup_hermetic_memoize(&key).await?;
            if let Some(hit) = recorded
                .iter()
                .find(|entry| entry.observed_input_root == input_tree_root)
            {
                return Ok(DispatchOutcome::HermeticCacheHit {
                    output_cas_root: hit.output_root,
                });
            }
            spec.memoize_hermetic = true;
        }
        let handle = self.runner.spawn(session_id, spec).await?;
        Ok(DispatchOutcome::DispatchedRemote { handle })
    }

    /// Wait for a remotely dispatched process and return its exit code.
    pub async fn wait(&self, exec_id: [u8; 16]) -> FabricResult<i32> {
        self.runner.wait(exec_id).await
    }

    /// Upgrade an active pipeline (`Host B -> Host C`) only if all `bpf_iter` `i_pipe` / `f_ref == 1`
    /// / `kcmp` / namespace / path-cost invariants pass.
    pub async fn try_upgrade_pipefs(
        &self,
        exec_id: [u8; 16],
        pid: u32,
        inspection: &PipeEndpointInspection,
    ) -> FabricResult<PipefsCutThroughDecision> {
        let decision = evaluate_pipefs_cutthrough(inspection);
        if decision == PipefsCutThroughDecision::UpgradeDirectBToC {
            let upgraded = self.runner.upgrade_pipefs_cutthrough(exec_id, pid).await?;
            if !upgraded {
                return Ok(PipefsCutThroughDecision::KeepHostARelay(
                    PipeRejectReason::SharedFileRefCount { f_ref: 2 },
                ));
            }
        }
        Ok(decision)
    }

    /// Record the output of a finished `handoff`, and return whether it can be replayed. A non-zero exit and standard streams that rule out memoization are not recorded.
    #[allow(clippy::too_many_arguments)]
    pub fn record_completion(
        &self,
        handoff: &StubHandoffRequest,
        guest: &GuestProfile,
        input_tree_root: Digest32,
        output_cas_root: Digest32,
        exit_code: i32,
        signing_key: &SigningKey,
        signer_id: HostId,
    ) -> FabricResult<bool> {
        let (_, Some(key)) = exec_request(handoff, guest)? else {
            return Ok(false);
        };
        let entry = MemoizeEntry {
            observed_input_root: input_tree_root,
            output_root: output_cas_root,
        };
        let mut cache = self
            .memo_cache
            .lock()
            .map_err(|_| FabricError::InvalidState("memoize cache poisoned".into()))?;
        let stored = cache.record_clean_exit(&key, entry, exit_code, signing_key, signer_id)?;
        Ok(stored.is_some())
    }
}

type SimProcState = (ExecSpec, i32, bool, Option<(u16, u16)>, Vec<i32>);

/// Pure-Rust in-memory [`RemoteRunner`] useful for unit tests and local dry-runs.
#[derive(Debug)]
pub struct LocalSimulatedRemoteRunner {
    remote_host: HostId,
    procs: Mutex<BTreeMap<[u8; 16], SimProcState>>,
    memo_entries: Mutex<BTreeMap<Digest32, Vec<MemoizeEntry>>>,
    next_id: Mutex<u64>,
}

impl LocalSimulatedRemoteRunner {
    pub fn new(remote_host: HostId) -> Self {
        Self {
            remote_host,
            procs: Mutex::new(BTreeMap::new()),
            memo_entries: Mutex::new(BTreeMap::new()),
            next_id: Mutex::new(1),
        }
    }

    pub fn seed_memoize(&self, key: &HermeticMemoizeKey, entry: MemoizeEntry) -> FabricResult<()> {
        let mut entries = self
            .memo_entries
            .lock()
            .map_err(|_| FabricError::InvalidState("memo lock poisoned".into()))?;
        entries.entry(key.digest()?).or_default().push(entry);
        Ok(())
    }
}

#[async_trait]
impl RemoteRunner for LocalSimulatedRemoteRunner {
    async fn spawn(
        &self,
        _session_id: [u8; 16],
        spec: ExecSpec,
    ) -> FabricResult<ExecProcessHandle> {
        let seq = {
            let mut n = self
                .next_id
                .lock()
                .map_err(|_| FabricError::InvalidState("id lock poisoned".into()))?;
            let val = *n;
            *n = n.saturating_add(1);
            val
        };
        let mut exec_id = [0u8; 16];
        exec_id[..8].copy_from_slice(&seq.to_be_bytes());
        if let Ok(mut p) = self.procs.lock() {
            p.insert(exec_id, (spec, 0, false, None, Vec::new()));
        }
        Ok(ExecProcessHandle {
            exec_id,
            remote_host_id: self.remote_host,
            cutthrough_upgraded: false,
        })
    }

    async fn signal_pgroup(&self, exec_id: [u8; 16], sig: i32) -> FabricResult<()> {
        let mut p = self
            .procs
            .lock()
            .map_err(|_| FabricError::InvalidState("proc lock poisoned".into()))?;
        let entry = p
            .get_mut(&exec_id)
            .ok_or_else(|| FabricError::NotFound("exec_id unknown".into()))?;
        entry.4.push(sig);
        if sig == 9 || sig == 15 {
            entry.1 = 128 + sig;
        }
        Ok(())
    }

    async fn resize_pty(&self, exec_id: [u8; 16], rows: u16, cols: u16) -> FabricResult<()> {
        let mut p = self
            .procs
            .lock()
            .map_err(|_| FabricError::InvalidState("proc lock poisoned".into()))?;
        let entry = p
            .get_mut(&exec_id)
            .ok_or_else(|| FabricError::NotFound("exec_id unknown".into()))?;
        entry.3 = Some((rows, cols));
        Ok(())
    }

    async fn wait(&self, exec_id: [u8; 16]) -> FabricResult<i32> {
        let p = self
            .procs
            .lock()
            .map_err(|_| FabricError::InvalidState("proc lock poisoned".into()))?;
        let entry = p
            .get(&exec_id)
            .ok_or_else(|| FabricError::NotFound("exec_id unknown".into()))?;
        Ok(entry.1)
    }

    async fn upgrade_pipefs_cutthrough(&self, exec_id: [u8; 16], _pid: u32) -> FabricResult<bool> {
        let mut p = self
            .procs
            .lock()
            .map_err(|_| FabricError::InvalidState("proc lock poisoned".into()))?;
        let entry = p
            .get_mut(&exec_id)
            .ok_or_else(|| FabricError::NotFound("exec_id unknown".into()))?;
        entry.2 = true;
        Ok(true)
    }

    async fn lookup_hermetic_memoize(
        &self,
        key: &HermeticMemoizeKey,
    ) -> FabricResult<Vec<MemoizeEntry>> {
        let entries = self
            .memo_entries
            .lock()
            .map_err(|_| FabricError::InvalidState("memo lock poisoned".into()))?;
        Ok(entries.get(&key.digest()?).cloned().unwrap_or_default())
    }
}
