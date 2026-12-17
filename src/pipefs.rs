//! Async `bpf_iter` `pipefs` cut-through upgrade validator (`Host B -> Host C`).
//!
//! Launches pipelines transparently via `Host A`, and upgrades direct `B -> C` splicing ONLY when:
//! - `i_pipe->readers == 1 && i_pipe->writers == 1`
//! - `file_ref_read(&file->f_ref) == 1` (zero extra `dup()` / forked holders)
//! - `kcmp(KCMP_FILE)` & same-direction match
//! - `/proc/<pid>/ns/*` match across sibling processes
//! - `cost/RTT(B -> C) <= cost/RTT(B -> A -> C)`

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Concrete `pipefs` rejection reason forcing retention via `Host A`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum PipeRejectReason {
    #[error("i_pipe readers ({readers}) != 1 or writers ({writers}) != 1")]
    MultiReaderOrWriter { readers: u32, writers: u32 },
    #[error("file_ref_read(&file->f_ref) == {f_ref} != 1 (dup/shared fd holder)")]
    SharedFileRefCount { f_ref: u32 },
    #[error("kcmp(KCMP_FILE) mismatch across pipe halves")]
    KcmpMismatch,
    #[error("/proc/<pid>/ns/* namespace mismatch")]
    NamespaceMismatch,
    #[error("pipe halves do not point in compatible read/write direction")]
    DirectionMismatch,
    #[error("direct B->C cost/RTT ({b_c}) worse than relayed B->A->C ({b_a_c})")]
    DirectPathMoreExpensive { b_c: u64, b_a_c: u64 },
}

/// Snapshot observed by `bpf_iter` pipe + procfs inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeEndpointInspection {
    pub i_pipe_readers: u32,
    pub i_pipe_writers: u32,
    pub file_ref_count: u32,
    pub kcmp_file_equal: bool,
    pub ns_match: bool,
    pub same_direction: bool,
    pub cost_rtt_b_to_c_us: u64,
    pub cost_rtt_b_a_c_us: u64,
}

/// Outcome of evaluating a sibling pipeline cut-through upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PipefsCutThroughDecision {
    UpgradeDirectBToC,
    KeepHostARelay(PipeRejectReason),
}

/// Evaluate all `bpf_iter` `i_pipe` + `f_ref == 1` + `kcmp` + ns + path-cost invariants.
pub fn evaluate_pipefs_cutthrough(insp: &PipeEndpointInspection) -> PipefsCutThroughDecision {
    if insp.i_pipe_readers != 1 || insp.i_pipe_writers != 1 {
        return PipefsCutThroughDecision::KeepHostARelay(
            PipeRejectReason::MultiReaderOrWriter {
                readers: insp.i_pipe_readers,
                writers: insp.i_pipe_writers,
            },
        );
    }
    if insp.file_ref_count != 1 {
        return PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::SharedFileRefCount {
            f_ref: insp.file_ref_count,
        });
    }
    if !insp.kcmp_file_equal {
        return PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::KcmpMismatch);
    }
    if !insp.ns_match {
        return PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::NamespaceMismatch);
    }
    if !insp.same_direction {
        return PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::DirectionMismatch);
    }
    if insp.cost_rtt_b_to_c_us > insp.cost_rtt_b_a_c_us {
        return PipefsCutThroughDecision::KeepHostARelay(
            PipeRejectReason::DirectPathMoreExpensive {
                b_c: insp.cost_rtt_b_to_c_us,
                b_a_c: insp.cost_rtt_b_a_c_us,
            },
        );
    }
    PipefsCutThroughDecision::UpgradeDirectBToC
}
