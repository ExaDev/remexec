//! Choice of the peer that takes a command, by what each host last reported and by the commands it already has from here.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fabric_schema::identity::HostId;

/// Sum of the CPU and memory pressure, in basis points, from which a host is taken as stalled.
const STALLED_PRESSURE_BP: u32 = 2_500;
/// Hosts whose pressure differs by less than this many basis points count as equally loaded.
const PRESSURE_STEP_BP: u32 = 500;

/// Load of one host, as it last reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLoad {
    pub host_id: HostId,
    pub node_name: String,
    /// Operating system and instruction set, named as in [`std::env::consts`].
    pub os: String,
    pub arch: String,
    pub vcpus: u32,
    pub mem_total_bytes: u64,
    pub mem_free_bytes: u64,
    /// `some avg10` of `/proc/pressure/cpu` and `/proc/pressure/memory`, in basis points.
    pub psi_cpu_bp: u32,
    pub psi_mem_bp: u32,
    /// Warm microVMs that wait for a command.
    pub warm_slots: u32,
}

impl HostLoad {
    /// Sort key of this host for a new command that comes on top of `inflight` others. The lowest key is the best host.
    ///
    /// A Linux host wins, because its warm microVMs start on KVM. Then the host with the fewest commands from here, since a report is older than the commands sent after it. Then one that is not stalled, one with a warm microVM, the lower pressure and the most free memory. The id decides last, so that equal hosts always sort alike.
    fn rank(&self, inflight: u32) -> impl Ord {
        let pressure = self.psi_cpu_bp.saturating_add(self.psi_mem_bp);
        (
            self.os != "linux",
            inflight,
            pressure >= STALLED_PRESSURE_BP,
            self.warm_slots == 0,
            pressure / PRESSURE_STEP_BP,
            Reverse(self.mem_free_bytes),
            self.host_id,
        )
    }
}

/// Commands that this host has sent to each peer and that have not finished.
#[derive(Debug, Clone, Default)]
pub struct InflightOffloads {
    counts: Arc<Mutex<BTreeMap<HostId, u32>>>,
}

impl InflightOffloads {
    /// The counts are valid after every single step on them, so a panic elsewhere does not spoil them.
    fn counts(&self) -> MutexGuard<'_, BTreeMap<HostId, u32>> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Number of unfinished commands on `peer`.
    pub fn on(&self, peer: HostId) -> u32 {
        self.counts().get(&peer).copied().unwrap_or(0)
    }

    /// Count a command on `peer` until the result is dropped.
    pub fn begin(&self, peer: HostId) -> InflightOffload {
        *self.counts().entry(peer).or_insert(0) += 1;
        InflightOffload {
            offloads: self.clone(),
            peer,
        }
    }

    /// Best host of `peers` for a command that needs the instruction set `arch`.
    pub fn best_peer<'a>(&self, peers: &'a [HostLoad], arch: &str) -> Option<&'a HostLoad> {
        best(&self.counts(), peers, arch)
    }

    /// Choose the best host of `peers` for a command that needs `arch`, and count the command on it. Both are one step, so commands that start together do not all see the same idle host.
    pub fn reserve<'a>(
        &self,
        peers: &'a [HostLoad],
        arch: &str,
    ) -> Option<(&'a HostLoad, InflightOffload)> {
        let mut counts = self.counts();
        let peer = best(&counts, peers, arch)?;
        *counts.entry(peer.host_id).or_insert(0) += 1;
        let offload = InflightOffload {
            offloads: self.clone(),
            peer: peer.host_id,
        };
        Some((peer, offload))
    }
}

fn best<'a>(
    counts: &BTreeMap<HostId, u32>,
    peers: &'a [HostLoad],
    arch: &str,
) -> Option<&'a HostLoad> {
    peers
        .iter()
        .filter(|peer| peer.arch == arch)
        .min_by_key(|peer| peer.rank(counts.get(&peer.host_id).copied().unwrap_or(0)))
}

/// One unfinished command on a peer. Dropping it ends the count, also when the command failed or was cancelled.
#[derive(Debug)]
#[must_use = "the command counts only as long as this value lives"]
pub struct InflightOffload {
    offloads: InflightOffloads,
    peer: HostId,
}

impl InflightOffload {
    pub fn peer(&self) -> HostId {
        self.peer
    }
}

impl Drop for InflightOffload {
    fn drop(&mut self) {
        let mut counts = self.offloads.counts();
        if let Some(count) = counts.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.peer);
            }
        }
    }
}
