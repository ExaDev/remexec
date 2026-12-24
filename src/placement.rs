//! Whether a command stays in the session's microVM or goes to a peer.

use fabric_schema::guest_rpc::GuestFleetResp;

use crate::fleet::{HostLoad, InflightOffloads};

/// Pressure (`some avg10`, in basis points) from which new commands leave a microVM, and from which a host gives up its warm microVMs.
pub const PRESSURE_LIMIT_BP: u32 = 1_000;

/// Programs that use every processor they get, so that a larger peer finishes them with less work left for this host.
const PARALLEL_PROGRAMS: [&str; 18] = [
    "c++",
    "cargo",
    "cc",
    "clang",
    "clang++",
    "cmake",
    "ffmpeg",
    "g++",
    "gcc",
    "ld",
    "ld.lld",
    "lld",
    "llama-cli",
    "llama-server",
    "make",
    "mold",
    "ninja",
    "pytest",
];

/// Processors and memory of this host, of its best peer and of the whole cluster. The host publishes it to its guests, which have no other view of the peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterHeadroom {
    pub local_vcpus: u32,
    pub local_mem_bytes: u64,
    pub best_peer: Option<PeerHeadroom>,
    pub total_vcpus: u32,
    pub total_mem_bytes: u64,
}

/// Headroom of the peer that would take the next command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHeadroom {
    pub node_name: String,
    pub vcpus: u32,
    pub mem_free_bytes: u64,
}

impl ClusterHeadroom {
    /// Headroom as `local` sees it. The best peer is one with the instruction set of `local`, because no other peer can take a command of its guests as it is.
    pub fn new(local: &HostLoad, peers: &[HostLoad], inflight: &InflightOffloads) -> Self {
        let hosts = || std::iter::once(local).chain(peers);
        Self {
            local_vcpus: local.vcpus,
            local_mem_bytes: local.mem_total_bytes,
            best_peer: inflight
                .best_peer(peers, &local.arch)
                .map(|peer| PeerHeadroom {
                    node_name: peer.node_name.clone(),
                    vcpus: peer.vcpus,
                    mem_free_bytes: peer.mem_free_bytes,
                }),
            total_vcpus: hosts().map(|host| host.vcpus).sum(),
            total_mem_bytes: hosts().map(|host| host.mem_total_bytes).sum(),
        }
    }

    /// Headroom that a host sent, or `None` for another answer.
    pub fn from_response(response: &GuestFleetResp) -> Option<Self> {
        let GuestFleetResp::ClusterHeadroom {
            local_vcpus,
            local_mem_bytes,
            best_peer_name,
            best_peer_vcpus,
            best_peer_mem_free_bytes,
            total_cluster_vcpus,
            total_cluster_mem_bytes,
        } = response
        else {
            return None;
        };
        Some(Self {
            local_vcpus: *local_vcpus,
            local_mem_bytes: *local_mem_bytes,
            best_peer: best_peer_name.as_ref().map(|node_name| PeerHeadroom {
                node_name: node_name.clone(),
                vcpus: *best_peer_vcpus,
                mem_free_bytes: *best_peer_mem_free_bytes,
            }),
            total_vcpus: *total_cluster_vcpus,
            total_mem_bytes: *total_cluster_mem_bytes,
        })
    }
}

impl From<ClusterHeadroom> for GuestFleetResp {
    fn from(headroom: ClusterHeadroom) -> Self {
        let (best_peer_name, best_peer_vcpus, best_peer_mem_free_bytes) = match headroom.best_peer {
            Some(peer) => (Some(peer.node_name), peer.vcpus, peer.mem_free_bytes),
            None => (None, 0, 0),
        };
        Self::ClusterHeadroom {
            local_vcpus: headroom.local_vcpus,
            local_mem_bytes: headroom.local_mem_bytes,
            best_peer_name,
            best_peer_vcpus,
            best_peer_mem_free_bytes,
            total_cluster_vcpus: headroom.total_vcpus,
            total_cluster_mem_bytes: headroom.total_mem_bytes,
        }
    }
}

/// When the only command of an idle microVM goes to a peer. It is placed for headroom only if it is a parallel program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HeadroomPolicy {
    /// It never does.
    LocalOnly,
    /// It does if the peer has at least twice the processors of this host.
    #[default]
    LargerPeer,
    /// It does if there is a peer.
    PreferPeer,
}

/// What a microVM knows when a command starts in it.
#[derive(Debug, Clone, Copy)]
pub struct ExecDemand<'a> {
    /// `argv[0]` or the path of the program.
    pub program: &'a str,
    /// Commands of this session that already run in the microVM.
    pub active: usize,
    pub psi_cpu_bp: u32,
    pub psi_mem_bp: u32,
}

/// Decides for each command of a session where it runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlacementPolicy {
    pub headroom: HeadroomPolicy,
    /// Names of parallel programs besides the known ones.
    pub parallel_programs: Vec<String>,
}

/// Why a command goes to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffloadReason {
    /// Another command of the session already runs here.
    Concurrent,
    /// The microVM is short of processors or memory.
    Pressure,
    /// The command is alone, and a peer has more headroom for it.
    Headroom,
}

impl PlacementPolicy {
    /// Why the command goes to a peer, or `None` if it runs in the microVM. Without a peer every command runs in the microVM.
    pub fn offload(
        &self,
        demand: &ExecDemand<'_>,
        headroom: &ClusterHeadroom,
    ) -> Option<OffloadReason> {
        let peer = headroom.best_peer.as_ref()?;
        if demand.active > 0 {
            return Some(OffloadReason::Concurrent);
        }
        if demand.psi_cpu_bp >= PRESSURE_LIMIT_BP || demand.psi_mem_bp >= PRESSURE_LIMIT_BP {
            return Some(OffloadReason::Pressure);
        }
        let wanted = match self.headroom {
            HeadroomPolicy::LocalOnly => false,
            HeadroomPolicy::LargerPeer => peer.vcpus >= headroom.local_vcpus.saturating_mul(2),
            HeadroomPolicy::PreferPeer => true,
        };
        (wanted && self.is_parallel(demand.program)).then_some(OffloadReason::Headroom)
    }

    fn is_parallel(&self, program: &str) -> bool {
        let name = program.rsplit('/').next().unwrap_or(program);
        PARALLEL_PROGRAMS.contains(&name) || self.parallel_programs.iter().any(|p| p == name)
    }
}

/// `some avg10` of a file in `/proc/pressure`, in basis points, or `None` if `contents` has no such value.
pub fn parse_pressure_bp(contents: &str) -> Option<u32> {
    let some = contents
        .lines()
        .find_map(|line| line.strip_prefix("some "))?;
    let percent = some
        .split_whitespace()
        .find_map(|field| field.strip_prefix("avg10="))?;
    // The kernel always prints two decimals, so the digits without the point are the basis points.
    let (whole, hundredths) = percent.split_once('.')?;
    if hundredths.len() != 2 {
        return None;
    }
    let whole: u32 = whole.parse().ok()?;
    let hundredths: u32 = hundredths.parse().ok()?;
    whole.checked_mul(100)?.checked_add(hundredths)
}
