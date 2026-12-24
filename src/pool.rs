//! The hosts of the fleet as one pool of workers for distributed programs.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::str::FromStr;

use fabric_schema::guest_rpc::{GuestFleetResp, PoolExecNodeResult, PoolNodeInfo};
use fabric_schema::identity::HostId;
use fabric_traits::{ExecSpec, FabricError, FabricResult};
use futures_util::future::join_all;

use crate::fleet::InflightOffloads;
use crate::peer::{PeerEnvironment, PeerRunner};

/// Exit code of a node on which the command has no result. No process can end with it.
pub const NO_RESULT: i32 = -1;

/// Name that stands for every node.
pub const ALL_NODES: &str = "all";

/// One host of the pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolNode {
    pub host_id: HostId,
    pub info: PoolNodeInfo,
}

/// Layout of the file that tells a distributed runtime its hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostfileFormat {
    /// `host slots=N`, as `mpirun` of Open MPI and the launcher of DeepSpeed read it.
    Slots,
    /// One host per line and nothing else. `dask ssh` takes every word of the file for a host.
    Hosts,
}

impl FromStr for HostfileFormat {
    type Err = FabricError;

    /// Format for the runtime `mpi`, `torch`, `ray` or `dask`.
    fn from_str(runtime: &str) -> FabricResult<Self> {
        match runtime {
            "mpi" | "torch" => Ok(Self::Slots),
            "ray" | "dask" => Ok(Self::Hosts),
            other => Err(FabricError::Unsupported(format!(
                "no hostfile format for the runtime '{other}'"
            ))),
        }
    }
}

/// Every host that takes work, in the order of their names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPool {
    nodes: Vec<PoolNode>,
}

impl WorkerPool {
    /// # Errors
    ///
    /// [`FabricError::AlreadyExists`] when two nodes have the same name, because a name then does not say which one is meant.
    pub fn new(mut nodes: Vec<PoolNode>) -> FabricResult<Self> {
        nodes.sort_by(|a, b| a.info.node_name.cmp(&b.info.node_name));
        for pair in nodes.windows(2) {
            if pair[0].info.node_name == pair[1].info.node_name {
                return Err(FabricError::AlreadyExists(format!(
                    "two nodes have the name '{}'",
                    pair[0].info.node_name
                )));
            }
        }
        Ok(Self { nodes })
    }

    /// The nodes and their sums, as the answer to a guest.
    pub fn status(&self) -> GuestFleetResp {
        GuestFleetResp::PoolStatus {
            total_vcpus: self.nodes.iter().map(|node| node.info.vcpus).sum(),
            total_mem_bytes: self
                .nodes
                .iter()
                .map(|node| node.info.mem_total_bytes)
                .sum(),
            nodes: self.nodes.iter().map(|node| node.info.clone()).collect(),
        }
    }

    /// The nodes with these names. An empty list and [`ALL_NODES`] stand for every node.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] when a name is not in the pool. A program that needs three hosts must not start on two.
    pub fn select(&self, names: &[String]) -> FabricResult<Vec<&PoolNode>> {
        let wanted: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        if wanted.is_empty() || (wanted.len() == 1 && wanted.contains(ALL_NODES)) {
            return Ok(self.nodes.iter().collect());
        }
        wanted
            .into_iter()
            .map(|name| {
                self.nodes
                    .iter()
                    .find(|node| node.info.node_name == name)
                    .ok_or_else(|| {
                        FabricError::NotFound(format!("no node '{name}' in the worker pool"))
                    })
            })
            .collect()
    }

    /// Hostfile of the nodes with these names.
    ///
    /// # Errors
    ///
    /// Those of [`Self::select`].
    pub fn hostfile(&self, format: HostfileFormat, names: &[String]) -> FabricResult<String> {
        let mut file = String::new();
        for PoolNode { info, .. } in self.select(names)? {
            let line = match format {
                HostfileFormat::Slots => {
                    writeln!(file, "{} slots={}", info.mesh_fqdn, info.vcpus)
                }
                HostfileFormat::Hosts => writeln!(file, "{}", info.mesh_fqdn),
            };
            line.map_err(|e| FabricError::InvalidState(format!("write hostfile: {e}")))?;
        }
        Ok(file)
    }

    /// Run `spec` on every node with these names at once and wait for all of them. The results are in the order of the names. A node without a result has [`NO_RESULT`] and the reason as its standard error, and does not disturb the others.
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] for an empty command, and those of [`Self::select`]. The command has then not started anywhere.
    pub async fn exec(
        &self,
        runner: &impl PeerRunner,
        inflight: &InflightOffloads,
        names: &[String],
        environment: PeerEnvironment,
        spec: &ExecSpec,
    ) -> FabricResult<Vec<PoolExecNodeResult>> {
        if spec.argv.is_empty() {
            return Err(FabricError::InvalidState("the command is empty".into()));
        }
        let runs = self.select(names)?.into_iter().map(|node| async move {
            let _inflight = inflight.begin(node.host_id);
            let node_name = node.info.node_name.clone();
            match runner.run(node.host_id, environment, spec).await {
                Ok(output) => PoolExecNodeResult {
                    node_name,
                    exit_code: output.exit_code,
                    stdout: output.stdout,
                    stderr: output.stderr,
                },
                Err(error) => PoolExecNodeResult {
                    node_name,
                    exit_code: NO_RESULT,
                    stdout: Vec::new(),
                    stderr: error.to_string().into_bytes(),
                },
            }
        });
        Ok(join_all(runs).await)
    }
}
