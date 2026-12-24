//! The fleet as one pool of workers.

mod fake_fleet;

use fabric_schema::guest_rpc::{GuestFleetResp, PoolNodeInfo};
use fabric_schema::lease::Digest32;
use fabric_traits::FabricError;
use fake_fleet::{host_id, spec, FakeFleet};
use remexec::peer::{PeerEnvironment, RootfsSnapshot};
use remexec::pool::{HostfileFormat, PoolNode, WorkerPool, NO_RESULT};

const WARM_VM: PeerEnvironment = PeerEnvironment::WarmVm {
    rootfs: RootfsSnapshot {
        digest: Digest32([5; 32]),
        epoch: 7,
    },
};

fn node(id: u8, vcpus: u32) -> PoolNode {
    PoolNode {
        host_id: host_id(id),
        info: PoolNodeInfo {
            node_name: format!("node-{id}"),
            os: "linux".into(),
            arch: "x86_64".into(),
            vcpus,
            mem_total_bytes: 1 << 30,
            mem_free_bytes: 1 << 29,
            gpus: Vec::new(),
            mesh_fqdn: format!("node-{id}.example"),
        },
    }
}

fn pool() -> WorkerPool {
    WorkerPool::new(vec![node(3, 16), node(1, 4), node(2, 8)]).unwrap()
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

#[test]
fn the_status_lists_every_node_by_name_with_the_sums() {
    let expected = GuestFleetResp::PoolStatus {
        total_vcpus: 28,
        total_mem_bytes: 3 << 30,
        nodes: vec![node(1, 4).info, node(2, 8).info, node(3, 16).info],
    };
    assert_eq!(pool().status(), expected);
}

#[test]
fn nodes_are_selected_by_name_and_an_unknown_name_is_an_error() {
    let pool = pool();
    let selected = |wanted: &[&str]| {
        pool.select(&names(wanted)).map(|nodes| {
            nodes
                .iter()
                .map(|node| node.info.node_name.clone())
                .collect::<Vec<_>>()
        })
    };
    let every = names(&["node-1", "node-2", "node-3"]);
    assert_eq!(selected(&[]).unwrap(), every);
    assert_eq!(selected(&["all"]).unwrap(), every);
    assert_eq!(
        selected(&["node-3", "node-1", "node-3"]).unwrap(),
        names(&["node-1", "node-3"])
    );
    let Err(FabricError::NotFound(message)) = selected(&["node-1", "node-4"]) else {
        panic!("a node that is not there was selected");
    };
    assert!(message.contains("node-4"), "{message}");
}

#[test]
fn two_nodes_with_one_name_are_no_pool() {
    let twin = PoolNode {
        host_id: host_id(8),
        ..node(1, 4)
    };
    let pool = WorkerPool::new(vec![node(1, 4), node(2, 4), twin]);
    assert!(
        matches!(pool, Err(FabricError::AlreadyExists(_))),
        "{pool:?}"
    );
}

#[test]
fn a_hostfile_is_in_the_format_of_its_runtime() {
    let pool = pool();
    let slots = "node-1.example slots=4\nnode-2.example slots=8\nnode-3.example slots=16\n";
    let hosts = "node-1.example\nnode-2.example\nnode-3.example\n";
    for (runtime, expected) in [
        ("mpi", slots),
        ("torch", slots),
        ("ray", hosts),
        ("dask", hosts),
    ] {
        let format: HostfileFormat = runtime.parse().unwrap();
        assert_eq!(pool.hostfile(format, &[]).unwrap(), expected, "{runtime}");
    }
    assert_eq!(
        pool.hostfile(HostfileFormat::Slots, &names(&["node-2"]))
            .unwrap(),
        "node-2.example slots=8\n"
    );
    assert!(matches!(
        "slurm".parse::<HostfileFormat>(),
        Err(FabricError::Unsupported(_))
    ));
}

#[tokio::test]
async fn a_command_runs_on_every_node_and_a_failure_stays_with_its_node() {
    let fleet = FakeFleet {
        failing: [(
            host_id(2),
            FabricError::Transport("the link is down".into()),
        )]
        .into(),
        ..FakeFleet::default()
    };
    let command = spec(&["hostname"]);
    let results = pool()
        .exec(&fleet, &fleet.inflight, &[], WARM_VM, &command)
        .await
        .unwrap();

    let summary: Vec<_> = results
        .iter()
        .map(|result| {
            (
                result.node_name.as_str(),
                result.exit_code,
                result.stdout.as_slice(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("node-1", 1, &b"out"[..]),
            ("node-2", NO_RESULT, &b""[..]),
            ("node-3", 3, &b"out"[..])
        ]
    );
    assert_eq!(results[0].stderr, b"err");
    assert!(String::from_utf8_lossy(&results[1].stderr).contains("the link is down"));

    let runs = fleet.runs.lock().unwrap();
    let expected = [1, 2, 3].map(|id| (host_id(id), WARM_VM, command.clone(), 1));
    assert_eq!(*runs, expected);
    for id in 1..=3 {
        assert_eq!(fleet.inflight.on(host_id(id)), 0);
    }
}

#[tokio::test]
async fn a_command_that_cannot_run_everywhere_starts_nowhere() {
    let fleet = FakeFleet::default();
    for (names, argv) in [
        (names(&["node-1", "node-4"]), &["hostname"][..]),
        (Vec::new(), &[][..]),
    ] {
        let result = pool()
            .exec(&fleet, &fleet.inflight, &names, WARM_VM, &spec(argv))
            .await;
        assert!(result.is_err(), "{result:?}");
    }
    assert_eq!(*fleet.runs.lock().unwrap(), []);
}
