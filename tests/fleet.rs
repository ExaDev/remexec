//! Choice of a peer by its load and by the commands it already has.

use std::sync::Barrier;

use fabric_schema::identity::HostId;
use remexec::fleet::{HostLoad, InflightOffloads};

const GIB: u64 = 1 << 30;

fn host(id: u8) -> HostLoad {
    HostLoad {
        host_id: HostId([id; 32]),
        node_name: format!("node-{id}"),
        os: "linux".into(),
        arch: "x86_64".into(),
        vcpus: 8,
        mem_total_bytes: 32 * GIB,
        mem_free_bytes: 16 * GIB,
        psi_cpu_bp: 0,
        psi_mem_bp: 0,
        warm_slots: 0,
    }
}

/// The host that is better in one respect alone wins, and each respect outweighs all those after it.
#[test]
fn a_peer_is_chosen_by_system_load_warmth_and_free_memory_in_that_order() {
    let base = HostLoad {
        psi_cpu_bp: 600,
        ..host(1)
    };
    let better = [
        (
            "free memory",
            HostLoad {
                mem_free_bytes: 17 * GIB,
                psi_cpu_bp: 600,
                ..host(2)
            },
        ),
        (
            "pressure",
            HostLoad {
                mem_free_bytes: GIB,
                psi_cpu_bp: 499,
                ..host(2)
            },
        ),
        (
            "warm microVM",
            HostLoad {
                mem_free_bytes: GIB,
                warm_slots: 1,
                psi_cpu_bp: 2_499,
                ..host(2)
            },
        ),
    ];
    let idle = InflightOffloads::default();
    for (respect, better) in better {
        for peers in [
            [base.clone(), better.clone()],
            [better.clone(), base.clone()],
        ] {
            let best = idle.best_peer(&peers, "x86_64").unwrap();
            assert_eq!(best.host_id, better.host_id, "{respect}");
        }
    }

    let stalled = HostLoad {
        warm_slots: 4,
        psi_cpu_bp: 2_500,
        ..host(2)
    };
    let peers = [stalled.clone(), base.clone()];
    assert_eq!(
        idle.best_peer(&peers, "x86_64").unwrap().host_id,
        base.host_id
    );

    let mac = HostLoad {
        os: "macos".into(),
        warm_slots: 4,
        mem_free_bytes: 64 * GIB,
        ..host(3)
    };
    let peers = [mac.clone(), stalled.clone()];
    assert_eq!(
        idle.best_peer(&peers, "x86_64").unwrap().host_id,
        stalled.host_id
    );
    assert_eq!(
        idle.best_peer(std::slice::from_ref(&mac), "x86_64"),
        Some(&mac)
    );
}

#[test]
fn a_peer_with_another_instruction_set_is_never_chosen() {
    let offloads = InflightOffloads::default();
    let peers = [HostLoad {
        arch: "aarch64".into(),
        ..host(1)
    }];
    assert_eq!(offloads.best_peer(&peers, "x86_64"), None);
    assert!(offloads.reserve(&peers, "x86_64").is_none());
}

/// Reports of load are periodic. Between two of them, only the count tells the hosts apart.
#[test]
fn commands_spread_over_equal_peers_and_a_finished_one_makes_room() {
    let peers = [host(1), host(2), host(3)];
    let offloads = InflightOffloads::default();
    let mut running: Vec<_> = (0..6)
        .map(|_| offloads.reserve(&peers, "x86_64").unwrap().1)
        .collect();
    for peer in &peers {
        assert_eq!(offloads.on(peer.host_id), 2);
    }

    let finished = running.remove(1);
    let peer = finished.peer();
    drop(finished);
    assert_eq!(offloads.on(peer), 1);
    let (next, last) = offloads.reserve(&peers, "x86_64").unwrap();
    assert_eq!(next.host_id, peer);

    drop(running);
    drop(last);
    for peer in &peers {
        assert_eq!(offloads.on(peer.host_id), 0);
    }
}

/// The command counts wherever it came from, so one sent to a named peer moves the next choice too.
#[test]
fn a_command_sent_to_a_named_peer_counts() {
    let offloads = InflightOffloads::default();
    let peers = [
        host(1),
        HostLoad {
            mem_free_bytes: GIB,
            ..host(2)
        },
    ];
    let _named = offloads.begin(peers[0].host_id);
    assert_eq!(offloads.best_peer(&peers, "x86_64"), Some(&peers[1]));
}

#[test]
fn commands_that_start_together_do_not_choose_the_same_peer() {
    let peers: Vec<_> = (0..8).map(host).collect();
    let offloads = InflightOffloads::default();
    let start = Barrier::new(peers.len());
    let running: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = peers
            .iter()
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    offloads.reserve(&peers, "x86_64").unwrap().1
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    });
    assert_eq!(running.len(), peers.len());
    for peer in &peers {
        assert_eq!(offloads.on(peer.host_id), 1);
    }
}

#[test]
fn a_command_that_panics_no_longer_counts() {
    let offloads = InflightOffloads::default();
    let in_thread = offloads.clone();
    let panicked = std::thread::spawn(move || {
        let _offload = in_thread.begin(HostId([1; 32]));
        panic!("the command failed");
    });
    assert!(panicked.join().is_err());
    assert_eq!(offloads.on(HostId([1; 32])), 0);
}
