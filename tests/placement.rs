//! Decision whether a command stays in the session's microVM or goes to a peer.

use fabric_schema::guest_rpc::GuestFleetResp;
use fabric_schema::identity::HostId;
use remexec::fleet::{HostLoad, InflightOffloads};
use remexec::placement::{
    parse_pressure_bp, ClusterHeadroom, ExecDemand, HeadroomPolicy, OffloadReason, PeerHeadroom,
    PlacementPolicy, PRESSURE_LIMIT_BP,
};

const GIB: u64 = 1 << 30;

fn host(id: u8, arch: &str, vcpus: u32) -> HostLoad {
    HostLoad {
        host_id: HostId([id; 32]),
        node_name: format!("node-{id}"),
        os: "linux".into(),
        arch: arch.into(),
        vcpus,
        mem_total_bytes: 32 * GIB,
        mem_free_bytes: 16 * GIB,
        psi_cpu_bp: 0,
        psi_mem_bp: 0,
        warm_slots: 1,
    }
}

fn headroom(local_vcpus: u32, peer_vcpus: Option<u32>) -> ClusterHeadroom {
    let peers: Vec<_> = peer_vcpus
        .map(|vcpus| host(2, "x86_64", vcpus))
        .into_iter()
        .collect();
    ClusterHeadroom::new(
        &host(1, "x86_64", local_vcpus),
        &peers,
        &InflightOffloads::default(),
    )
}

fn alone(program: &str) -> ExecDemand<'_> {
    ExecDemand {
        program,
        active: 0,
        psi_cpu_bp: PRESSURE_LIMIT_BP - 1,
        psi_mem_bp: PRESSURE_LIMIT_BP - 1,
    }
}

fn policy(headroom: HeadroomPolicy) -> PlacementPolicy {
    PlacementPolicy {
        headroom,
        ..PlacementPolicy::default()
    }
}

#[test]
fn a_command_beside_another_one_or_under_pressure_goes_to_a_peer() {
    let policy = policy(HeadroomPolicy::LocalOnly);
    let headroom = headroom(8, Some(1));
    let cases = [
        (
            ExecDemand {
                active: 1,
                ..alone("ls")
            },
            Some(OffloadReason::Concurrent),
        ),
        (
            ExecDemand {
                psi_cpu_bp: PRESSURE_LIMIT_BP,
                ..alone("ls")
            },
            Some(OffloadReason::Pressure),
        ),
        (
            ExecDemand {
                psi_mem_bp: PRESSURE_LIMIT_BP,
                ..alone("ls")
            },
            Some(OffloadReason::Pressure),
        ),
        (alone("ls"), None),
        (alone("cargo"), None),
    ];
    for (demand, expected) in cases {
        assert_eq!(policy.offload(&demand, &headroom), expected, "{demand:?}");
    }
}

#[test]
fn the_only_command_goes_to_a_peer_for_headroom_alone_if_it_is_parallel_and_the_policy_wants_it() {
    let cases = [
        (HeadroomPolicy::LocalOnly, 64, false),
        (HeadroomPolicy::LargerPeer, 15, false),
        (HeadroomPolicy::LargerPeer, 16, true),
        (HeadroomPolicy::PreferPeer, 1, true),
    ];
    for (wish, peer_vcpus, offloaded) in cases {
        let headroom = headroom(8, Some(peer_vcpus));
        let expected = offloaded.then_some(OffloadReason::Headroom);
        let policy = policy(wish);
        assert_eq!(
            policy.offload(&alone("/usr/bin/cargo"), &headroom),
            expected,
            "{wish:?} {peer_vcpus}"
        );
        assert_eq!(policy.offload(&alone("ls"), &headroom), None);
        assert_eq!(policy.offload(&alone("/opt/cargo/ls"), &headroom), None);
    }

    let named = PlacementPolicy {
        headroom: HeadroomPolicy::PreferPeer,
        parallel_programs: vec!["render".into()],
    };
    let headroom = headroom(8, Some(8));
    assert_eq!(
        named.offload(&alone("/opt/render"), &headroom),
        Some(OffloadReason::Headroom)
    );
}

#[test]
fn without_a_peer_every_command_stays() {
    let policy = policy(HeadroomPolicy::PreferPeer);
    let demand = ExecDemand {
        active: 3,
        psi_cpu_bp: 9_000,
        ..alone("cargo")
    };
    assert_eq!(policy.offload(&demand, &headroom(1, None)), None);
}

/// A peer of another architecture has headroom that no command of this session can use.
#[test]
fn headroom_counts_every_host_but_offers_only_a_peer_that_can_run_the_commands() {
    let local = host(1, "aarch64", 8);
    let peers = [
        host(2, "x86_64", 64),
        host(3, "aarch64", 16),
        host(4, "aarch64", 12),
    ];
    let inflight = InflightOffloads::default();
    let headroom = ClusterHeadroom::new(&local, &peers, &inflight);
    assert_eq!(
        headroom,
        ClusterHeadroom {
            local_vcpus: 8,
            local_mem_bytes: 32 * GIB,
            best_peer: Some(PeerHeadroom {
                node_name: "node-3".into(),
                vcpus: 16,
                mem_free_bytes: 16 * GIB,
            }),
            total_vcpus: 100,
            total_mem_bytes: 128 * GIB,
        }
    );

    let _busy = inflight.begin(peers[1].host_id);
    let next = ClusterHeadroom::new(&local, &peers, &inflight)
        .best_peer
        .unwrap();
    assert_eq!(next.node_name, "node-4");
}

#[test]
fn headroom_survives_the_way_to_the_guest() {
    for headroom in [headroom(8, Some(16)), headroom(8, None)] {
        let bytes = minicbor::to_vec(GuestFleetResp::from(headroom.clone())).unwrap();
        let response: GuestFleetResp = minicbor::decode(&bytes).unwrap();
        assert_eq!(ClusterHeadroom::from_response(&response), Some(headroom));
    }
    assert_eq!(ClusterHeadroom::from_response(&GuestFleetResp::Ack), None);
}

#[test]
fn pressure_is_read_from_the_ten_second_average_of_some() {
    let file = "some avg10=12.34 avg60=1.00 avg300=0.50 total=1234\nfull avg10=99.00 avg60=0.00 avg300=0.00 total=0\n";
    assert_eq!(parse_pressure_bp(file), Some(1_234));
    assert_eq!(parse_pressure_bp("some avg10=0.05 avg60=0.00"), Some(5));
    assert_eq!(
        parse_pressure_bp("some avg10=100.00 avg60=0.00"),
        Some(10_000)
    );
    for unreadable in [
        "",
        "full avg10=1.00",
        "some avg60=1.00",
        "some avg10=x",
        "some avg10=1.5",
    ] {
        assert_eq!(parse_pressure_bp(unreadable), None, "{unreadable}");
    }
}
