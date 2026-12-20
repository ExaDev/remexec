//! Spike S2 & Seams 2, 3, 8 verification suite for `remexec`.

use ed25519_dalek::SigningKey;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_stub_exec::decode_handoff_request;
use remexec::{
    encode_handoff, evaluate_pipefs_cutthrough, BinfmtMiscSpec, BprmExecContext, BprmInterceptor,
    BypassReason, DispatchOutcome, HermeticMemoizeCache, InterceptDecision,
    LocalSimulatedRemoteRunner, PeerCred, PipeEndpointInspection, PipeRejectReason,
    PipefsCutThroughDecision, RemexecDispatcher, StdFdStat, StubHandoffRequest,
};

fn base_handoff(traceparent: Option<&str>) -> StubHandoffRequest {
    StubHandoffRequest {
        peer_cred: PeerCred {
            pid: 4242,
            uid: 1000,
            gid: 1000,
        },
        execfd: 7,
        fd_cloexec_verified: true,
        argv: vec!["rustc".into(), "--version".into()],
        env: vec![("PATH".into(), "/usr/bin".into())],
        cwd: "/workspace".into(),
        umask: 0o022,
        sigprocmask: 0,
        dropped_caps: 0,
        tcgetpgrp: 4242,
        groups: vec![1000, 100],
        std_fds: vec![
            StdFdStat {
                fd: 0,
                mode: 0o10600,
                is_pipe_or_tty: true,
                o_append: false,
            },
            StdFdStat {
                fd: 1,
                mode: 0o10600,
                is_pipe_or_tty: true,
                o_append: false,
            },
        ],
        traceparent: traceparent.map(ToOwned::to_owned),
        tracestate: Some("fabric=1".into()),
        baggage: vec![("tenant".into(), "alpha".into())],
        binary_blake3: vec![0x5a; 32],
    }
}

#[test]
fn spike_s2_all_bprm_edge_cases_wrapper_penetration_and_binfmt_misc() {
    let bprm = BprmInterceptor::default();

    // 1. copy_process (vfork / posix_spawn) preserves INTERCEPT_ARMED natively.
    assert!(BprmInterceptor::inherit_across_copy_process(true));
    assert!(!BprmInterceptor::inherit_across_copy_process(false));

    // 2. Wrapper shells (bash/sh/tmux) run locally WHILE keeping INTERCEPT_ARMED=true!
    for shell in ["/bin/bash", "/usr/bin/tmux", "/usr/bin/env"] {
        let ctx = BprmExecContext {
            binary_name: shell.into(),
            ..Default::default()
        };
        assert_eq!(
            bprm.evaluate_exec(&ctx),
            InterceptDecision::RunLocal {
                reason: BypassReason::WrapperShellPenetration,
                keep_intercept_armed: true,
                enforce_nondump_flag: false,
            }
        );
    }

    // 3. Depth-1 clean ELF child redirects to stub with FABRIC_IN_STUB=1, INTERCEPT_ARMED=0,
    //    comm_from_dentry=0, FD_CLOEXEC=true, and allow_write_access restored.
    let clean = BprmExecContext {
        bprm_write_denied_released: true,
        ..Default::default()
    };
    assert_eq!(
        bprm.evaluate_exec(&clean),
        InterceptDecision::RedirectToStub {
            execfd_cloexec: true,
            set_in_stub: true,
            clear_intercept_armed: true,
            comm_from_dentry_zero: true,
            allow_write_access_restored: true,
        }
    );

    // 4. Exhaustive Seam 8 safety matrix:
    let bypass_cases: Vec<(BprmExecContext, BypassReason, bool)> = vec![
        (
            BprmExecContext {
                in_stub: true,
                ..Default::default()
            },
            BypassReason::AlreadyInStub,
            false,
        ),
        (
            BprmExecContext {
                skip_next_exec: true,
                ..Default::default()
            },
            BypassReason::SkipNextExec,
            false,
        ),
        (
            BprmExecContext {
                magic_header: *b"#!/b",
                ..Default::default()
            },
            BypassReason::NonElfMagic,
            false,
        ),
        (
            BprmExecContext {
                load_elf_failed: true,
                ..Default::default()
            },
            BypassReason::LoadElfFailed,
            false,
        ),
        (
            BprmExecContext {
                would_dump_unreadable: true,
                ..Default::default()
            },
            BypassReason::EnforceNondump,
            true,
        ),
        (
            BprmExecContext {
                ptraced: true,
                ..Default::default()
            },
            BypassReason::Ptraced,
            false,
        ),
        (
            BprmExecContext {
                multi_threaded: true,
                ..Default::default()
            },
            BypassReason::MultiThreaded,
            false,
        ),
        (
            BprmExecContext {
                files_count: 2,
                ..Default::default()
            },
            BypassReason::SharedFilesTable,
            false,
        ),
        (
            BprmExecContext {
                fs_users: 2,
                ..Default::default()
            },
            BypassReason::SharedFsStruct,
            false,
        ),
        (
            BprmExecContext {
                is_suid_or_sgid: true,
                ..Default::default()
            },
            BypassReason::SuidOrSgid,
            true,
        ),
        (
            BprmExecContext {
                has_file_caps: true,
                ..Default::default()
            },
            BypassReason::FileCapabilities,
            true,
        ),
        (
            BprmExecContext {
                no_new_privs: true,
                ..Default::default()
            },
            BypassReason::NoNewPrivs,
            false,
        ),
        (
            BprmExecContext {
                secbit_noroot: true,
                ..Default::default()
            },
            BypassReason::SecbitNoroot,
            true,
        ),
        (
            BprmExecContext {
                has_seccomp: true,
                ..Default::default()
            },
            BypassReason::SeccompActive,
            false,
        ),
        (
            BprmExecContext {
                non_root_nsproxy_or_chroot: true,
                ..Default::default()
            },
            BypassReason::NamespaceOrChrootMismatch,
            false,
        ),
        (
            BprmExecContext {
                rlimit_nofile_exhausted: true,
                ..Default::default()
            },
            BypassReason::RlimitNofileExhausted,
            false,
        ),
        (
            BprmExecContext {
                std_fd_o_append: true,
                ..Default::default()
            },
            BypassReason::StdFdOAppend,
            false,
        ),
        (
            BprmExecContext {
                pr_set_mm_map_exe_fd: true,
                ..Default::default()
            },
            BypassReason::PrSetMmMapExeFd,
            false,
        ),
    ];

    for (ctx, expected_reason, expected_nondump) in bypass_cases {
        assert_eq!(
            bprm.evaluate_exec(&ctx),
            InterceptDecision::RunLocal {
                reason: expected_reason,
                keep_intercept_armed: false,
                enforce_nondump_flag: expected_nondump,
            }
        );
    }

    // 5. BINFMT_MISC validation requires F+O+P flags simultaneously.
    let spec = BinfmtMiscSpec::stock_fabric_default();
    assert!(spec.validate().is_ok());
    let bad = BinfmtMiscSpec {
        flag_open_binary_o: false,
        ..spec
    };
    assert!(bad.validate().is_err());

    // 6. #![no_std] stub-exec CBOR roundtrip enforces SO_PEERCRED & FD_CLOEXEC.
    let req = base_handoff(Some(
        "00-11111111111111111111111111111111-2222222222222222-01",
    ));
    let wire = encode_handoff(&req).unwrap();
    assert_eq!(decode_handoff_request(&wire).unwrap(), req);

    let bad_req = StubHandoffRequest {
        fd_cloexec_verified: false,
        ..req
    };
    let bad_wire = encode_handoff(&bad_req).unwrap();
    assert!(decode_handoff_request(&bad_wire).is_err());
}

#[test]
fn spike_s2_pipefs_cutthrough_and_2level_hermetic_memoize() {
    // 1. Seam 3 pipefs bpf_iter guard checks.
    let good = PipeEndpointInspection {
        i_pipe_readers: 1,
        i_pipe_writers: 1,
        file_ref_count: 1,
        kcmp_file_equal: true,
        ns_match: true,
        same_direction: true,
        cost_rtt_b_to_c_us: 300,
        cost_rtt_b_a_c_us: 1_200,
    };
    assert_eq!(
        evaluate_pipefs_cutthrough(&good),
        PipefsCutThroughDecision::UpgradeDirectBToC
    );

    assert_eq!(
        evaluate_pipefs_cutthrough(&PipeEndpointInspection {
            file_ref_count: 2,
            ..good
        }),
        PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::SharedFileRefCount { f_ref: 2 })
    );
    assert_eq!(
        evaluate_pipefs_cutthrough(&PipeEndpointInspection {
            i_pipe_readers: 2,
            ..good
        }),
        PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::MultiReaderOrWriter {
            readers: 2,
            writers: 1
        })
    );
    assert_eq!(
        evaluate_pipefs_cutthrough(&PipeEndpointInspection {
            ns_match: false,
            ..good
        }),
        PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::NamespaceMismatch)
    );
    assert_eq!(
        evaluate_pipefs_cutthrough(&PipeEndpointInspection {
            cost_rtt_b_to_c_us: 5_000,
            cost_rtt_b_a_c_us: 900,
            ..good
        }),
        PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::DirectPathMoreExpensive {
            b_c: 5_000,
            b_a_c: 900
        })
    );

    // 2. Seam 2: 2-level hermetic memoize forbids non-zero exit & cross-ISA poisoning!
    let mut cache = HermeticMemoizeCache::default();
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();
    let kid = HostId(vk.to_bytes());
    let key = HermeticMemoizeCache::compute_input_digest(
        Digest32([1; 32]),
        &["cc".into(), "-O2".into()],
        &[],
        Digest32([2; 32]),
    );

    // Non-zero exit (SIGKILL/137 or failure) NEVER emits COSE_Sign1 receipt or cache entry!
    assert!(cache
        .record_clean_exit(
            "x86_64",
            "x86_64-v4-avx512",
            key,
            Digest32([9; 32]),
            137,
            &sk,
            kid
        )
        .unwrap()
        .is_none());
    assert!(cache
        .lookup("x86_64", "x86_64-v4-avx512", key, &vk)
        .is_none());

    // Exit 0 caches cleanly under exact `(arch, cpu_isa_profile)`, unreachable from scalar profile!
    assert!(cache
        .record_clean_exit(
            "x86_64",
            "x86_64-v4-avx512",
            key,
            Digest32([9; 32]),
            0,
            &sk,
            kid
        )
        .unwrap()
        .is_some());
    assert!(cache
        .lookup("x86_64", "x86_64-v4-avx512", key, &vk)
        .is_some());
    assert!(cache
        .lookup("x86_64", "x86_64-v2-scalar", key, &vk)
        .is_none());
}

#[tokio::test]
async fn remexec_dispatcher_end_to_end_remote_and_hermetic_hit() {
    let runner = LocalSimulatedRemoteRunner::new(HostId([0x44; 32]));
    let disp = RemexecDispatcher::new(runner);
    let sk = SigningKey::from_bytes(&[5u8; 32]);
    let vk = sk.verifying_key();
    let kid = HostId(vk.to_bytes());

    let ctx = BprmExecContext::default();
    let req = base_handoff(Some(
        "00-abcdef0123456789abcdef0123456789-0123456789abcdef-01",
    ));
    let bin = Digest32([0xAA; 32]);
    let tree = Digest32([0xBB; 32]);

    // First dispatch misses cache -> spawns remotely + upgrades pipefs cleanly!
    let out1 = disp
        .dispatch_handoff(
            [1u8; 16],
            &ctx,
            &req,
            "x86_64",
            "x86_64-v3",
            bin,
            tree,
            &vk,
            true,
        )
        .await
        .unwrap();
    let handle = match out1 {
        DispatchOutcome::DispatchedRemote { handle } => handle,
        other => panic!("expected remote dispatch, got {other:?}"),
    };

    let pipe_ok = PipeEndpointInspection {
        i_pipe_readers: 1,
        i_pipe_writers: 1,
        file_ref_count: 1,
        kcmp_file_equal: true,
        ns_match: true,
        same_direction: true,
        cost_rtt_b_to_c_us: 200,
        cost_rtt_b_a_c_us: 800,
    };
    assert_eq!(
        disp.try_upgrade_pipefs(handle.exec_id, 4242, &pipe_ok)
            .await
            .unwrap(),
        PipefsCutThroughDecision::UpgradeDirectBToC
    );

    // Record clean completion -> second identical hermetic call hits Level 2 cache in O(1)!
    let out_root = Digest32([0xCC; 32]);
    assert!(disp
        .record_completion(
            "x86_64",
            "x86_64-v3",
            bin,
            &req.argv,
            &req.env,
            tree,
            out_root,
            0,
            &sk,
            kid
        )
        .unwrap());
    let out2 = disp
        .dispatch_handoff(
            [2u8; 16],
            &ctx,
            &req,
            "x86_64",
            "x86_64-v3",
            bin,
            tree,
            &vk,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        out2,
        DispatchOutcome::HermeticCacheHit {
            output_cas_root: out_root
        }
    );
}
