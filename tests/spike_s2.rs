//! Spike S2 & Seams 2, 3, 8 verification suite for `remexec`.

mod common;

use common::{guest_profile, std_fds};
use ed25519_dalek::SigningKey;
use fabric_schema::exec::{
    HermeticMemoizeKey, MemoizeEntry, MemoizeOutput, MemoizeStdin, MemoizeTarget, StdioMode,
};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_stub_exec::decode_handoff_request;
use fabric_traits::{ExecProcessHandle, ExecSpec, FabricResult, RemoteRunner};
use remexec::{
    encode_handoff, evaluate_pipefs_cutthrough, BinfmtMiscSpec, BprmExecContext, BprmInterceptor,
    BypassReason, DispatchOutcome, DroppedCaps, HermeticMemoizeCache, InterceptDecision,
    LocalSimulatedRemoteRunner, PeerCred, PipeEndpointInspection, PipeRejectReason,
    PipefsCutThroughDecision, RemexecDispatcher, RlimitStat, StdFdKind, StubHandoffRequest,
};

const TERMINAL: StdFdKind = StdFdKind::Tty { rows: 24, cols: 80 };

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
        sigprocmask: 2,
        dropped_caps: DroppedCaps {
            bounding: 1,
            inheritable: 2,
            ambient: 4,
        },
        tcgetpgrp: 4242,
        groups: vec![1000, 100],
        std_fds: std_fds([StdFdKind::DevNull, TERMINAL, TERMINAL]),
        traceparent: traceparent.map(ToOwned::to_owned),
        tracestate: Some("fabric=1".into()),
        baggage: vec![("tenant".into(), "alpha".into())],
        binary_blake3: vec![0x5a; 32],
        ignored_signals: 8,
        rlimits: vec![RlimitStat {
            resource: 7,
            soft: 1024,
            hard: u64::MAX,
        }],
        page_size: 4096,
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
                securebits: 1,
                ..Default::default()
            },
            BypassReason::Securebits,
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
                nsproxy_differs: true,
                ..Default::default()
            },
            BypassReason::NamespaceMismatch,
            false,
        ),
        (
            BprmExecContext {
                user_ns_differs: true,
                ..Default::default()
            },
            BypassReason::NamespaceMismatch,
            false,
        ),
        (
            BprmExecContext {
                root_differs: true,
                ..Default::default()
            },
            BypassReason::ChrootMismatch,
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
    let guest = guest_profile();
    let key_for = |cpu_isa: &str| HermeticMemoizeKey {
        target: MemoizeTarget {
            arch: "x86_64".into(),
            cpu_isa: cpu_isa.into(),
            cpu_abi_profile: guest.cpu_abi_profile.clone(),
            guest_page_size: 4096,
            runtime_id: guest.runtime_id.clone(),
            artifact_root: guest.artifact_root,
            binary_hash: Digest32([1; 32]),
        },
        argv: vec!["cc".into(), "-O2".into()],
        filtered_env: vec![],
        cwd: "/".into(),
        umask: 0o022,
        uid: 1000,
        gid: 1000,
        groups: vec![],
        stdin: MemoizeStdin::DevNull,
        stdout: MemoizeOutput::Capture,
        stderr: MemoizeOutput::Capture,
    };
    let (key, scalar_key) = (key_for("avx512"), key_for("scalar"));
    let (inputs, other_inputs) = (Digest32([2; 32]), Digest32([3; 32]));
    let entry = MemoizeEntry {
        observed_input_root: inputs,
        output_root: Digest32([9; 32]),
    };

    // Non-zero exit (SIGKILL/137 or failure) NEVER emits COSE_Sign1 receipt or cache entry!
    let killed = cache.record_clean_exit(&key, entry, 137, &sk, kid);
    assert!(killed.unwrap().is_none());
    assert!(cache.lookup(&key, inputs, &vk).unwrap().is_none());

    // Exit 0 is found under its own key and inputs only.
    let clean = cache.record_clean_exit(&key, entry, 0, &sk, kid);
    assert!(clean.unwrap().is_some());
    let hit = cache.lookup(&key, inputs, &vk).unwrap().unwrap();
    assert_eq!(hit.output_cas_root, entry.output_root);
    assert!(cache.lookup(&scalar_key, inputs, &vk).unwrap().is_none());
    assert!(cache.lookup(&key, other_inputs, &vk).unwrap().is_none());

    // A receipt from another signer is not accepted.
    let stranger = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    assert!(cache.lookup(&key, inputs, &stranger).unwrap().is_none());
}

/// Runner that keeps the specification it was asked to run and offers fixed memoize entries.
#[derive(Default)]
struct RecordingRunner {
    spawned: std::sync::Mutex<Vec<ExecSpec>>,
    keys: std::sync::Mutex<Vec<HermeticMemoizeKey>>,
    entries: Vec<MemoizeEntry>,
}

#[async_trait::async_trait]
impl RemoteRunner for &RecordingRunner {
    async fn spawn(&self, _session: [u8; 16], spec: ExecSpec) -> FabricResult<ExecProcessHandle> {
        self.spawned.lock().unwrap().push(spec);
        Ok(ExecProcessHandle {
            exec_id: [9; 16],
            remote_host_id: HostId([0x44; 32]),
            cutthrough_upgraded: false,
        })
    }
    async fn signal_pgroup(&self, _exec_id: [u8; 16], _sig: i32) -> FabricResult<()> {
        Ok(())
    }
    async fn resize_pty(&self, _exec_id: [u8; 16], _rows: u16, _cols: u16) -> FabricResult<()> {
        Ok(())
    }
    async fn wait(&self, _exec_id: [u8; 16]) -> FabricResult<i32> {
        Ok(0)
    }
    async fn upgrade_pipefs_cutthrough(&self, _exec_id: [u8; 16], _pid: u32) -> FabricResult<bool> {
        Ok(true)
    }
    async fn lookup_hermetic_memoize(
        &self,
        key: &HermeticMemoizeKey,
    ) -> FabricResult<Vec<MemoizeEntry>> {
        self.keys.lock().unwrap().push(key.clone());
        Ok(self.entries.clone())
    }
}

/// Dispatch `req` with memoization on, against the input root `[0xBB; 32]`.
async fn dispatch(runner: &RecordingRunner, req: &StubHandoffRequest) -> DispatchOutcome {
    let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
    RemexecDispatcher::new(runner)
        .dispatch_handoff(
            [1u8; 16],
            &BprmExecContext::default(),
            req,
            &guest_profile(),
            Digest32([0xBB; 32]),
            &vk,
            true,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn self_syscall_state_of_the_handoff_reaches_the_runner() {
    let runner = RecordingRunner::default();
    dispatch(&runner, &base_handoff(None)).await;
    let spawned = runner.spawned.lock().unwrap();
    let state = &spawned[0].state;
    assert!(spawned[0].memoize_hermetic);
    assert_eq!(
        (state.umask, state.groups.as_slice()),
        (0o022, &[1000, 100][..])
    );
    assert_eq!((state.signals.blocked, state.signals.ignored), (2, 8));
    let caps = state.dropped_caps;
    assert_eq!((caps.bounding, caps.inheritable, caps.ambient), (1, 2, 4));
    let limit = state.rlimits[0];
    assert_eq!(
        (limit.resource, limit.soft, limit.hard),
        (7, 1024, u64::MAX)
    );
    assert_eq!(state.foreground_pgid, Some(4242));
    assert_eq!(state.stdout, StdioMode::Tty { rows: 24, cols: 80 });
}

#[tokio::test]
async fn trace_state_and_baggage_of_the_handoff_reach_the_runner() {
    let runner = RecordingRunner::default();
    let traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let request = StubHandoffRequest {
        env: vec![
            ("TRACEPARENT".into(), traceparent.into()),
            ("TRACESTATE".into(), "fabric=1".into()),
            ("BAGGAGE".into(), "tenant=alpha".into()),
        ],
        ..base_handoff(Some(traceparent))
    };
    dispatch(&runner, &request).await;
    let spawned = runner.spawned.lock().unwrap();
    let trace = spawned[0].trace.as_ref().expect("trace context");
    assert_eq!(trace.to_traceparent(), traceparent);
    assert_eq!(trace.tracestate.as_deref(), Some("fabric=1"));
    assert_eq!(trace.baggage, [("tenant".to_string(), "alpha".to_string())]);
    // The variables reach the command as they were, so its own instrumentation continues the trace.
    assert_eq!(spawned[0].env, request.env);
}

#[tokio::test]
async fn a_recorded_output_is_used_only_for_the_inputs_it_observed() {
    let entry = |input: u8| MemoizeEntry {
        observed_input_root: Digest32([input; 32]),
        output_root: Digest32([input + 1; 32]),
    };
    let req = StubHandoffRequest {
        std_fds: std_fds([StdFdKind::DevNull; 3]),
        ..base_handoff(None)
    };
    let stale = RecordingRunner {
        entries: vec![entry(0xB0)],
        ..RecordingRunner::default()
    };
    let outcome = dispatch(&stale, &req).await;
    assert!(
        matches!(outcome, DispatchOutcome::DispatchedRemote { .. }),
        "{outcome:?}"
    );

    let current = RecordingRunner {
        entries: vec![entry(0xB0), entry(0xBB)],
        ..RecordingRunner::default()
    };
    assert_eq!(
        dispatch(&current, &req).await,
        DispatchOutcome::HermeticCacheHit {
            output_cas_root: Digest32([0xBC; 32])
        }
    );
    let key = current.keys.lock().unwrap()[0].clone();
    assert_eq!(key.target.guest_page_size, 4096);
    assert_eq!(key.target.binary_hash, Digest32([0x5a; 32]));
    assert_eq!(key.target.artifact_root, guest_profile().artifact_root);
}

#[tokio::test]
async fn pipes_and_output_redirections_bypass_memoization() {
    let file = StdFdKind::RegularFile {
        content_blake3: None,
    };
    let null = StdFdKind::DevNull;
    for kinds in [
        [StdFdKind::Pipe, null, null],
        [null, StdFdKind::Pipe, null],
        [null, null, StdFdKind::Pipe],
        [null, file, null],
        [null, null, file],
    ] {
        let runner = RecordingRunner {
            entries: vec![MemoizeEntry {
                observed_input_root: Digest32([0xBB; 32]),
                output_root: Digest32([1; 32]),
            }],
            ..RecordingRunner::default()
        };
        let req = StubHandoffRequest {
            std_fds: std_fds(kinds),
            ..base_handoff(None)
        };
        let outcome = dispatch(&runner, &req).await;
        assert!(
            matches!(outcome, DispatchOutcome::DispatchedRemote { .. }),
            "{kinds:?}"
        );
        assert!(
            runner.keys.lock().unwrap().is_empty(),
            "{kinds:?} was looked up"
        );
        assert!(
            !runner.spawned.lock().unwrap()[0].memoize_hermetic,
            "{kinds:?}"
        );

        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let recorded = RemexecDispatcher::new(&runner).record_completion(
            &req,
            &guest_profile(),
            Digest32([0xBB; 32]),
            Digest32([1; 32]),
            0,
            &sk,
            HostId(sk.verifying_key().to_bytes()),
        );
        assert!(!recorded.unwrap(), "{kinds:?} was recorded");
    }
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
    let guest = guest_profile();
    let tree = Digest32([0xBB; 32]);

    // First dispatch misses cache -> spawns remotely + upgrades pipefs cleanly!
    let out1 = disp
        .dispatch_handoff([1u8; 16], &ctx, &req, &guest, tree, &vk, true)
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
        .record_completion(&req, &guest, tree, out_root, 0, &sk, kid)
        .unwrap());
    let out2 = disp
        .dispatch_handoff([2u8; 16], &ctx, &req, &guest, tree, &vk, true)
        .await
        .unwrap();
    assert_eq!(
        out2,
        DispatchOutcome::HermeticCacheHit {
            output_cas_root: out_root
        }
    );
}
