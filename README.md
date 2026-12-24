# `remexec` — Kernel-Implicit Depth-1 execve Interceptor & Dispatcher for Fabric

Public, independently published pure-Rust component repository for **[Fabric](https://github.com/ExaDev/fabric)** (Workstream **W4**, Layer 4; tracked in [`ExaDev/fabric#7`](https://github.com/ExaDev/fabric/issues/7)).

## Scope & Strict Architectural Boundary

- **In Scope:** Coordinates the minimal cached-guest `fs/exec.c` `bprm` hook and stock `BINFMT_MISC` + shell penetration, ships the `#![no_std]` static `/run/fabric/stub-exec` binary, validates namespaces/fds/`kcmp`/`sigprocmask`/capabilities, enforces 2-level `memoize=hermetic` caching, and upgrades `Host B -> Host C` `pipefs` cut-throughs via `bpf_iter` (consuming `RemoteRunner` for `core.kvm` Level 2).
- **Kernel patch:** `kernel/exec-intercept.patch` adds `CONFIG_EXEC_INTERCEPT` and `prctl(PR_EXEC_INTERCEPT)` to Linux 6.18. `src/bprm.rs` is its model, and `fabric_stub_exec::intercept` its interface.
- **Placement:** `fleet`, `placement` and `pool` choose the hosts of a command, `warm` runs it in a warm microVM with the root filesystem of its session, and `barrier` makes the writes of the session visible there first (`FUSE_NOTIFY_INC_EPOCH`, Linux 6.16). `gpu` carries out the dispatch decision of `devlease` and holds no GPU policy.
- **Live tests:** the tests named `*_live` that are ignored by default need root or the patched kernel. The `guest-kernel` job in `.github/workflows/ci.yml` builds that kernel and boots it in a virtual machine.
- **Observability Boundary:** Instruments strictly against the **OpenTelemetry Rust API** (`traces`/`metrics`/`logs`) and W3C Trace Context—zero OTLP SDK or collector coupling.
- **Out of Scope:** MicroVM creation, OCI rootfs provisioning, cluster scheduling, GPU policy, and mesh networking.
- **Language Policy:** 100% pure Rust in git (all bindings, eBPF, and tooling compiled/emitted from Rust).
