# `remexec` — Kernel-Implicit Depth-1 execve Interceptor & Dispatcher for Fabric

Public, independently published pure-Rust component repository for **[Fabric](https://github.com/ExaDev/fabric)** (Workstream **W4**, Layer 4; tracked in [`ExaDev/fabric#7`](https://github.com/ExaDev/fabric/issues/7)).

## Scope & Strict Architectural Boundary

- **In Scope:** Coordinates the minimal cached-guest `fs/exec.c` `bprm` hook and stock `BINFMT_MISC` + shell penetration, ships the `#![no_std]` static `/run/fabric/stub-exec` binary, validates namespaces/fds/`kcmp`/`sigprocmask`/capabilities, enforces 2-level `memoize=hermetic` caching, and upgrades `Host B -> Host C` `pipefs` cut-throughs via `bpf_iter` (consuming `RemoteRunner` for `core.kvm` Level 2).
- **Observability Boundary:** Instruments strictly against the **OpenTelemetry Rust API** (`traces`/`metrics`/`logs`) and W3C Trace Context—zero OTLP SDK or collector coupling.
- **Out of Scope:** MicroVM creation, OCI rootfs provisioning, scheduler placement, and mesh networking.
- **Language Policy:** 100% pure Rust in git (all bindings, eBPF, and tooling compiled/emitted from Rust).
