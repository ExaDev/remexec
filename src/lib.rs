#![forbid(unsafe_code)]
//! `remexec` — Kernel-Implicit Depth-1 execve Interceptor & Dispatcher for Fabric
//!
//! Coordinates the minimal cached-guest `fs/exec.c` `bprm` hook and stock `BINFMT_MISC` + shell penetration, ships the `#![no_std]` static `/run/fabric/stub-exec` binary, validates namespaces/fds/`kcmp`/`sigprocmask`/capabilities, enforces 2-level `memoize=hermetic` caching, and upgrades `Host B -> Host C` `pipefs` cut-throughs via `bpf_iter` (consuming `RemoteRunner` for `core.kvm` Level 2).
//!
//! Instrumentation adheres strictly to the OpenTelemetry API boundary.

/// Crate scaffold version aligned with Track 0 contract freeze.
pub const CONTRACT_REVISION: &str = "track-0-scaffold";
