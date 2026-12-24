//! Kernel-implicit depth-1 `fs/exec.c` `bprm` hook & `BINFMT_MISC` (`F`/`O`/`P`) fallback model.
//!
//! [`BprmInterceptor`] is the reference for the kernel patch in `kernel/`, and the agent applies it again to what `/proc` shows of a stub.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact 4-byte ELF magic header `\x7fELF`.
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// Why an exec runs locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum BypassReason {
    #[error("not armed in task struct (INTERCEPT_ARMED == 0)")]
    NotArmed,
    #[error("already executing inside the stub (in_stub_flag == 1)")]
    AlreadyInStub,
    #[error("explicitly skipped via SKIP_NEXT_EXEC")]
    SkipNextExec,
    #[error("binary lacks \\x7fELF header")]
    NonElfMagic,
    #[error("process is under ptrace (gdb/strace)")]
    Ptraced,
    #[error("process is multi-threaded during exec")]
    MultiThreaded,
    #[error("shared fd table (files->count > 1, CLONE_FILES)")]
    SharedFilesTable,
    #[error("shared fs_struct (fs->users > 1, CLONE_FS)")]
    SharedFsStruct,
    #[error("shared address space outside vfork (mm->mm_users > 1, CLONE_VM)")]
    SharedMm,
    #[error("setuid/setgid binary (e.g. sudo)")]
    SuidOrSgid,
    #[error("file capabilities attached (XATTR_NAME_CAPS)")]
    FileCapabilities,
    #[error("exec raises privilege (bprm->secureexec)")]
    SecureExec,
    #[error("no_new_privs bit active")]
    NoNewPrivs,
    #[error("securebits set")]
    Securebits,
    #[error("seccomp filter attached")]
    SeccompActive,
    #[error("namespaces differ from those of the session")]
    NamespaceMismatch,
    #[error("root directory differs from that of the session (chroot)")]
    ChrootMismatch,
    #[error("non-dumpable binary (0111 / would_dump -> BINPRM_FLAGS_ENFORCE_NONDUMP)")]
    EnforceNondump,
    #[error("executable has no name left (unlinked or memfd)")]
    UnlinkedExecutable,
    #[error("RLIMIT_NOFILE exhausted before dup/execfd allocation")]
    RlimitNofileExhausted,
    #[error("std fd opened with O_APPEND")]
    StdFdOAppend,
    #[error("PR_SET_MM_MAP exe_fd mutation detected")]
    PrSetMmMapExeFd,
    #[error("registered wrapper shell/trampoline executes locally preserving INTERCEPT_ARMED")]
    WrapperShellPenetration,
    #[error("load_elf_binary() failed; control returned locally safely")]
    LoadElfFailed,
}

/// The three exec flags that the guest kernel keeps for each task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptFlags {
    /// The next exec of this task may be redirected.
    pub intercept_armed: bool,
    /// The next exec of this task runs locally, and the flag is cleared by it.
    pub skip_next_exec: bool,
    /// The task runs the stub in place of the binary that it asked for.
    pub in_stub: bool,
}

impl InterceptFlags {
    /// Flags of a task that this one creates (`fork()`, `vfork()`, `posix_spawn()`).
    pub const fn after_copy_process(self) -> Self {
        Self {
            intercept_armed: self.intercept_armed,
            skip_next_exec: false,
            in_stub: false,
        }
    }
}

/// What the hook sees of one exec. The binary is the one left after `binfmt_script`, so for a script it is the interpreter. The task state is the one before the exec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BprmExecContext {
    pub binary_name: String,
    pub magic_header: [u8; 4],
    pub intercept_armed: bool,
    pub in_stub: bool,
    pub skip_next_exec: bool,
    pub ptraced: bool,
    pub multi_threaded: bool,
    pub files_count: u32,
    pub fs_users: u32,
    /// Users of the address space that the exec replaces (`mm->mm_users`).
    pub mm_users: u32,
    /// The parent waits in `vfork()` for this exec (`task->vfork_done`), which explains a second user of the address space.
    pub vfork_done: bool,
    pub is_suid_or_sgid: bool,
    pub has_file_caps: bool,
    /// The exec gains privilege for any reason (`bprm->secureexec`).
    pub secureexec: bool,
    pub no_new_privs: bool,
    /// `cred->securebits`, where every bit counts.
    pub securebits: u32,
    pub has_seccomp: bool,
    /// `nsproxy` is not the one of the session.
    pub nsproxy_differs: bool,
    /// The user namespace is not the one of the session.
    pub user_ns_differs: bool,
    /// The root directory is not the one of the session.
    pub root_differs: bool,
    pub would_dump_unreadable: bool,
    /// The file has no link left, as with a deleted binary or a memfd, so no other host can open it by name.
    pub executable_unlinked: bool,
    pub rlimit_nofile_exhausted: bool,
    pub std_fd_o_append: bool,
    pub pr_set_mm_map_exe_fd: bool,
    pub load_elf_failed: bool,
    pub bprm_write_denied_released: bool,
}

impl Default for BprmExecContext {
    fn default() -> Self {
        Self {
            binary_name: "/usr/bin/cargo".into(),
            magic_header: ELF_MAGIC,
            intercept_armed: true,
            in_stub: false,
            skip_next_exec: false,
            ptraced: false,
            multi_threaded: false,
            files_count: 1,
            fs_users: 1,
            mm_users: 1,
            vfork_done: false,
            is_suid_or_sgid: false,
            has_file_caps: false,
            secureexec: false,
            no_new_privs: false,
            securebits: 0,
            has_seccomp: false,
            nsproxy_differs: false,
            user_ns_differs: false,
            root_differs: false,
            would_dump_unreadable: false,
            executable_unlinked: false,
            rlimit_nofile_exhausted: false,
            std_fd_o_append: false,
            pr_set_mm_map_exe_fd: false,
            load_elf_failed: false,
            bprm_write_denied_released: false,
        }
    }
}

impl BprmExecContext {
    /// The privilege, namespace or ptrace gate that this exec fails. Such an exec disarms even a registered wrapper.
    fn failed_gate(&self) -> Option<BypassReason> {
        [
            (self.ptraced, BypassReason::Ptraced),
            (self.is_suid_or_sgid, BypassReason::SuidOrSgid),
            (self.has_file_caps, BypassReason::FileCapabilities),
            (self.secureexec, BypassReason::SecureExec),
            (self.no_new_privs, BypassReason::NoNewPrivs),
            (self.securebits != 0, BypassReason::Securebits),
            (self.has_seccomp, BypassReason::SeccompActive),
            (
                self.nsproxy_differs || self.user_ns_differs,
                BypassReason::NamespaceMismatch,
            ),
            (self.root_differs, BypassReason::ChrootMismatch),
        ]
        .into_iter()
        .find_map(|(failed, reason)| failed.then_some(reason))
    }

    /// What makes the redirect itself unsafe or impossible.
    fn redirect_hazard(&self) -> Option<BypassReason> {
        [
            (self.load_elf_failed, BypassReason::LoadElfFailed),
            (self.would_dump_unreadable, BypassReason::EnforceNondump),
            (self.executable_unlinked, BypassReason::UnlinkedExecutable),
            (self.multi_threaded, BypassReason::MultiThreaded),
            (self.files_count > 1, BypassReason::SharedFilesTable),
            (self.fs_users > 1, BypassReason::SharedFsStruct),
            (
                self.mm_users > 1 && !self.vfork_done,
                BypassReason::SharedMm,
            ),
            (
                self.rlimit_nofile_exhausted,
                BypassReason::RlimitNofileExhausted,
            ),
            (self.std_fd_o_append, BypassReason::StdFdOAppend),
            (self.pr_set_mm_map_exe_fd, BypassReason::PrSetMmMapExeFd),
        ]
        .into_iter()
        .find_map(|(unsafe_to_redirect, reason)| unsafe_to_redirect.then_some(reason))
    }
}

/// What the hook does with one exec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterceptDecision {
    RedirectToStub {
        execfd_cloexec: bool,
        set_in_stub: bool,
        clear_intercept_armed: bool,
        comm_from_dentry_zero: bool,
        allow_write_access_restored: bool,
    },
    RunLocal {
        reason: BypassReason,
        keep_intercept_armed: bool,
        enforce_nondump_flag: bool,
    },
}

impl InterceptDecision {
    /// Flags of the task once `begin_new_exec` has committed the exec. A local exec always clears `skip_next_exec` and `in_stub`.
    pub const fn flags_after(&self) -> InterceptFlags {
        match self {
            Self::RedirectToStub {
                set_in_stub,
                clear_intercept_armed,
                ..
            } => InterceptFlags {
                intercept_armed: !*clear_intercept_armed,
                skip_next_exec: false,
                in_stub: *set_in_stub,
            },
            Self::RunLocal {
                keep_intercept_armed,
                ..
            } => InterceptFlags {
                intercept_armed: *keep_intercept_armed,
                skip_next_exec: false,
                in_stub: false,
            },
        }
    }
}

/// Stock-kernel `BINFMT_MISC` fallback registration descriptor (`F`/`O`/`P` flags).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinfmtMiscSpec {
    pub name: String,
    pub interpreter: String,
    pub magic: Vec<u8>,
    pub flag_fix_binary_f: bool,
    pub flag_open_binary_o: bool,
    pub flag_preserve_argv0_p: bool,
}

impl BinfmtMiscSpec {
    pub fn stock_fabric_default() -> Self {
        Self {
            name: "fabric-remexec".into(),
            interpreter: "/run/fabric/stub-exec".into(),
            magic: ELF_MAGIC.to_vec(),
            flag_fix_binary_f: true,
            flag_open_binary_o: true,
            flag_preserve_argv0_p: true,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !(self.flag_fix_binary_f && self.flag_open_binary_o && self.flag_preserve_argv0_p) {
            return Err("BINFMT_MISC requires F, O, and P flags simultaneously");
        }
        if self.magic != ELF_MAGIC {
            return Err("BINFMT_MISC magic must match \\x7fELF");
        }
        Ok(())
    }
}

/// Evaluates `fs/exec.c` `bprm` & wrapper-shell penetration invariants.
#[derive(Debug, Clone)]
pub struct BprmInterceptor {
    registered_wrappers: Vec<String>,
}

impl Default for BprmInterceptor {
    fn default() -> Self {
        Self {
            registered_wrappers: vec![
                "sh".into(),
                "bash".into(),
                "zsh".into(),
                "dash".into(),
                "env".into(),
                "timeout".into(),
                "tmux".into(),
            ],
        }
    }
}

impl BprmInterceptor {
    pub fn is_registered_wrapper(&self, binary_name: &str) -> bool {
        let base = binary_name.rsplit('/').next().unwrap_or(binary_name);
        self.registered_wrappers.iter().any(|w| w == base)
    }

    /// Decide what the hook does with the exec that `ctx` describes.
    pub fn evaluate_exec(&self, ctx: &BprmExecContext) -> InterceptDecision {
        let is_elf = ctx.magic_header == ELF_MAGIC;
        let gate = ctx.failed_gate();
        let is_wrapper = self.is_registered_wrapper(&ctx.binary_name);
        let bypass = if ctx.in_stub {
            Some(BypassReason::AlreadyInStub)
        } else if !ctx.intercept_armed {
            Some(BypassReason::NotArmed)
        } else if ctx.skip_next_exec {
            Some(BypassReason::SkipNextExec)
        } else if !is_elf {
            Some(BypassReason::NonElfMagic)
        } else if gate.is_some() {
            gate
        } else if is_wrapper {
            Some(BypassReason::WrapperShellPenetration)
        } else {
            ctx.redirect_hazard()
        };
        if let Some(reason) = bypass {
            return InterceptDecision::RunLocal {
                reason,
                // Holds for an exec out of the stub as well: the stub arms the task again before it runs a registered wrapper locally.
                keep_intercept_armed: ctx.intercept_armed
                    && !ctx.skip_next_exec
                    && is_elf
                    && gate.is_none()
                    && is_wrapper,
                enforce_nondump_flag: ctx.would_dump_unreadable,
            };
        }

        // The kernel records the redirect in the `in_stub` flag of the task. It never puts `FABRIC_IN_STUB` into the environment of the stub: the stub reads that variable as an order to skip the handoff and run the binary locally.
        InterceptDecision::RedirectToStub {
            execfd_cloexec: true,
            set_in_stub: true,
            clear_intercept_armed: true,
            comm_from_dentry_zero: true,
            allow_write_access_restored: ctx.bprm_write_denied_released,
        }
    }
}
