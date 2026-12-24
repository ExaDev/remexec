//! Kernel-implicit depth-1 `fs/exec.c` `bprm` hook & `BINFMT_MISC` (`F`/`O`/`P`) fallback model.
//!
//! Covers every security, namespace, FD, signal, capability, and wrapper-shell penetration invariant
//! verified in Spike `S2`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact 4-byte ELF magic header `\x7fELF`.
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// Reason `bprm` declines stub redirection and runs locally (or penetrates wrapper shell).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum BypassReason {
    #[error("not armed in task struct (INTERCEPT_ARMED == 0)")]
    NotArmed,
    #[error("already executing inside stub (FABRIC_IN_STUB=1)")]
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

/// Complete `fs/exec.c` `linux_binprm` + task inspection snapshot for depth-1 interception.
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

/// Decision emitted by the depth-1 `bprm` hook at `begin_new_exec` / `do_execveat_common`.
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

    /// Evaluate whether `do_execveat_common` / `begin_new_exec` redirects to `/run/fabric/stub-exec`.
    pub fn evaluate_exec(&self, ctx: &BprmExecContext) -> InterceptDecision {
        if ctx.in_stub {
            return InterceptDecision::RunLocal {
                reason: BypassReason::AlreadyInStub,
                keep_intercept_armed: false,
                enforce_nondump_flag: false,
            };
        }
        if !ctx.intercept_armed {
            return InterceptDecision::RunLocal {
                reason: BypassReason::NotArmed,
                keep_intercept_armed: false,
                enforce_nondump_flag: false,
            };
        }
        if ctx.skip_next_exec {
            return InterceptDecision::RunLocal {
                reason: BypassReason::SkipNextExec,
                keep_intercept_armed: false,
                enforce_nondump_flag: false,
            };
        }

        // Wrapper shells run locally so interactive sessions (bash/tmux) keep depth-1 armed!
        let is_wrapper = self.is_registered_wrapper(&ctx.binary_name);
        if is_wrapper {
            return InterceptDecision::RunLocal {
                reason: BypassReason::WrapperShellPenetration,
                keep_intercept_armed: true,
                enforce_nondump_flag: ctx.would_dump_unreadable,
            };
        }

        let bypass = if ctx.magic_header != ELF_MAGIC {
            Some((BypassReason::NonElfMagic, false))
        } else if ctx.load_elf_failed {
            Some((BypassReason::LoadElfFailed, false))
        } else if ctx.would_dump_unreadable {
            Some((BypassReason::EnforceNondump, true))
        } else if ctx.executable_unlinked {
            Some((BypassReason::UnlinkedExecutable, false))
        } else if ctx.ptraced {
            Some((BypassReason::Ptraced, false))
        } else if ctx.multi_threaded {
            Some((BypassReason::MultiThreaded, false))
        } else if ctx.files_count > 1 {
            Some((BypassReason::SharedFilesTable, false))
        } else if ctx.fs_users > 1 {
            Some((BypassReason::SharedFsStruct, false))
        } else if ctx.mm_users > 1 && !ctx.vfork_done {
            Some((BypassReason::SharedMm, false))
        } else if ctx.is_suid_or_sgid {
            Some((BypassReason::SuidOrSgid, true))
        } else if ctx.has_file_caps {
            Some((BypassReason::FileCapabilities, true))
        } else if ctx.secureexec {
            Some((BypassReason::SecureExec, true))
        } else if ctx.no_new_privs {
            Some((BypassReason::NoNewPrivs, false))
        } else if ctx.securebits != 0 {
            Some((BypassReason::Securebits, true))
        } else if ctx.has_seccomp {
            Some((BypassReason::SeccompActive, false))
        } else if ctx.nsproxy_differs || ctx.user_ns_differs {
            Some((BypassReason::NamespaceMismatch, false))
        } else if ctx.root_differs {
            Some((BypassReason::ChrootMismatch, false))
        } else if ctx.rlimit_nofile_exhausted {
            Some((BypassReason::RlimitNofileExhausted, false))
        } else if ctx.std_fd_o_append {
            Some((BypassReason::StdFdOAppend, false))
        } else if ctx.pr_set_mm_map_exe_fd {
            Some((BypassReason::PrSetMmMapExeFd, false))
        } else {
            None
        };

        if let Some((reason, nondump)) = bypass {
            return InterceptDecision::RunLocal {
                reason,
                keep_intercept_armed: false,
                enforce_nondump_flag: nondump,
            };
        }

        // Redirect cleanly at begin_new_exec:
        // - FABRIC_IN_STUB=1 & INTERCEPT_ARMED=0
        // - comm_from_dentry=0 so ps/tmux preserve original target argv0/comm
        // - swap bprm->executable / bprm->file restoring deny_write_access / allow_write_access
        // - mark execfd with FD_CLOEXEC
        InterceptDecision::RedirectToStub {
            execfd_cloexec: true,
            set_in_stub: true,
            clear_intercept_armed: true,
            comm_from_dentry_zero: true,
            allow_write_access_restored: ctx.bprm_write_denied_released,
        }
    }
}
