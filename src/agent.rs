//! Local handoff agent: the unix-socket peer of `/run/fabric/stub-exec`.
//!
//! Each connection carries one length-prefixed [`StubHandoffRequest`]. The agent checks the
//! kernel-reported `SO_PEERCRED` against the credentials the stub claims, evaluates the `bprm`
//! safety context of the stub process, and answers with a [`StubHandoffReply`]: run remotely
//! (with the remote exit code) or fall back to local execution.

use std::io;
use std::sync::{Arc, Mutex};

use ed25519_dalek::VerifyingKey;
use fabric_schema::lease::Digest32;
use fabric_stub_exec::{
    decode_handoff_request, encode_handoff, frame, frame_payload_len, StubHandoffReply,
    StubHandoffRequest, FRAME_HEADER_LEN,
};
use fabric_traits::RemoteRunner;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{unix::UCred, UnixListener, UnixStream};

use crate::bprm::BprmExecContext;
use crate::{DispatchOutcome, GuestProfile, RemexecDispatcher};

/// Static policy of one agent.
#[derive(Debug, Clone)]
pub struct StubAgentConfig {
    pub guest: GuestProfile,
    pub verifying_key: VerifyingKey,
    pub memoize_hermetic: bool,
    pub input_tree_root: Digest32,
    pub session_id: [u8; 16],
    /// A process that has the root directory and the namespaces of the session, and that outlives the agent. An exec in another root or namespace runs locally.
    pub session_pid: u32,
    /// Refuse a stub that the exec hook of the guest kernel did not start. Only that hook proves which binary the caller asked for, but a guest without the patch, or a rule for foreign binaries, starts the stub through `BINFMT_MISC`.
    pub require_in_stub: bool,
}

/// Serves stub handoffs over a unix socket, dispatching through a [`RemexecDispatcher`].
#[derive(Debug)]
pub struct StubAgent<R: RemoteRunner> {
    dispatcher: RemexecDispatcher<R>,
    config: StubAgentConfig,
    handled: Mutex<Vec<StubHandoffRequest>>,
}

fn reject(reason: impl Into<String>) -> StubHandoffReply {
    StubHandoffReply {
        accepted_remote: false,
        exit_code: 0,
        reason: Some(reason.into()),
    }
}

/// Whether `pid` lives in this process's user namespace, where uid and gid values are
/// directly comparable.
#[cfg(target_os = "linux")]
fn same_user_ns(pid: u32) -> io::Result<bool> {
    Ok(std::fs::read_link("/proc/self/ns/user")?
        == std::fs::read_link(format!("/proc/{pid}/ns/user"))?)
}

#[cfg(not(target_os = "linux"))]
fn same_user_ns(_pid: u32) -> io::Result<bool> {
    Ok(true)
}

/// Compare the stub's claimed credentials with `SO_PEERCRED`.
///
/// The pid must always agree. Uid and gid are translated by the kernel into the receiver's user
/// namespace, so they are only comparable when the stub shares it.
fn verify_peer(cred: &UCred, req: &StubHandoffRequest) -> Result<(), String> {
    let peer_pid = cred
        .pid()
        .and_then(|p| u32::try_from(p).ok())
        .ok_or("SO_PEERCRED carries no pid")?;
    if peer_pid != req.peer_cred.pid {
        return Err(format!(
            "SO_PEERCRED pid {peer_pid} != claimed {}",
            req.peer_cred.pid
        ));
    }
    if same_user_ns(peer_pid).map_err(|e| format!("user namespace lookup: {e}"))?
        && (cred.uid() != req.peer_cred.uid || cred.gid() != req.peer_cred.gid)
    {
        return Err("SO_PEERCRED uid/gid differ from the claimed credentials".into());
    }
    Ok(())
}

impl<R: RemoteRunner + 'static> StubAgent<R> {
    pub fn new(runner: R, config: StubAgentConfig) -> Arc<Self> {
        Arc::new(Self {
            dispatcher: RemexecDispatcher::new(runner),
            config,
            handled: Mutex::new(Vec::new()),
        })
    }

    /// Every request that passed decoding, in arrival order.
    pub fn handled(&self) -> Vec<StubHandoffRequest> {
        self.handled.lock().map(|h| h.clone()).unwrap_or_default()
    }

    /// Accept connections until the listener fails, handling each on its own task.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let agent = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(e) = agent.handle_stream(stream).await {
                    eprintln!("remexec agent: connection failed: {e}");
                }
            });
        }
    }

    /// Read one request from `stream` and write the reply.
    pub async fn handle_stream(&self, mut stream: UnixStream) -> io::Result<()> {
        let cred = stream.peer_cred()?;
        let mut header = [0u8; FRAME_HEADER_LEN];
        stream.read_exact(&mut header).await?;
        let len =
            frame_payload_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        let reply = self.decide(&cred, &payload).await;
        let encoded = encode_handoff(&reply)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let framed = frame(&encoded).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        stream.write_all(&framed).await
    }

    /// The exec that ended in the stub which sent `req`. Without `/proc` there is nothing to compare with the session, so outside Linux only the protocol is of use.
    fn exec_context(&self, req: &StubHandoffRequest) -> io::Result<BprmExecContext> {
        let binary_name = req.argv.first().map_or("", String::as_str);
        #[cfg(target_os = "linux")]
        let ctx = BprmExecContext::from_procfs(
            req.peer_cred.pid,
            req.execfd,
            self.config.session_pid,
            binary_name,
        )?;
        #[cfg(not(target_os = "linux"))]
        let ctx = BprmExecContext {
            binary_name: binary_name.to_string(),
            ..BprmExecContext::default()
        };
        Ok(BprmExecContext {
            securebits: req.securebits,
            std_fd_o_append: req.std_fds.iter().any(|s| s.o_append),
            ..ctx
        })
    }

    async fn decide(&self, cred: &UCred, payload: &[u8]) -> StubHandoffReply {
        let req = match decode_handoff_request(payload) {
            Ok(req) => req,
            Err(e) => return reject(e),
        };
        if let Ok(mut handled) = self.handled.lock() {
            handled.push(req.clone());
        }
        if let Err(e) = verify_peer(cred, &req) {
            return reject(e);
        }
        #[cfg(target_os = "linux")]
        if self.config.require_in_stub {
            match fabric_stub_exec::intercept::flags(Some(req.peer_cred.pid)) {
                Ok(Some(flags)) if flags.in_stub => {}
                Ok(_) => return reject("the exec hook did not start this stub"),
                Err(e) => {
                    return reject(format!("exec flags of pid {}: {e}", req.peer_cred.pid));
                }
            }
        }
        let ctx = match self.exec_context(&req) {
            Ok(ctx) => ctx,
            Err(e) => return reject(format!("bprm context of pid {}: {e}", req.peer_cred.pid)),
        };
        let outcome = self
            .dispatcher
            .dispatch_handoff(
                self.config.session_id,
                &ctx,
                &req,
                &self.config.guest,
                self.config.input_tree_root,
                &self.config.verifying_key,
                self.config.memoize_hermetic,
            )
            .await;
        match outcome {
            Ok(DispatchOutcome::ExecutedLocally { reason }) => reject(reason.to_string()),
            Ok(DispatchOutcome::HermeticCacheHit { .. }) => StubHandoffReply {
                accepted_remote: true,
                exit_code: 0,
                reason: None,
            },
            Ok(DispatchOutcome::DispatchedRemote { handle }) => {
                match self.dispatcher.wait(handle.exec_id).await {
                    Ok(exit_code) => StubHandoffReply {
                        accepted_remote: true,
                        exit_code,
                        reason: None,
                    },
                    Err(e) => reject(format!("remote wait failed: {e}")),
                }
            }
            Err(e) => reject(e.to_string()),
        }
    }
}
