//! Makes the writes of a session visible in the warm microVM of a peer before a command starts there.
//!
//! The barrier has two halves. The session's host flushes its staging area to the shared store ([`ParentStaging`]) and sends the resulting [`RootfsSnapshot`] with the command. The peer moves the FUSE mount of its warm microVM to that snapshot ([`RootfsView::advance`]), which drops everything that the guest kernel has cached from an earlier one. The command starts only after both.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, ErrorKind, Write};

use async_trait::async_trait;
use fabric_traits::{FabricError, FabricResult};
use futures_util::lock::Mutex;

use crate::peer::RootfsSnapshot;

/// Staging area of the session that a command comes from.
#[async_trait]
pub trait ParentStaging: Send + Sync {
    /// Flush every write that finished in the session before this call to the shared store, those in the page cache of its guest included. The snapshot of a later flush never has a lower epoch, and has a higher one if anything changed.
    async fn flush(&self) -> FabricResult<RootfsSnapshot>;
}

/// The files behind the FUSE mount of a warm microVM.
#[async_trait]
pub trait SnapshotStore: Send + Sync {
    /// Answer every request that arrives after this call from `rootfs`, and return the ids of the inodes whose content or attributes differ from those at the last call that succeeded.
    async fn switch_to(&self, rootfs: &RootfsSnapshot) -> FabricResult<Vec<u64>>;
}

/// Messages of a FUSE server to the kernel that no request asked for.
pub trait FuseNotify: Send + Sync {
    /// Drop the cached attributes and content of `inode`. One that the kernel does not know has nothing to drop.
    fn invalidate_inode(&self, inode: u64) -> io::Result<()>;

    /// Drop every cached name, also those that were looked up and did not exist.
    fn increment_epoch(&self) -> io::Result<()>;
}

/// Connection to the kernel through the `/dev/fuse` descriptor of a mount.
#[derive(Debug)]
pub struct FuseConnection {
    device: File,
}

/// `enum fuse_notify_code` of `include/uapi/linux/fuse.h`.
const FUSE_NOTIFY_INVAL_INODE: i32 = 2;
const FUSE_NOTIFY_INC_EPOCH: i32 = 8;
/// Size of `struct fuse_out_header`.
const HEADER_LEN: usize = 16;

/// A `struct fuse_out_header` whose `unique` is zero, which marks a notification, and the body after it.
fn notification(code: i32, body: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(HEADER_LEN + body.len()).map_err(io::Error::other)?;
    let mut message = Vec::with_capacity(HEADER_LEN + body.len());
    message.extend(len.to_ne_bytes());
    message.extend(code.to_ne_bytes());
    message.extend(0_u64.to_ne_bytes());
    message.extend(body);
    Ok(message)
}

impl FuseConnection {
    /// `device` is the descriptor that the mount was made with, or a duplicate of it.
    pub const fn new(device: File) -> Self {
        Self { device }
    }

    /// The kernel takes a message only as one write.
    fn send(&self, message: &[u8]) -> io::Result<()> {
        let written = (&self.device).write(message)?;
        if written == message.len() {
            Ok(())
        } else {
            Err(ErrorKind::WriteZero.into())
        }
    }
}

impl FuseNotify for FuseConnection {
    fn invalidate_inode(&self, inode: u64) -> io::Result<()> {
        // `struct fuse_notify_inval_inode_out`: the inode, then an offset and a length that stand for the whole file when they are zero.
        let mut body = [0; 24];
        body[..8].copy_from_slice(&inode.to_ne_bytes());
        match self.send(&notification(FUSE_NOTIFY_INVAL_INODE, &body)?) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            sent => sent,
        }
    }

    /// Linux has this notification since 6.16. An older kernel refuses it with `EINVAL`.
    fn increment_epoch(&self) -> io::Result<()> {
        self.send(&notification(FUSE_NOTIFY_INC_EPOCH, &[])?)
    }
}

/// FUSE mount of one warm microVM, with the snapshot that the guest sees through it.
#[derive(Debug)]
pub struct RootfsView<S, N> {
    store: S,
    notify: N,
    state: Mutex<ViewState>,
}

#[derive(Debug)]
struct ViewState {
    /// Latest snapshot that the store was asked to serve.
    serving: RootfsSnapshot,
    /// Inodes that the guest may still have from an earlier snapshot, or `None` when the guest sees `serving`. It outlives an advance that failed or was cancelled.
    stale: Option<BTreeSet<u64>>,
}

impl<S: SnapshotStore, N: FuseNotify> RootfsView<S, N> {
    /// A mount whose `store` has served nothing but `mounted`.
    pub fn new(store: S, notify: N, mounted: RootfsSnapshot) -> Self {
        Self {
            store,
            notify,
            state: Mutex::new(ViewState {
                serving: mounted,
                stale: None,
            }),
        }
    }

    /// Make `rootfs` visible in the guest and return the epoch that the guest then sees. That is a later one if a later command has already moved the mount on. Nothing that the guest opens after this returns comes from an earlier snapshot.
    ///
    /// The store changes first. The other way round the kernel could look a name up between the two steps, get the old answer and keep it under the new epoch.
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] when one epoch has two digests, and the error of the first step that failed. A command must not start then. The next call takes up the steps that are left.
    pub async fn advance(&self, rootfs: &RootfsSnapshot) -> FabricResult<u64> {
        let mut state = self.state.lock().await;
        let ViewState { serving, stale } = &mut *state;
        if serving.epoch == rootfs.epoch && serving.digest != rootfs.digest {
            return Err(FabricError::InvalidState(format!(
                "two root filesystems have the epoch {}",
                rootfs.epoch
            )));
        }
        if rootfs.epoch > serving.epoch {
            *serving = *rootfs;
            stale.get_or_insert_default();
        }
        let Some(inodes) = stale else {
            return Ok(serving.epoch);
        };
        inodes.extend(self.store.switch_to(serving).await?);
        for inode in inodes.iter() {
            self.notify.invalidate_inode(*inode).map_err(|error| {
                FabricError::Transport(format!("invalidate inode {inode} in the guest: {error}"))
            })?;
        }
        self.notify.increment_epoch().map_err(|error| {
            FabricError::Transport(format!("increment the FUSE epoch of the guest: {error}"))
        })?;
        *stale = None;
        Ok(serving.epoch)
    }
}
