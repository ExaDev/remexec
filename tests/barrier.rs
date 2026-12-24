//! Order of the steps that make the writes of a session visible in a warm microVM.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use remexec::barrier::{FuseConnection, FuseNotify, RootfsView, SnapshotStore};
use remexec::peer::RootfsSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    SwitchTo(u64),
    Invalidate(u64),
    IncrementEpoch,
}

/// A store and a kernel that record the steps, and fail at the ones in `failing`.
#[derive(Clone, Default)]
struct Recorder {
    steps: Arc<Mutex<Vec<Step>>>,
    failing: Arc<Mutex<BTreeSet<Step>>>,
}

impl Recorder {
    fn step(&self, step: Step) -> io::Result<()> {
        self.steps.lock().unwrap().push(step);
        if self.failing.lock().unwrap().contains(&step) {
            Err(io::Error::other("no connection"))
        } else {
            Ok(())
        }
    }

    fn take(&self) -> Vec<Step> {
        std::mem::take(&mut self.steps.lock().unwrap())
    }

    fn fail_at(&self, steps: &[Step]) {
        *self.failing.lock().unwrap() = steps.iter().copied().collect();
    }
}

/// Every epoch changes the inode with its own number, and inode 1.
struct Store(Recorder, Mutex<u64>);

#[async_trait]
impl SnapshotStore for Store {
    async fn switch_to(&self, rootfs: &RootfsSnapshot) -> FabricResult<Vec<u64>> {
        self.0
            .step(Step::SwitchTo(rootfs.epoch))
            .map_err(|e| FabricError::Transport(e.to_string()))?;
        let mut served = self.1.lock().unwrap();
        let changed = (*served != rootfs.epoch).then_some([1, rootfs.epoch]);
        *served = rootfs.epoch;
        Ok(changed.into_iter().flatten().collect())
    }
}

impl FuseNotify for Recorder {
    fn invalidate_inode(&self, inode: u64) -> io::Result<()> {
        self.step(Step::Invalidate(inode))
    }

    fn increment_epoch(&self) -> io::Result<()> {
        self.step(Step::IncrementEpoch)
    }
}

const fn snapshot(epoch: u64) -> RootfsSnapshot {
    RootfsSnapshot {
        digest: Digest32([epoch as u8; 32]),
        epoch,
    }
}

fn view(recorder: &Recorder) -> RootfsView<Store, Recorder> {
    let store = Store(recorder.clone(), Mutex::new(5));
    RootfsView::new(store, recorder.clone(), snapshot(5))
}

#[tokio::test]
async fn the_store_changes_before_the_kernel_forgets_what_it_cached() {
    let recorder = Recorder::default();
    let view = view(&recorder);
    assert_eq!(view.advance(&snapshot(7)).await, Ok(7));
    assert_eq!(
        recorder.take(),
        [
            Step::SwitchTo(7),
            Step::Invalidate(1),
            Step::Invalidate(7),
            Step::IncrementEpoch
        ]
    );
}

/// Commands of one session can arrive out of order, and the root filesystem must not go back under one that runs.
#[tokio::test]
async fn a_snapshot_that_is_visible_or_older_changes_nothing() {
    let recorder = Recorder::default();
    let view = view(&recorder);
    assert_eq!(view.advance(&snapshot(5)).await, Ok(5));
    assert_eq!(view.advance(&snapshot(4)).await, Ok(5));
    let forged = RootfsSnapshot {
        digest: Digest32([0xff; 32]),
        epoch: 5,
    };
    assert!(matches!(
        view.advance(&forged).await,
        Err(FabricError::InvalidState(_))
    ));
    assert_eq!(recorder.take(), []);
}

/// The store reports a change only once, so what the kernel has not dropped yet must be remembered.
#[tokio::test]
async fn a_failed_step_keeps_the_command_back_until_every_step_is_done() {
    for failing in [
        Step::SwitchTo(7),
        Step::Invalidate(1),
        Step::Invalidate(7),
        Step::IncrementEpoch,
    ] {
        let recorder = Recorder::default();
        let view = view(&recorder);
        recorder.fail_at(&[failing]);
        for epoch in [7, 7, 6] {
            let result = view.advance(&snapshot(epoch)).await;
            assert!(
                matches!(result, Err(FabricError::Transport(_))),
                "{failing:?}: {result:?}"
            );
        }
        recorder.fail_at(&[]);
        recorder.take();
        assert_eq!(view.advance(&snapshot(6)).await, Ok(7), "{failing:?}");
        assert_eq!(
            recorder.take(),
            [
                Step::SwitchTo(7),
                Step::Invalidate(1),
                Step::Invalidate(7),
                Step::IncrementEpoch
            ],
            "{failing:?}"
        );
        assert_eq!(view.advance(&snapshot(7)).await, Ok(7));
        assert_eq!(recorder.take(), []);
    }
}

/// The store names the changes of each epoch once, and the kernel still has the ones of the epoch that failed.
#[tokio::test]
async fn a_later_snapshot_also_drops_what_a_failed_one_left() {
    let recorder = Recorder::default();
    let view = view(&recorder);
    recorder.fail_at(&[Step::Invalidate(1)]);
    assert!(view.advance(&snapshot(7)).await.is_err());
    recorder.fail_at(&[]);
    recorder.take();
    assert_eq!(view.advance(&snapshot(8)).await, Ok(8));
    assert_eq!(
        recorder.take(),
        [
            Step::SwitchTo(8),
            Step::Invalidate(1),
            Step::Invalidate(7),
            Step::Invalidate(8),
            Step::IncrementEpoch
        ]
    );
}

/// The layout is that of `struct fuse_out_header` and `struct fuse_notify_inval_inode_out`.
#[test]
fn notifications_have_the_layout_of_the_fuse_protocol() {
    let mut file = tempfile::tempfile().unwrap();
    let connection = FuseConnection::new(file.try_clone().unwrap());
    connection.increment_epoch().unwrap();
    connection.invalidate_inode(0x0102).unwrap();

    let words = |words: &[u32]| {
        words
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .collect::<Vec<_>>()
    };
    let mut expected = words(&[16, 8, 0, 0]);
    expected.extend(words(&[40, 2, 0, 0]));
    expected.extend(0x0102_u64.to_ne_bytes());
    expected.extend([0; 16]);
    io::Seek::rewind(&mut file).unwrap();
    let mut sent = Vec::new();
    file.read_to_end(&mut sent).unwrap();
    assert_eq!(sent, expected);
}
