//! Notices when the running system is upgraded, for what control is told of this node.
//!
//! Only on Linux, where a distribution's version changes under running programs. A new kernel, or a new macOS, needs a
//! restart.

use std::{
    ffi::OsStr,
    io,
    mem::MaybeUninit,
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
};

use futures::{Stream, stream};
use rustix::fs::inotify;
use tokio::io::unix::AsyncFd;
use ts_control::{DISTRO_FILES, HostFacts};

use crate::control_runner::NodeChanged;

/// Yields whenever what the system says of itself has changed. `root` is where its files are.
pub(crate) fn changes(
    root: PathBuf,
) -> io::Result<impl Stream<Item = NodeChanged> + Send + Unpin + 'static> {
    // Upgrades put new files in the place of the old ones, so it's the directories that are watched. `os-release` is
    // often a link into the second.
    let watch = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)?;
    let flags = inotify::WatchFlags::CLOSE_WRITE | inotify::WatchFlags::MOVED_TO;
    inotify::add_watch(&watch, root.join("etc"), flags)?;
    match inotify::add_watch(&watch, root.join("usr/lib"), flags) {
        Ok(_) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    let known = HostFacts::read(&root);
    // SAFETY: an `OwnedFd` is an open file descriptor, and always the same one until it is dropped.
    let watch = unsafe { AsyncFd::register(watch) }?;
    let state = (watch, root, known);

    Ok(Box::pin(stream::unfold(
        state,
        async |(watch, root, known)| {
            loop {
                if let Err(error) = named(&watch).await {
                    tracing::warn!(%error, "watching for upgrades of the system");
                    return None;
                }
                let now = HostFacts::read(&root);
                if now != known {
                    return Some((NodeChanged, (watch, root, now)));
                }
            }
        },
    )))
}

/// Waits until one of the files may have changed.
async fn named(watch: &AsyncFd<OwnedFd>) -> io::Result<()> {
    loop {
        let mut ready = watch.readable().await?;
        let mut buffer = [MaybeUninit::uninit(); 4096];
        let mut events = inotify::Reader::new(watch.get_ref(), &mut buffer);
        let mut found = false;
        loop {
            match events.next() {
                // Without a name, there were more events than the kernel kept.
                Ok(event) => {
                    found |= event
                        .file_name()
                        .is_none_or(|name| is_ours(name.to_bytes()))
                }
                Err(rustix::io::Errno::AGAIN) => break,
                Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
        ready.clear_ready();
        if found {
            return Ok(());
        }
    }
}

fn is_ours(name: &[u8]) -> bool {
    let mut files = DISTRO_FILES.iter().map(Path::new);
    files.any(|file| file.file_name() == Some(OsStr::from_bytes(name)))
}
