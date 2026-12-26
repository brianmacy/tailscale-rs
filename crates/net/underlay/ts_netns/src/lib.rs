#![doc = include_str!("../README.md")]

use std::{
    io,
    sync::atomic::{AtomicU32, Ordering},
};

use socket2::SockRef;

/// The mark, or 0 for none.
static MARK: AtomicU32 = AtomicU32::new(0);

/// Marks the sockets that are made from now on with `mark`, or with none if it is 0.
///
/// # Errors
///
/// Only Linux has marks: elsewhere, any mark but 0 is [`io::ErrorKind::Unsupported`].
pub fn set_mark(mark: u32) -> io::Result<()> {
    if mark != 0 && !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "socket marks are Linux's",
        ));
    }
    MARK.store(mark, Ordering::Relaxed);
    Ok(())
}

/// The mark that sockets get, if any.
pub fn mark() -> Option<u32> {
    match MARK.load(Ordering::Relaxed) {
        0 => None,
        mark => Some(mark),
    }
}

/// Gives `socket` the mark, if there is one, before it connects or binds. Without a mark this
/// does nothing.
///
/// # Errors
///
/// What the system says, as when the process lacks `CAP_NET_ADMIN`.
pub fn prepare<'s>(socket: impl Into<SockRef<'s>>) -> io::Result<()> {
    let Some(mark) = mark() else {
        return Ok(());
    };
    let socket = socket.into();
    #[cfg(target_os = "linux")]
    return socket.set_mark(mark);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, mark);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The mark that `socket` has, for tests: `None` where the system has no marks.
///
/// # Errors
///
/// What the system says.
pub fn mark_of<'s>(socket: impl Into<SockRef<'s>>) -> io::Result<Option<u32>> {
    #[cfg(target_os = "linux")]
    return socket.into().mark().map(Some);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket.into();
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_mark_nothing_is_set() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        prepare(&socket).unwrap();
        assert_eq!(mark_of(&socket).unwrap().unwrap_or(0), 0);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn only_linux_has_marks() {
        assert_eq!(set_mark(1).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(mark(), None);
    }
}
