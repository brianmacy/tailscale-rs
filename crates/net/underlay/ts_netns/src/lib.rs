#![doc = include_str!("../README.md")]

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU32, Ordering},
    },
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

/// A function that looks a name up, for [`set_resolver`].
pub type Resolver = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>> + Send + Sync,
>;

static RESOLVER: RwLock<Option<Resolver>> = RwLock::new(None);

/// Looks the node's names up (control's, and DERP's and STUN's where the DERP map gives no
/// address) with `resolver` from now on, or with the system's resolver again if it is `None`.
///
/// The system's resolver sends its queries from sockets without the mark: a host that routes its
/// traffic into the tunnel can give one here that sends them past it.
pub fn set_resolver(resolver: Option<Resolver>) {
    *RESOLVER.write().unwrap_or_else(|e| e.into_inner()) = resolver;
}

/// The addresses of `host` (a name, or an address, in brackets or not) on `port`: from the
/// resolver of [`set_resolver`], or the system's.
///
/// # Errors
///
/// The resolver's, or [`io::ErrorKind::NotFound`] when it gives no address.
pub async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let literal = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolver = RESOLVER.read().unwrap_or_else(|e| e.into_inner()).clone();
    let addrs: Vec<SocketAddr> = match resolver {
        Some(resolver) => resolver(host.to_owned())
            .await?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect(),
        None => tokio::net::lookup_host((host, port)).await?.collect(),
    };
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{host} has no address"),
        ));
    }
    Ok(addrs)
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

    /// Addresses are taken as they are; names go to the resolver that is set, or the system's.
    #[tokio::test]
    async fn names_go_to_the_resolver() {
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(lookup("192.0.2.1", 80).await.unwrap(), [at("192.0.2.1:80")]);
        assert_eq!(
            lookup("[2001:db8::1]", 80).await.unwrap(),
            [at("[2001:db8::1]:80")]
        );
        assert_eq!(
            lookup("2001:db8::1", 80).await.unwrap(),
            [at("[2001:db8::1]:80")]
        );
        let system = lookup("localhost", 80).await.unwrap();
        assert!(system.iter().all(|a| a.ip().is_loopback()), "{system:?}");

        set_resolver(Some(Arc::new(|name: String| {
            Box::pin(async move {
                match name.as_str() {
                    "control.example" => Ok(vec!["192.0.2.7".parse().unwrap()]),
                    "nowhere.example" => Ok(vec![]),
                    _ => Err(io::Error::other("no such name")),
                }
            })
        })));
        assert_eq!(
            lookup("control.example", 443).await.unwrap(),
            [at("192.0.2.7:443")]
        );
        let none = lookup("nowhere.example", 443).await.unwrap_err();
        assert_eq!(none.kind(), io::ErrorKind::NotFound);
        assert!(lookup("localhost", 80).await.is_err());
        // Addresses still don't ask it.
        assert_eq!(lookup("192.0.2.1", 80).await.unwrap(), [at("192.0.2.1:80")]);
        set_resolver(None);
        assert!(lookup("localhost", 80).await.is_ok());
    }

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
