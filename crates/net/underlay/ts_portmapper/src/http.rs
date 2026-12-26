//! A small HTTP/1.1 client for UPnP.
//!
//! Some routers know header names only in the spelling of the specification, while the usual clients
//! write them in lower case. So this writes its requests itself.

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
    time::timeout,
};
use url::Url;

use crate::Error;

/// How long a request can take. Some routers need more than a second.
const TIMEOUT: Duration = Duration::from_secs(3);

/// The most bytes that we read of an answer. The descriptions of real routers have less than 20,000.
const MAX_LEN: usize = 256 * 1024;

const MAX_HEADERS: usize = 64;

/// The status and the body of an answer.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    /// The status code.
    pub status: u16,
    /// The body, if necessary with replacements for what is not UTF-8.
    pub body: String,
}

/// Where a URL points, if it is one for us: HTTP with an IPv4 address.
fn address(url: &Url) -> Option<SocketAddrV4> {
    match (url.scheme(), url.host()?) {
        ("http", url::Host::Ipv4(ip)) => Some(SocketAddrV4::new(ip, url.port_or_known_default()?)),
        _ => None,
    }
}

/// Gets a document from a URL.
pub async fn get(url: &Url, own_ip: Ipv4Addr) -> Result<Answer, Error> {
    request(url, own_ip, "GET", "").await
}

/// Calls a UPnP action.
pub async fn post(url: &Url, own_ip: Ipv4Addr, action: &str, body: &str) -> Result<Answer, Error> {
    let len = body.len();
    let rest = format!(
        "Content-Type: text/xml; charset=\"utf-8\"\r\nContent-Length: {len}\r\nSOAPAction: \"{action}\"\r\n"
    );
    request(url, own_ip, "POST", &(rest + "\r\n" + body)).await
}

/// A socket for a request from `own_ip`, with the node's mark.
fn socket(own_ip: Ipv4Addr) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    ts_netns::prepare(&socket)?;
    socket.bind(SocketAddrV4::new(own_ip, 0).into())?;
    Ok(socket)
}

/// `rest` is the rest of the headers, and the body after an empty line.
async fn request(url: &Url, own_ip: Ipv4Addr, method: &str, rest: &str) -> Result<Answer, Error> {
    let addr = address(url).ok_or(Error::BadAnswer("the url"))?;
    let target = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let rest = if rest.is_empty() { "\r\n" } else { rest };
    let request =
        format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n{rest}");

    let exchange = async {
        let socket = socket(own_ip)?;
        let mut stream = socket.connect(addr.into()).await?;
        stream.write_all(request.as_bytes()).await?;

        let mut data = vec![];
        let mut stream = stream.take(MAX_LEN as u64);
        loop {
            let is_end = stream.read_buf(&mut data).await? == 0;
            if data.len() == MAX_LEN {
                return Err(Error::BadAnswer("the length"));
            }
            if let Some(answer) = parse(&data, is_end)? {
                return Ok(answer);
            }
            if is_end {
                return Err(Error::BadAnswer("http that is cut off"));
            }
        }
    };
    timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| Error::Timeout)?
}

/// Reads an answer. Returns `None` if more has to come.
fn parse(data: &[u8], is_end: bool) -> Result<Option<Answer>, Error> {
    const BAD: Error = Error::BadAnswer("http");

    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut head = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(start) = head.parse(data).map_err(|_| BAD)? else {
        return Ok(None);
    };
    let status = head.code.ok_or(BAD)?;
    let data = &data[start..];
    let header = |name: &str| {
        let mut headers = head.headers.iter();
        let header = headers.find(|header| header.name.eq_ignore_ascii_case(name))?;
        std::str::from_utf8(header.value).ok().map(str::trim)
    };

    let is_chunked = |encoding: &str| encoding.eq_ignore_ascii_case("chunked");
    let body = if header("transfer-encoding").is_some_and(is_chunked) {
        let Some(body) = unchunk(data).ok_or(BAD)? else {
            return Ok(None);
        };
        body
    } else if let Some(len) = header("content-length") {
        let len: usize = len.parse().map_err(|_| BAD)?;
        match data.get(..len) {
            Some(body) => body.to_vec(),
            None => return Ok(None),
        }
    } else if is_end {
        data.to_vec()
    } else {
        return Ok(None);
    };
    let body = String::from_utf8_lossy(&body).into_owned();
    Ok(Some(Answer { status, body }))
}

/// Puts the chunks of a body together. Returns `None` if it is not one, and `Some(None)` if more has to
/// come.
fn unchunk(mut data: &[u8]) -> Option<Option<Vec<u8>>> {
    let mut body = vec![];
    loop {
        let (start, len) = match httparse::parse_chunk_size(data).ok()? {
            httparse::Status::Complete(size) => size,
            httparse::Status::Partial => return Some(None),
        };
        if len == 0 {
            return Some(Some(body));
        }
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        let (Some(chunk), Some(rest)) = (data.get(start..end), data.get(end..)) else {
            return Some(None);
        };
        body.extend_from_slice(chunk);
        // Each chunk ends with an empty line.
        data = match rest {
            [b'\r', b'\n', rest @ ..] => rest,
            [] | [b'\r'] => return Some(None),
            _ => return None,
        };
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tokio::{net::TcpListener, task::JoinHandle};

    /// The node's mark goes on the sockets for UPnP's requests.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN, in a process of its own (nextest)"]
    fn requests_have_the_mark() {
        ts_netns::set_mark(0x80000).unwrap();
        let socket = super::socket(Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(ts_netns::mark_of(&socket).unwrap(), Some(0x80000));
    }

    use super::*;

    const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

    fn answer(status: u16, body: &str) -> Option<Answer> {
        let body = body.to_owned();
        Some(Answer { status, body })
    }

    #[test]
    fn answers() {
        for (data, expected) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", "abc"),
            ("HTTP/1.0 200 OK\r\ncontent-length:3\r\n\r\nabcdef", "abc"),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n",
                "abcde",
            ),
        ] {
            let parsed = parse(data.as_bytes(), false).unwrap();
            assert_eq!(parsed, answer(200, expected), "{data}");
        }

        // Without a length, the body ends with the connection.
        let data = b"HTTP/1.1 500 Internal Server Error\r\n\r\nabc";
        assert_eq!(parse(data, false).unwrap(), None);
        assert_eq!(parse(data, true).unwrap(), answer(500, "abc"));
    }

    #[test]
    fn more_has_to_come() {
        for (data, shortest) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", 0),
            // The last empty line may be missing.
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
                2,
            ),
        ] {
            for len in 0..data.len() - shortest {
                let parsed = parse(&data.as_bytes()[..len], true);
                assert_eq!(parsed.unwrap(), None, "{len}");
            }
        }
    }

    #[test]
    fn broken_answers() {
        for data in [
            "SSH-2.0-OpenSSH_9.9\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nx\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcdef\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n",
        ] {
            assert!(parse(data.as_bytes(), true).is_err(), "{data}");
        }
    }

    /// Answers one request with this data, and returns the request. Then it waits with the connection open.
    async fn serve(data: impl Into<Vec<u8>>) -> (Url, JoinHandle<String>) {
        let data = data.into();
        let listener = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1000];
            let len = stream.read(&mut request).await.unwrap();
            // It fails if the client has enough.
            drop(stream.write_all(&data).await);
            drop(stream.read(&mut [0]).await);
            String::from_utf8(request[..len].to_vec()).unwrap()
        });
        let url = format!("http://{addr}/a/b?c=d#e").parse().unwrap();
        (url, server)
    }

    #[tokio::test]
    async fn requests() {
        const ANSWER: &str = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";

        let (url, server) = serve(ANSWER).await;
        let port = url.port().unwrap();
        assert_eq!(get(&url, LOCALHOST).await.ok(), answer(200, "abc"));
        let start = format!("HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
        let expected = format!("GET /a/b?c=d {start}\r\n");
        assert_eq!(server.await.unwrap(), expected);

        let (url, server) = serve(ANSWER).await;
        let port = url.port().unwrap();
        let posted = post(&url, LOCALHOST, "urn:x#Y", "body").await;
        assert_eq!(posted.ok(), answer(200, "abc"));
        let start = format!("HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
        let expected = format!(
            "POST /a/b?c=d {start}Content-Type: text/xml; charset=\"utf-8\"\r\nContent-Length: 4\r\nSOAPAction: \"urn:x#Y\"\r\n\r\nbody"
        );
        assert_eq!(server.await.unwrap(), expected);
    }

    #[tokio::test]
    async fn an_endless_answer_is_refused() {
        let endless = vec![b'a'; MAX_LEN * 2];
        let data = [b"HTTP/1.1 200 OK\r\n\r\n", &endless[..]].concat();
        let (url, _server) = serve(data).await;
        let result = get(&url, LOCALHOST).await;
        assert!(matches!(result, Err(Error::BadAnswer(_))), "{result:?}");
    }

    #[tokio::test]
    async fn a_silent_router_is_given_up() {
        let (url, _server) = serve("HTTP/1.1 200 OK\r\n").await;
        let start = std::time::Instant::now();
        let result = get(&url, LOCALHOST).await;
        assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
        assert!(start.elapsed() < TIMEOUT * 2);
    }

    #[tokio::test]
    async fn other_urls_are_refused() {
        for url in [
            "https://127.0.0.1/",
            "http://localhost/",
            "http://[::1]/",
            "file:///etc/hosts",
        ] {
            let result = get(&url.parse().unwrap(), LOCALHOST).await;
            assert!(
                matches!(result, Err(Error::BadAnswer(_))),
                "{url}: {result:?}"
            );
        }
    }

    proptest! {
        #[test]
        fn anything_can_be_parsed(data: Vec<u8>, is_end: bool) {
            drop(parse(&data, is_end));
        }

        #[test]
        fn any_body_can_be_parsed(
            header in prop_oneof![
                Just("Transfer-Encoding: chunked".to_owned()),
                any::<u64>().prop_map(|len| format!("Content-Length: {len}")),
            ],
            size in prop_oneof![Just(String::new()), any::<u64>().prop_map(|size| format!("{size:x}\r\n"))],
            body: Vec<u8>,
        ) {
            let mut data = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n{size}").into_bytes();
            data.extend(body);
            drop(parse(&data, true));
        }
    }
}
