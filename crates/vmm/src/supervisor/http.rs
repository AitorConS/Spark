// SPDX-License-Identifier: Apache-2.0
//! The small part of HTTP/1.1 the API needs.
//!
//! One request per connection, answered with `Connection: close`. Anything
//! a well-behaved client of this API never sends (chunked bodies, repeated
//! lengths, oversized headers) is refused rather than interpreted: the
//! parser faces whoever can open the socket.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

pub const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_BODY_BYTES: usize = 1 << 20;
pub const MAX_CONNECTIONS: usize = 32;
/// A client has this long to send its request, and then to take the reply.
pub const DEADLINE: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// The client asked for `text/plain` (Prometheus exposition).
    pub wants_text: bool,
    pub body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HttpError {
    /// The peer closed or stalled; there is nobody to answer.
    Gone,
    /// The request is malformed or over a limit; answered with 400.
    Bad(&'static str),
}

/// Reads one request. `deadline` bounds the whole exchange whatever the
/// stream's own timeouts are.
pub fn read_request(stream: &mut impl Read, deadline: Instant) -> Result<Request, HttpError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            break end;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpError::Bad("request headers exceed 8 KiB"));
        }
        fill(stream, &mut buf, &mut chunk, deadline)?;
    };
    if head_end > MAX_HEADER_BYTES {
        return Err(HttpError::Bad("request headers exceed 8 KiB"));
    }
    let head =
        std::str::from_utf8(&buf[..head_end]).map_err(|_| HttpError::Bad("invalid header text"))?;
    let mut lines = head.split("\r\n");
    let mut start = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (start.next(), start.next(), start.next(), start.next())
    else {
        return Err(HttpError::Bad("invalid request line"));
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || !target.starts_with('/')
    {
        return Err(HttpError::Bad("invalid request line"));
    }
    let mut length: Option<usize> = None;
    let mut wants_text = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or(HttpError::Bad("invalid header"))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(HttpError::Bad("duplicate Content-Length"));
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpError::Bad("invalid Content-Length"));
            }
            length = Some(
                value
                    .parse()
                    .map_err(|_| HttpError::Bad("invalid Content-Length"))?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpError::Bad("Transfer-Encoding is not supported"));
        } else if name.eq_ignore_ascii_case("accept") {
            wants_text = value
                .split(',')
                .any(|v| v.trim().to_ascii_lowercase().starts_with("text/plain"));
        }
    }
    let length = length.unwrap_or(0);
    if length > MAX_BODY_BYTES {
        return Err(HttpError::Bad("request body exceeds 1 MiB"));
    }
    let request = Request {
        method: method.to_string(),
        // The API has no query parameters; a client's are ignored.
        path: target.split('?').next().unwrap_or(target).to_string(),
        wants_text,
        body: Vec::new(),
    };
    let mut body = buf.split_off(head_end + 4);
    while body.len() < length {
        fill(stream, &mut body, &mut chunk, deadline)?;
    }
    // The connection carries one request: whatever a client sent after it
    // is never read, whether or not it arrived in the same segment.
    body.truncate(length);
    Ok(Request { body, ..request })
}

fn fill(
    stream: &mut impl Read,
    buf: &mut Vec<u8>,
    chunk: &mut [u8],
    deadline: Instant,
) -> Result<(), HttpError> {
    if Instant::now() >= deadline {
        return Err(HttpError::Gone);
    }
    match stream.read(chunk) {
        Ok(0) => Err(HttpError::Gone),
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Ok(()),
        // A read timeout is the stream's share of the deadline.
        Err(_) => Err(HttpError::Gone),
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// A reply: status, content type and body. 204 carries no body.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: value.to_string().into_bytes(),
        }
    }
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: Vec::new(),
        }
    }
    pub fn text(body: String) -> Self {
        Self {
            status: 200,
            content_type: "text/plain; version=0.0.4",
            body: body.into_bytes(),
        }
    }
    pub fn fault(status: u16, message: &str) -> Self {
        Self::json(status, &serde_json::json!({"fault_message": message}))
    }
}

pub fn write_response(stream: &mut impl Write, response: &Response) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", response.status);
    if response.status != 204 {
        out.push_str(&format!(
            "Content-Type: {}\r\nContent-Length: {}\r\n",
            response.content_type,
            response.body.len()
        ));
    }
    out.push_str("Connection: close\r\n\r\n");
    stream.write_all(out.as_bytes())?;
    if response.status != 204 {
        stream.write_all(&response.body)?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hands out its bytes a few at a time, as a socket may.
    struct Trickle<'a>(&'a [u8], usize);
    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.1.min(self.0.len()).min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    fn parse(bytes: &[u8]) -> Result<Request, HttpError> {
        let soon = Instant::now() + Duration::from_secs(5);
        let whole = read_request(&mut Trickle(bytes, usize::MAX), soon);
        // The result cannot depend on how the bytes were split.
        assert_eq!(whole, read_request(&mut Trickle(bytes, 3), soon));
        whole
    }

    #[test]
    fn parses_a_get_and_a_put() {
        let r = parse(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str()), ("GET", "/"));
        assert!(r.body.is_empty() && !r.wants_text);
        let r = parse(
            b"PUT /actions?x=1 HTTP/1.1\r\ncontent-length: 2\r\nAccept: text/plain; q=1\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str()), ("PUT", "/actions"));
        assert_eq!(r.body, b"{}");
        assert!(r.wants_text);
        let r = parse(b"PUT /a HTTP/1.1\r\nContent-Length: 1\r\n\r\nxGET / HTTP/1.1").unwrap();
        assert_eq!(
            r.body, b"x",
            "a second request on the connection is not read"
        );
    }

    #[test]
    fn refuses_what_it_does_not_interpret() {
        for bad in [
            &b"PUT /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            b"PUT /a HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
            b"PUT /a HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
            b"PUT /a HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n",
            b"GET a HTTP/1.1\r\n\r\n",
            b"get / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/2\r\n\r\n",
            b"GET /  HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nnocolon\r\n\r\n",
        ] {
            assert!(matches!(parse(bad), Err(HttpError::Bad(_))), "{bad:?}");
        }
        let mut huge = b"GET / HTTP/1.1\r\nX: ".to_vec();
        huge.resize(MAX_HEADER_BYTES + 100, b'a');
        huge.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(parse(&huge), Err(HttpError::Bad(_))));
    }

    #[test]
    fn a_truncated_or_late_request_has_no_answer() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost"), Err(HttpError::Gone));
        assert_eq!(
            parse(b"PUT /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nab"),
            Err(HttpError::Gone)
        );
        let past = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            read_request(&mut Trickle(b"GET / HTTP/1.1\r\n\r\n", 1), past),
            Err(HttpError::Gone)
        );
    }

    #[test]
    fn replies_close_the_connection() {
        let mut out = Vec::new();
        write_response(&mut out, &Response::json(202, &serde_json::json!({"a": 1}))).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}"
        );
        let mut out = Vec::new();
        write_response(&mut out, &Response::empty(204)).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
        );
    }
}
