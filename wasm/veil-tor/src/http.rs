//! Minimal HTTP/1.1 client over one Tor stream (one request per stream).

use crate::error::{ctx, msg, Result};
use futures::{AsyncReadExt, AsyncWriteExt};
use tor_proto::client::stream::DataStream;

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// the body is known to be whole (chunked terminator or Content-Length reached)
    pub complete: bool,
}

const MAX_RESPONSE: u64 = 8 << 20;

pub async fn request(
    mut stream: DataStream,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<Response> {
    if !method.chars().all(|c| c.is_ascii_uppercase()) || method.is_empty() {
        return Err(msg("bad method"));
    }
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(msg("bad path"));
    }
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        let lk = k.to_ascii_lowercase();
        if matches!(lk.as_str(), "host" | "connection" | "content-length" | "transfer-encoding") {
            continue;
        }
        if k.bytes().chain(v.bytes()).any(|b| b == b'\r' || b == b'\n') {
            return Err(msg("bad header"));
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    let mut out = req.into_bytes();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    stream.write_all(&out).await.map_err(ctx("send"))?;
    stream.flush().await.map_err(ctx("send"))?;

    let mut buf = Vec::new();
    let read = (&mut stream).take(MAX_RESPONSE).read_to_end(&mut buf).await;
    match (read, parse(&buf)) {
        (_, Ok(r)) if r.complete => Ok(r),
        (Ok(_), r) => r,
        // the stream ended badly (e.g. an END cell that is not "done"): only an error if
        // the response itself is incomplete
        (Err(e), _) => Err(msg(format!("receive: {e} (after {} bytes)", buf.len()))),
    }
}

fn parse(buf: &[u8]) -> Result<Response> {
    let mut hs = [httparse::EMPTY_HEADER; 64];
    let mut r = httparse::Response::new(&mut hs);
    let head_len = match r.parse(buf).map_err(ctx("response"))? {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => return Err(msg("truncated response")),
    };
    let status = r.code.unwrap_or(0);
    let headers: Vec<(String, String)> = r
        .headers
        .iter()
        .map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).to_string()))
        .collect();
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.trim().to_string())
    };
    let raw = &buf[head_len..];
    let (body, complete) = if get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        (dechunk(raw)?, true)
    } else if let Some(n) = get("content-length").and_then(|v| v.parse::<usize>().ok()) {
        (raw[..n.min(raw.len())].to_vec(), raw.len() >= n)
    } else {
        (raw.to_vec(), false)
    };
    Ok(Response { status, headers, body, complete })
}

fn dechunk(mut raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = raw
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| msg("bad chunk"))?;
        let size_str = std::str::from_utf8(&raw[..line_end]).map_err(ctx("chunk"))?;
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(ctx("chunk size"))?;
        raw = &raw[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if raw.len() < size {
            return Err(msg("truncated chunk"));
        }
        out.extend_from_slice(&raw[..size]);
        raw = raw.get(size + 2..).unwrap_or(&[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_length_and_chunked() {
        let r = parse(b"HTTP/1.1 202 Accepted\r\ncontent-length: 2\r\n\r\nokEXTRA").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (202, &b"ok"[..]));
        let r = parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.body, b"abcde");
    }
}
