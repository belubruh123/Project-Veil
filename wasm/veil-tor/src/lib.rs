//! veil-tor: an in-browser Tor client that reaches one v3 onion service.
//!
//! ```js
//! const tor = await VeilTor.connect({
//!   onion: "xxxxxxxx.onion", port: 80,
//!   transports: [{type: "snowflake-ws"}, {type: "snowflake-webrtc"}],
//!   onProgress: (text) => ..., dirCache: savedCacheOrNull,
//!   fast: {consensus, microdescs, descriptor} || null,   // publisher's signed shortcut
//! });
//! const r = await tor.fetch("POST", "/api/posts", [["content-type", "application/json"]], bytes);
//! // r = {status, headers: [[k, v], ...], body: Uint8Array}
//! const cache = tor.dirCache();   // {consensus, certs, microdescs}: store it for next time
//! ```

pub mod bridge;
pub mod circ;
pub mod dir;
pub mod error;
pub mod hs;
pub mod http;
pub mod rt;

use bridge::Transport;
use error::{msg, Result};
use std::sync::Arc;
use std::time::Duration;
use tor_proto::channel::Channel;
use tor_proto::ClientTunnel;

/// Everything one page keeps between requests.
pub struct SessionState {
    pub onion: String,
    pub port: u16,
    pub transports: Vec<Transport>,
    pub channel: Option<Arc<Channel>>,
    pub dir: Option<dir::Directory>,
    /// documents handed in by the page, used for the first directory load
    pub cache: Option<dir::DirCache>,
    pub tunnel: Option<Arc<ClientTunnel>>,
    /// the publisher's small directory + service descriptor; dropped once it fails
    pub fast: Option<FastData>,
}

/// Fast path: skips the ~2 MB directory download and the HSDir lookup. The page has checked
/// the publisher's signature over all three; the descriptor is also checked here against the
/// onion address itself.
#[derive(Clone, Default)]
pub struct FastData {
    pub consensus: String,
    pub microdescs: String,
    pub descriptor: String,
}

impl SessionState {
    pub fn new(
        onion: String,
        port: u16,
        transports: Vec<Transport>,
        cache: Option<dir::DirCache>,
        fast: Option<FastData>,
    ) -> Self {
        SessionState {
            onion,
            port,
            transports,
            channel: None,
            dir: None,
            cache,
            tunnel: None,
            fast,
        }
    }

    pub fn dir_cache(&self) -> Option<dir::DirCache> {
        self.dir.as_ref().map(|d| d.cache.clone())
    }
}

/// Ensure bridge channel, directory and onion circuit are up; returns the circuit.
pub async fn ensure(s: &mut SessionState, progress: &dyn Fn(&str)) -> Result<Arc<ClientTunnel>> {
    if let Some(t) = &s.tunnel {
        if !t.is_closed() {
            return Ok(t.clone());
        }
    }
    s.tunnel = None;
    if s.channel.as_ref().is_none_or(|c| c.is_closing()) {
        s.channel = None;
        let mut errors = Vec::new();
        for t in &s.transports {
            progress(&format!("Connecting to the Tor network via {}", t.label()));
            match rt::timeout(Duration::from_secs(45), t.label(), bridge::connect(t)).await {
                Ok(c) => {
                    s.channel = Some(c);
                    break;
                }
                Err(e) => errors.push(format!("{}: {e}", t.label())),
            }
        }
        if s.channel.is_none() {
            return Err(msg(format!("could not reach a Tor bridge ({})", errors.join("; "))));
        }
    }
    let chan = s.channel.clone().expect("channel");

    // fast path, while no full directory is loaded
    if s.dir.is_none() {
        if let Some(f) = s.fast.take() {
            let attempt = async {
                let d = dir::load_fast(&f)?;
                let (onion, desc) = hs::parse_fast_descriptor(&f.descriptor, &s.onion, &d.netdir)?;
                progress("Taking the shortcut to the onion service");
                hs::connect(&chan, &d.netdir, &onion, &desc, progress, hs::FAST_INTRO_ATTEMPTS).await
            };
            match attempt.await {
                Ok(tunnel) => {
                    s.fast = Some(f); // reusable if the circuit dies, while it stays valid
                    progress("Connected to the onion service");
                    s.tunnel = Some(tunnel.clone());
                    return Ok(tunnel);
                }
                Err(e) => tracing::warn!("fast path failed, loading the full directory: {e}"),
            }
        }
    }

    let stale = s
        .dir
        .as_ref()
        .is_none_or(|d| d.netdir.lifetime().valid_until() < rt::now());
    if stale {
        let cache = s.dir.take().map(|d| d.cache).or_else(|| s.cache.take());
        s.dir = Some(dir::load(&chan, cache, progress).await?);
    }
    let directory = s.dir.as_ref().expect("dir");
    let onion = hs::Onion::new(&s.onion, &directory.netdir)?;
    let desc = hs::fetch_descriptor(&chan, &directory.netdir, &onion, progress).await?;
    let tunnel = hs::connect(&chan, &directory.netdir, &onion, &desc, progress, hs::MAX_INTRO_ATTEMPTS).await?;
    progress("Connected to the onion service");
    s.tunnel = Some(tunnel.clone());
    Ok(tunnel)
}

/// One HTTP request to the onion service; rebuilds the circuit once if it died. The session
/// lock is held only while the circuit is checked or rebuilt: requests run side by side, each
/// as its own stream on the one circuit.
pub async fn fetch(
    state: &futures::lock::Mutex<SessionState>,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    progress: &dyn Fn(&str),
) -> Result<http::Response> {
    let mut last = msg("request failed");
    for _ in 0..2 {
        let (tunnel, port, host) = {
            let mut s = state.lock().await;
            let t = ensure(&mut s, progress).await?;
            (t, s.port, s.onion.clone())
        };
        // a request that may have reached the service is only repeated if repeating is harmless
        let idempotent = matches!(method, "GET" | "HEAD" | "OPTIONS");
        let stream = match hs::open_stream(&tunnel, port).await {
            Ok(st) => st,
            Err(e) => {
                tracing::warn!("could not open a stream, rebuilding the circuit: {e}");
                forget(state, &tunnel).await;
                last = e;
                continue;
            }
        };
        let res = rt::timeout(
            Duration::from_secs(90),
            "response",
            http::request(stream, method, &host, path, headers, body),
        )
        .await;
        match res {
            Ok(r) => return Ok(r),
            Err(e) => {
                tracing::warn!("{method} {path} failed: {e}");
                forget(state, &tunnel).await;
                if !idempotent {
                    return Err(e);
                }
                last = e;
            }
        }
    }
    Err(last)
}

/// Close a circuit that failed, so the next request builds a new one (unless another request
/// has already replaced it).
async fn forget(state: &futures::lock::Mutex<SessionState>, tunnel: &Arc<ClientTunnel>) {
    tunnel.terminate();
    let mut s = state.lock().await;
    if s.tunnel.as_ref().is_some_and(|t| Arc::ptr_eq(t, tunnel)) {
        s.tunnel = None;
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm;
