//! First hop: a Snowflake bridge (WebSocket straight to the bridge, or WebRTC
//! through volunteer proxies), turned into an authenticated Tor channel.

use crate::error::{ctx, msg, Result};
use crate::rt;
use std::sync::Arc;
use tor_linkspec::OwnedChanTargetBuilder;
use tor_llcrypto::pk::rsa::RsaIdentity;
use tor_memquota::MemoryQuotaTracker;
use tor_proto::channel::{Channel, ChannelBuilder};
use tor_proto::memquota::{ChannelAccount, SpecificAccount};

/// Default Snowflake bridge identity (same as Tor Browser's built-in bridge line).
pub const SNOWFLAKE_FP: &str = webtor::config::SNOWFLAKE_FINGERPRINT_PRIMARY;
pub const SNOWFLAKE_WS: &str = webtor::config::SNOWFLAKE_URL_PRIMARY;
pub const SNOWFLAKE_BROKER: &str = "https://snowflake-broker.torproject.net/";

#[derive(Clone, Debug)]
pub enum Transport {
    /// WebSocket directly to the Snowflake bridge (fast, easier to block).
    SnowflakeWs { url: String, fingerprint: String },
    /// WebRTC through volunteer Snowflake proxies (censorship resistant).
    SnowflakeWebRtc { broker: String, fingerprint: String },
}

impl Transport {
    pub fn label(&self) -> &'static str {
        match self {
            Transport::SnowflakeWs { .. } => "Snowflake (WebSocket)",
            Transport::SnowflakeWebRtc { .. } => "Snowflake (WebRTC)",
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub async fn connect(t: &Transport) -> Result<Arc<Channel>> {
    use webtor::snowflake::{SnowflakeBridge, SnowflakeConfig};
    use webtor::snowflake_ws::{SnowflakeWsConfig, SnowflakeWsStream};
    match t {
        Transport::SnowflakeWs { url, fingerprint } => {
            let cfg = SnowflakeWsConfig::default()
                .with_url(url)
                .with_fingerprint(fingerprint);
            let s = SnowflakeWsStream::connect(cfg)
                .await
                .map_err(ctx("snowflake websocket"))?;
            open_channel(s, fingerprint).await
        }
        Transport::SnowflakeWebRtc { broker, fingerprint } => {
            let cfg = SnowflakeConfig::with_broker(broker.clone()).with_fingerprint(fingerprint.clone());
            let s = SnowflakeBridge::with_config(cfg)
                .connect()
                .await
                .map_err(ctx("snowflake webrtc"))?;
            open_channel(s, fingerprint).await
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn connect(_t: &Transport) -> Result<Arc<Channel>> {
    Err(msg("Snowflake transports need a browser (wasm32)"))
}

/// Run the Tor link handshake over an already-connected bridge stream and
/// check that the bridge proves the expected RSA identity.
#[allow(dead_code)]
pub async fn open_channel<S>(stream: S, fingerprint: &str) -> Result<Arc<Channel>>
where
    S: futures::AsyncRead
        + futures::AsyncWrite
        + Send
        + Unpin
        + tor_rtcompat::StreamOps
        + tor_rtcompat::CertifiedConn
        + 'static,
{
    let id = hex::decode(fingerprint).map_err(ctx("bridge fingerprint"))?;
    let rsa_id = RsaIdentity::from_bytes(&id).ok_or_else(|| msg("bridge fingerprint must be 40 hex"))?;

    let peer_cert = stream
        .peer_certificate()
        .map_err(ctx("bridge certificate"))?
        .ok_or_else(|| msg("bridge sent no TLS certificate"))?;

    let mq = MemoryQuotaTracker::new_noop();
    let account = ChannelAccount::new(&mq).map_err(ctx("memquota"))?;
    let handshake = ChannelBuilder::new().launch_client(stream, webtor::wasm_runtime::WasmRuntime::new(), account);
    let unverified = handshake.connect(rt::now).await.map_err(ctx("link handshake"))?;

    let mut peer = OwnedChanTargetBuilder::default();
    peer.rsa_identity(rsa_id);
    let peer = peer.build().map_err(ctx("peer target"))?;

    let (chan, reactor) = unverified
        .check(&peer, &peer_cert, Some(rt::now()))
        .map_err(ctx("bridge identity check"))?
        .finish()
        .await
        .map_err(ctx("link handshake finish"))?;
    rt::spawn(async move {
        let _ = reactor.run().await;
    });
    Ok(chan)
}
