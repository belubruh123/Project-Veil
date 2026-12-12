//! Build circuits along an explicit path, starting at the bridge.

use crate::error::{ctx, Result};
use crate::rt;
use std::sync::Arc;
use std::time::Duration;
use tor_linkspec::CircTarget;
use tor_proto::channel::Channel;
use tor_proto::client::circuit::{CircParameters, TimeoutEstimator};
use tor_proto::ClientTunnel;

struct Estimate;
impl TimeoutEstimator for Estimate {
    fn circuit_build_timeout(&self, _length: usize) -> Duration {
        Duration::from_secs(60)
    }
}

pub fn params() -> Result<CircParameters> {
    webtor::circuit::make_circ_params().map_err(ctx("circuit parameters"))
}

/// bridge (CREATE_FAST) -> hops[0] -> hops[1] -> ...
pub async fn build<T: CircTarget>(chan: &Arc<Channel>, hops: &[T]) -> Result<Arc<ClientTunnel>> {
    let (pending, reactor) = chan
        .new_tunnel(Arc::new(Estimate) as Arc<dyn TimeoutEstimator>)
        .await
        .map_err(ctx("new circuit"))?;
    rt::spawn(async move {
        let _ = reactor.run().await;
    });
    let tunnel = pending
        .create_firsthop_fast(params()?)
        .await
        .map_err(ctx("first hop"))?;
    for hop in hops {
        tunnel
            .as_single_circ()
            .map_err(ctx("circuit"))?
            .extend(hop, params()?)
            .await
            .map_err(ctx("extend"))?;
    }
    Ok(Arc::new(tunnel))
}
