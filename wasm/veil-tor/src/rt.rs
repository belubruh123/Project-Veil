//! Tiny runtime shim: spawn / sleep / timeout / wall clock for wasm32 and native.

use crate::error::{Error, Result};
use std::future::Future;
use std::time::{Duration, SystemTime};

#[cfg(target_arch = "wasm32")]
pub fn spawn<F: Future<Output = ()> + 'static>(f: F) {
    wasm_bindgen_futures::spawn_local(f)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn spawn<F: Future<Output = ()> + Send + 'static>(f: F) {
    tokio::spawn(f);
}

pub async fn sleep(d: Duration) {
    #[cfg(target_arch = "wasm32")]
    gloo_timers::future::sleep(d).await;
    #[cfg(not(target_arch = "wasm32"))]
    tokio::time::sleep(d).await;
}

/// Let the browser breathe during long computations (PoW, parsing).
pub async fn yield_now() {
    sleep(Duration::from_millis(0)).await
}

pub async fn timeout<T>(d: Duration, what: &str, f: impl Future<Output = Result<T>>) -> Result<T> {
    use futures::future::{select, Either};
    let f = Box::pin(f);
    let t = Box::pin(sleep(d));
    match select(f, t).await {
        Either::Left((r, _)) => r,
        Either::Right(_) => Err(Error::Timeout(what.to_string())),
    }
}

/// `SystemTime::now()` panics on wasm32-unknown-unknown.
pub fn now() -> SystemTime {
    webtor::time::system_time_now()
}

/// Milliseconds since the epoch, for coarse timing.
pub fn now_ms() -> u64 {
    now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
