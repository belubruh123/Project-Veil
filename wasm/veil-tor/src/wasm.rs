//! JavaScript API (wasm-bindgen).

use crate::bridge::{self, Transport};
use crate::dir::DirCache;
use crate::SessionState;
use futures::lock::Mutex;
use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
}

fn get(o: &JsValue, k: &str) -> Option<JsValue> {
    Reflect::get(o, &JsValue::from_str(k))
        .ok()
        .filter(|v| !v.is_undefined() && !v.is_null())
}

fn get_str(o: &JsValue, k: &str) -> Option<String> {
    get(o, k).and_then(|v| v.as_string())
}

fn transports(opts: &JsValue) -> Vec<Transport> {
    let mut out = Vec::new();
    if let Some(list) = get(opts, "transports") {
        for t in Array::from(&list).iter() {
            let fp = get_str(&t, "fingerprint").unwrap_or_else(|| bridge::SNOWFLAKE_FP.to_string());
            match get_str(&t, "type").as_deref() {
                Some("snowflake-ws") => out.push(Transport::SnowflakeWs {
                    url: get_str(&t, "url").unwrap_or_else(|| bridge::SNOWFLAKE_WS.to_string()),
                    fingerprint: fp,
                }),
                Some("snowflake-webrtc") => out.push(Transport::SnowflakeWebRtc {
                    broker: get_str(&t, "broker").unwrap_or_else(|| bridge::SNOWFLAKE_BROKER.to_string()),
                    fingerprint: fp,
                }),
                _ => {}
            }
        }
    }
    if out.is_empty() {
        out.push(Transport::SnowflakeWebRtc {
            broker: bridge::SNOWFLAKE_BROKER.to_string(),
            fingerprint: bridge::SNOWFLAKE_FP.to_string(),
        });
    }
    out
}

fn progress_fn(cb: Option<Function>) -> impl Fn(&str) {
    move |text: &str| {
        if let Some(cb) = &cb {
            let _ = cb.call1(&JsValue::NULL, &JsValue::from_str(text));
        }
    }
}

#[wasm_bindgen]
pub struct VeilTor {
    state: Rc<Mutex<SessionState>>,
    progress: Option<Function>,
}

#[wasm_bindgen]
impl VeilTor {
    /// `VeilTor.connect(opts)` -> Promise<VeilTor>, resolved once the onion circuit is up.
    pub fn connect(opts: JsValue) -> Promise {
        future_to_promise(async move {
            if get(&opts, "debug").is_some() {
                let mut cfg = tracing_wasm::WASMLayerConfigBuilder::new();
                cfg.set_max_level(tracing::Level::DEBUG);
                let _ = std::panic::catch_unwind(|| tracing_wasm::set_as_global_default_with_config(cfg.build()));
            }
            let onion = get_str(&opts, "onion").ok_or_else(|| JsError::new("onion is required"))?;
            let port = get(&opts, "port").and_then(|v| v.as_f64()).unwrap_or(80.0) as u16;
            let cache = get(&opts, "dirCache").map(|c| DirCache {
                consensus: get_str(&c, "consensus").unwrap_or_default(),
                certs: get_str(&c, "certs").unwrap_or_default(),
                microdescs: get_str(&c, "microdescs").unwrap_or_default(),
            });
            let fast = get(&opts, "fast").and_then(|f| {
                Some(crate::FastData {
                    consensus: get_str(&f, "consensus")?,
                    microdescs: get_str(&f, "microdescs")?,
                    descriptor: get_str(&f, "descriptor")?,
                })
            });
            let progress = get(&opts, "onProgress").and_then(|f| f.dyn_into::<Function>().ok());
            let mut st = SessionState::new(onion, port, transports(&opts), cache, fast);
            let report = progress_fn(progress.clone());
            crate::ensure(&mut st, &report)
                .await
                .map_err(|e| JsError::new(&e.to_string()))?;
            Ok(JsValue::from(VeilTor {
                state: Rc::new(Mutex::new(st)),
                progress,
            }))
        })
    }

    /// `tor.fetch(method, path, headers, body)` -> Promise<{status, headers, body}>
    pub fn fetch(&self, method: String, path: String, headers: JsValue, body: Option<Uint8Array>) -> Promise {
        let state = self.state.clone();
        let progress = self.progress.clone();
        future_to_promise(async move {
            let mut hdrs = Vec::new();
            if !headers.is_undefined() && !headers.is_null() {
                for pair in Array::from(&headers).iter() {
                    let pair = Array::from(&pair);
                    if let (Some(k), Some(v)) = (pair.get(0).as_string(), pair.get(1).as_string()) {
                        hdrs.push((k, v));
                    }
                }
            }
            let body = body.map(|b| b.to_vec());
            let report = progress_fn(progress);
            let r = crate::fetch(&state, &method, &path, &hdrs, body.as_deref(), &report)
                .await
                .map_err(|e| JsError::new(&e.to_string()))?;
            let out = Object::new();
            Reflect::set(&out, &"status".into(), &JsValue::from(r.status))?;
            let h = Array::new();
            for (k, v) in r.headers {
                h.push(&Array::of2(&k.into(), &v.into()));
            }
            Reflect::set(&out, &"headers".into(), &h)?;
            Reflect::set(&out, &"body".into(), &Uint8Array::from(r.body.as_slice()))?;
            Ok(out.into())
        })
    }

    /// The signed directory documents, for the page to cache (or null).
    #[wasm_bindgen(js_name = dirCache)]
    pub fn dir_cache(&self) -> JsValue {
        let Some(st) = self.state.try_lock() else { return JsValue::NULL };
        match st.dir_cache() {
            Some(c) => {
                let o = Object::new();
                let _ = Reflect::set(&o, &"consensus".into(), &c.consensus.into());
                let _ = Reflect::set(&o, &"certs".into(), &c.certs.into());
                let _ = Reflect::set(&o, &"microdescs".into(), &c.microdescs.into());
                o.into()
            }
            None => JsValue::NULL,
        }
    }

    /// Drop the circuits and the bridge connection.
    pub fn close(&self) {
        if let Some(mut st) = self.state.try_lock() {
            if let Some(t) = st.tunnel.take() {
                t.terminate();
            }
            st.channel = None;
        }
    }
}
