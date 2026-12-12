//! Moderator panel API. Listens on loopback only; reach it locally, through an
//! SSH tunnel, or through the client-authorised admin onion.
//!
//! Auth: Argon2id password -> random session cookie (HttpOnly, SameSite=Strict)
//! plus a per-session CSRF token that every state-changing request must echo
//! in the `x-csrf` header.

use crate::{db, now, public::security_headers, write_private, AppState};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex, RwLock};

const SESSION_SECS: i64 = 12 * 3600;

struct Session { csrf: String, expires: i64 }

pub struct Auth {
    hash: RwLock<String>,
    sessions: Mutex<HashMap<String, Session>>,
    failures: Mutex<VecDeque<i64>>,
}

fn random_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("rng");
    B64.encode(b)
}

impl Auth {
    pub fn set_password(data: &FsPath, pw: &str) -> String {
        let mut raw = [0u8; 16];
        getrandom::getrandom(&mut raw).expect("rng");
        let salt = SaltString::encode_b64(&raw).expect("salt");
        let hash = Argon2::default().hash_password(pw.as_bytes(), &salt).expect("argon2").to_string();
        write_private(&data.join("admin.hash"), hash.as_bytes());
        hash
    }

    pub fn load(data: &FsPath) -> Self {
        let hash = match std::fs::read_to_string(data.join("admin.hash")) {
            Ok(h) if h.starts_with("$argon2") => h.trim().to_string(),
            _ => {
                // first run: create a strong random password and show it once
                const ALPHA: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
                let mut raw = [0u8; 24];
                getrandom::getrandom(&mut raw).expect("rng");
                let pw: String = raw.iter().map(|b| ALPHA[*b as usize % ALPHA.len()] as char).collect();
                let h = Self::set_password(data, &pw);
                write_private(&data.join("ADMIN_PASSWORD.txt"), format!("{pw}\n").as_bytes());
                println!("veil: created moderator password -> {} (delete the file after noting it, or run `veil set-password`)",
                         data.join("ADMIN_PASSWORD.txt").display());
                h
            }
        };
        Auth { hash: RwLock::new(hash), sessions: Mutex::new(HashMap::new()), failures: Mutex::new(VecDeque::new()) }
    }

    fn session(&self, headers: &HeaderMap) -> Option<(String, String)> {
        let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
        let tok = cookie.split(';').find_map(|p| p.trim().strip_prefix("veil_mod="))?.to_string();
        let mut s = self.sessions.lock().unwrap();
        let t = now();
        s.retain(|_, v| v.expires > t);
        s.get(&tok).map(|v| (tok.clone(), v.csrf.clone()))
    }
}

type St = State<Arc<AppState>>;

pub fn router(st: Arc<AppState>) -> Router {
    let protected = Router::new()
        .route("/api/session", get(session))
        .route("/api/logout", post(logout))
        .route("/api/posts", get(list))
        .route("/api/posts/{id}/remove", post(remove))
        .route("/api/posts/{id}/approve", post(approve))
        .route("/api/posts/{id}/restore", post(restore))
        .route("/api/posts/{id}/purge", post(purge))
        .route("/api/posts/{id}/reports", get(reports))
        .route("/api/posts/{id}/dismiss", post(dismiss))
        .route("/api/critical", get(critical))
        .route("/api/critical/{id}/delete", post(critical_delete))
        .route("/api/stats", get(stats))
        .route("/api/settings", get(get_settings).post(set_settings))
        .route("/api/audit", get(audit))
        .route_layer(middleware::from_fn_with_state(st.clone(), require_session));
    Router::new()
        .route("/", get(index))
        .route("/api/login", post(login))
        .merge(protected)
        .fallback(|| async { (StatusCode::NOT_FOUND, "not found") })
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(st)
}

async fn require_session(State(st): St, req: Request, next: Next) -> Response {
    let Some((_, csrf)) = st.admin.session(req.headers()) else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "login required"}))).into_response();
    };
    if req.method() != Method::GET {
        let ok = req.headers().get("x-csrf").and_then(|v| v.to_str().ok())
            .is_some_and(|v| subtle::ConstantTimeEq::ct_eq(v.as_bytes(), csrf.as_bytes()).unwrap_u8() == 1);
        if !ok { return (StatusCode::FORBIDDEN, Json(json!({"error": "bad csrf token"}))).into_response(); }
    }
    next.run(req).await
}

async fn index(State(st): St) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
      (header::CONTENT_SECURITY_POLICY, st.web.admin.csp.clone())],
     st.web.admin.html.clone())
}

#[derive(Deserialize)]
struct LoginReq { password: String }

async fn login(State(st): St, Json(req): Json<LoginReq>) -> Response {
    let t = now();
    {
        let mut f = st.admin.failures.lock().unwrap();
        while f.front().is_some_and(|x| *x < t - 900) { f.pop_front(); }
        if f.len() >= 10 {
            return (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error": "too many attempts, wait 15 minutes"}))).into_response();
        }
    }
    let hash = st.admin.hash.read().unwrap().clone();
    let pw = req.password;
    let ok = tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash).map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
    }).await.unwrap_or(false);
    if !ok {
        st.admin.failures.lock().unwrap().push_back(t);
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "wrong password"}))).into_response();
    }
    let tok = random_token(32);
    let csrf = random_token(24);
    st.admin.sessions.lock().unwrap().insert(tok.clone(), Session { csrf: csrf.clone(), expires: t + SESSION_SECS });
    db::audit(&st.db.lock().unwrap(), t, "login", None, "");
    let cookie = format!("veil_mod={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECS}");
    ([(header::SET_COOKIE, cookie)], Json(json!({"csrf": csrf}))).into_response()
}

async fn session(State(st): St, headers: HeaderMap) -> Json<Value> {
    let csrf = st.admin.session(&headers).map(|s| s.1).unwrap_or_default();
    Json(json!({"csrf": csrf}))
}

async fn logout(State(st): St, headers: HeaderMap) -> Response {
    if let Some((tok, _)) = st.admin.session(&headers) { st.admin.sessions.lock().unwrap().remove(&tok); }
    ([(header::SET_COOKIE, "veil_mod=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string())], Json(json!({"ok": true}))).into_response()
}

#[derive(Deserialize)]
struct ListQ { view: String, offset: Option<i64> }

async fn list(State(st): St, Query(q): Query<ListQ>) -> Json<Value> {
    let c = st.db.lock().unwrap();
    let posts = db::admin_list(&c, &q.view, now(), 100, q.offset.unwrap_or(0).max(0));
    Json(json!({"posts": posts, "now": now()}))
}

fn ok() -> Json<Value> { Json(json!({"ok": true})) }
fn not_found() -> Response { (StatusCode::NOT_FOUND, Json(json!({"error": "no such post"}))).into_response() }

#[derive(Deserialize, Default)]
struct RemoveReq { reason: Option<String> }

async fn remove(State(st): St, Path(id): Path<i64>, body: Option<Json<RemoveReq>>) -> Response {
    let reason: String = body.and_then(|b| b.0.reason).unwrap_or_default().chars().take(300).collect();
    let c = st.db.lock().unwrap();
    let n = c.execute("UPDATE posts SET prev_status=status, status='removed', removed_at=?2, removed_reason=?3 WHERE id=?1 AND status!='removed'",
                      rusqlite::params![id, now(), reason]).unwrap_or(0);
    if n == 0 { return not_found(); }
    let _ = c.execute("UPDATE reports SET resolved=1 WHERE post_id=?1", [id]);
    db::audit(&c, now(), "remove", Some(id), &reason);
    ok().into_response()
}

async fn approve(State(st): St, Path(id): Path<i64>) -> Response {
    let c = st.db.lock().unwrap();
    let t = now();
    let n = c.execute("UPDATE posts SET status='approved', publish_at=MIN(publish_at, ?2) WHERE id=?1 AND status IN ('held','pending')",
                      rusqlite::params![id, t]).unwrap_or(0);
    if n == 0 { return not_found(); }
    db::audit(&c, t, "approve", Some(id), "");
    ok().into_response()
}

async fn restore(State(st): St, Path(id): Path<i64>) -> Response {
    let c = st.db.lock().unwrap();
    let n = c.execute("UPDATE posts SET status=COALESCE(prev_status,'held'), removed_at=NULL, removed_reason=NULL WHERE id=?1 AND status='removed'",
                      [id]).unwrap_or(0);
    if n == 0 { return not_found(); }
    db::audit(&c, now(), "restore", Some(id), "");
    ok().into_response()
}

async fn purge(State(st): St, Path(id): Path<i64>) -> Response {
    let c = st.db.lock().unwrap();
    let n = c.execute("DELETE FROM posts WHERE id=?1", [id]).unwrap_or(0);
    if n == 0 { return not_found(); }
    db::audit(&c, now(), "purge", Some(id), "");
    ok().into_response()
}

async fn reports(State(st): St, Path(id): Path<i64>) -> Json<Value> {
    let c = st.db.lock().unwrap();
    let mut s = c.prepare("SELECT reason, created_at FROM reports WHERE post_id=?1 AND resolved=0 ORDER BY id DESC LIMIT 50").unwrap();
    let rows: Vec<Value> = s.query_map([id], |r| Ok(json!({"reason": r.get::<_, String>(0)?, "at": r.get::<_, i64>(1)?})))
        .unwrap().filter_map(Result::ok).collect();
    Json(json!({"reports": rows}))
}

async fn dismiss(State(st): St, Path(id): Path<i64>) -> Json<Value> {
    let c = st.db.lock().unwrap();
    let _ = c.execute("UPDATE reports SET resolved=1 WHERE post_id=?1", [id]);
    let _ = c.execute("UPDATE posts SET reports=0 WHERE id=?1", [id]);
    db::audit(&c, now(), "dismiss_reports", Some(id), "");
    ok()
}

async fn critical(State(st): St) -> Json<Value> {
    let c = st.db.lock().unwrap();
    let mut s = c.prepare("SELECT id, code, text, created_at FROM critical ORDER BY id DESC LIMIT 200").unwrap();
    let rows: Vec<Value> = s.query_map([], |r| Ok(json!({"id": r.get::<_, i64>(0)?, "code": r.get::<_, String>(1)?,
        "text": r.get::<_, String>(2)?, "created_at": r.get::<_, i64>(3)?}))).unwrap().filter_map(Result::ok).collect();
    Json(json!({"items": rows}))
}

async fn critical_delete(State(st): St, Path(id): Path<i64>) -> Json<Value> {
    let c = st.db.lock().unwrap();
    let _ = c.execute("DELETE FROM critical WHERE id=?1", [id]);
    db::audit(&c, now(), "critical_delete", None, &id.to_string());
    ok()
}

async fn stats(State(st): St) -> Json<Value> {
    let guard = st.guard.health().await;
    let s = st.settings.read().unwrap().clone();
    let bits = st.pow.bits(s.base_bits, crate::pow::PURPOSE_POST);
    let c = st.db.lock().unwrap();
    let t = now();
    let count = |sql: &str| -> i64 { c.query_row(sql, [t], |r| r.get(0)).unwrap_or(0) };
    let held = count("SELECT count(*) FROM posts WHERE status='held' AND ?1=?1");
    let waiting = count("SELECT count(*) FROM posts WHERE status='pending' AND publish_at > ?1");
    let live = count("SELECT count(*) FROM posts WHERE status IN ('pending','approved') AND publish_at <= ?1");
    let reported = count("SELECT count(*) FROM posts WHERE reports > 0 AND status != 'removed' AND ?1=?1");
    let critical = count("SELECT count(*) FROM critical WHERE ?1=?1");
    let mut q = c.prepare("SELECT code, SUM(n) FROM stats WHERE day >= ?1 GROUP BY code ORDER BY 2 DESC").unwrap();
    let week: Vec<Value> = q.query_map([db::day(t) - 6], |r| Ok(json!({"code": r.get::<_, String>(0)?, "n": r.get::<_, i64>(1)?})))
        .unwrap().filter_map(Result::ok).collect();
    Json(json!({"held": held, "waiting": waiting, "live": live, "reported": reported, "critical": critical,
                "guard_online": guard, "pow_bits": bits, "week": week}))
}

async fn get_settings(State(st): St) -> Json<Value> {
    Json(serde_json::to_value(&*st.settings.read().unwrap()).unwrap())
}

async fn set_settings(State(st): St, Json(mut s): Json<db::Settings>) -> Response {
    let bad = |m: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response();
    if s.delay_hours > 168 { return bad("delay must be 0-168 hours"); }
    if !(12..=26).contains(&s.base_bits) { return bad("difficulty must be 12-26 bits"); }
    if !(10..=10_000).contains(&s.max_queue) { return bad("queue limit must be 10-10000"); }
    if !(200..=5000).contains(&s.max_len) { return bad("max length must be 200-5000"); }
    if s.removed_retention_days > 365 || s.critical_retention_days > 365 { return bad("retention max 365 days"); }
    for list in [&mut s.block_terms, &mut s.hold_terms] {
        list.retain(|t| !t.trim().is_empty());
        list.iter_mut().for_each(|t| *t = t.trim().chars().take(100).collect());
        list.truncate(500);
    }
    let c = st.db.lock().unwrap();
    if db::save_settings(&c, &s).is_err() { return bad("could not save"); }
    db::audit(&c, now(), "settings", None, "");
    *st.settings.write().unwrap() = s;
    ok().into_response()
}

async fn audit(State(st): St) -> Json<Value> {
    let c = st.db.lock().unwrap();
    let mut s = c.prepare("SELECT at, action, post_id, detail FROM audit ORDER BY id DESC LIMIT 200").unwrap();
    let rows: Vec<Value> = s.query_map([], |r| Ok(json!({"at": r.get::<_, i64>(0)?, "action": r.get::<_, String>(1)?,
        "post_id": r.get::<_, Option<i64>>(2)?, "detail": r.get::<_, Option<String>>(3)?}))).unwrap().filter_map(Result::ok).collect();
    Json(json!({"items": rows}))
}
