//! Public API, served only on loopback and published through the onion service.

use crate::moderation::{self, Action, Retain};
use crate::{db, now, pow, receipt, AppState};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

type St = State<Arc<AppState>>;
type Reply = (StatusCode, Json<Value>);

pub fn router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/meta", get(meta))
        .route("/api/challenge", get(challenge))
        .route("/api/posts", get(list).post(submit))
        .route("/api/report", post(report))
        .route("/api/status", post(status))
        .fallback(|| async { (StatusCode::NOT_FOUND, "not found") })
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(st)
}

pub async fn security_headers(req: Request<axum::body::Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    for (k, v) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
        ("cache-control", "no-store"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    res
}

async fn index(State(st): St) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
      (header::CONTENT_SECURITY_POLICY, st.web.app.csp.clone())],
     st.web.app.html.clone())
}

async fn meta(State(st): St) -> Json<Value> {
    let s = st.settings.read().unwrap();
    Json(json!({ "delay_hours": s.delay_hours, "max_len": s.max_len, "accepting_posts": s.accepting_posts }))
}

#[derive(Deserialize)]
struct ChallengeQ { purpose: Option<String> }

async fn challenge(State(st): St, Query(q): Query<ChallengeQ>) -> Json<Value> {
    let purpose = match q.purpose.as_deref() {
        Some("report") => pow::PURPOSE_REPORT,
        Some("status") => pow::PURPOSE_STATUS,
        _ => pow::PURPOSE_POST,
    };
    let base = st.settings.read().unwrap().base_bits;
    let (token, bits, exp) = st.pow.issue(base, purpose);
    Json(json!({ "token": token, "bits": bits, "expires": exp }))
}

#[derive(Deserialize)]
struct ListQ { cursor: Option<String>, limit: Option<i64> }

async fn list(State(st): St, Query(q): Query<ListQ>) -> Json<Value> {
    let cursor = q.cursor.as_deref().and_then(|c| {
        let (a, b) = c.split_once('.')?;
        Some((a.parse().ok()?, b.parse().ok()?))
    });
    let limit = q.limit.unwrap_or(20).clamp(1, 50);
    let t = now();
    let posts = db::feed(&st.db.lock().unwrap(), t, cursor, limit);
    let next = if posts.len() as i64 == limit { posts.last().map(|p| format!("{}.{}", p.at, p.id)) } else { None };
    // only the hour is shown publicly; exact times could help correlate posters
    let out: Vec<Value> = posts.iter().map(|p| json!({ "id": p.id, "text": p.text, "at": p.at - p.at % 3600 })).collect();
    Json(json!({ "posts": out, "next": next }))
}

#[derive(Deserialize)]
struct SubmitReq { text: String, token: String, nonce: String }

fn reply(code: StatusCode, status: &str, message: &str) -> Reply {
    (code, Json(json!({ "status": status, "message": message })))
}

fn queued_msg(delay_hours: u32) -> String {
    match delay_hours {
        24..=47 => "已送出，審核結果明天公布".to_string(),
        48.. => format!("已送出，審核結果 {} 天後公布", delay_hours / 24),
        _ => format!("已送出，審核結果大約 {delay_hours} 小時後公布"),
    }
}

fn pow_error(e: &str) -> Reply {
    if e.contains("expired") || e.contains("already used") {
        (StatusCode::BAD_REQUEST, Json(json!({ "status": "error", "retry": true, "message": "驗證逾時，請再送出一次" })))
    } else {
        reply(StatusCode::BAD_REQUEST, "error", "驗證失敗，請重新整理頁面後再試")
    }
}

/// The post is stored and answered at once; the checks run in the background (screen.rs).
/// Every post that isn't malformed gets the same reply and a receipt, and every receipt reads
/// "審核中" until the next day, so neither the reply nor its timing says what the checks found.
async fn submit(State(st): St, Json(req): Json<SubmitReq>) -> Reply {
    let s = st.settings.read().unwrap().clone();
    if !s.accepting_posts {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "closed", "目前暫停發文，請晚點再來");
    }
    if let Err(e) = st.pow.verify(&req.token, &req.nonce, pow::PURPOSE_POST) {
        return pow_error(e);
    }
    st.pow.note_submission();
    let text = req.text.replace("\r\n", "\n").trim().to_string();
    // the only thing a poster is ever told: problems they can fix themselves
    if let Some(msg) = moderation::shape(&text, s.max_len) {
        return reply(StatusCode::UNPROCESSABLE_ENTITY, "invalid", msg);
    }
    let t = now();
    // what the rules layer already knows must never be kept is not stored at all
    let never = st.rules.check(&text, &s.block_terms, &s.hold_terms).iter()
        .any(|f| f.action == Action::Block && f.retain == Retain::Never);
    let reveal = receipt::reveal_time(t, s.delay_hours);
    let (token, rid) = st.receipts.mint();
    let post_id = {
        let c = st.db.lock().unwrap();
        if db::queue_size(&c, t) >= s.max_queue as i64 {
            return reply(StatusCode::SERVICE_UNAVAILABLE, "busy", "目前等待審核的貼文太多了，請過幾個小時再試");
        }
        let post_id = if never {
            db::bump_stat(&c, t, "never_stored");
            None
        } else {
            let (h, sh) = moderation::fingerprints(&text);
            match db::insert_post(&c, &text, t, reveal, "held", &["screening".to_string()], None, &h, sh) {
                Ok(id) => Some(id),
                Err(_) => return reply(StatusCode::INTERNAL_SERVER_ERROR, "error", "出了點問題，請再試一次"),
            }
        };
        if db::insert_receipt(&c, &rid, post_id, reveal, t).is_err() {
            return reply(StatusCode::INTERNAL_SERVER_ERROR, "error", "出了點問題，請再試一次");
        }
        post_id
    };
    if let Some(id) = post_id { let _ = st.screen.send(id); }
    (StatusCode::ACCEPTED, Json(json!({ "status": "queued", "message": queued_msg(s.delay_hours), "receipt": token })))
}

#[derive(Deserialize)]
struct StatusReq { receipts: Vec<String>, token: String, nonce: String }

/// Look up to 20 receipts at once. Made-up receipts are refused by their MAC before the
/// database is touched; the request itself costs a proof of work.
async fn status(State(st): St, Json(req): Json<StatusReq>) -> Reply {
    if req.receipts.is_empty() || req.receipts.len() > 20 {
        return reply(StatusCode::BAD_REQUEST, "error", "查詢碼的數量不對");
    }
    if let Err(e) = st.pow.verify(&req.token, &req.nonce, pow::PURPOSE_STATUS) {
        return pow_error(e);
    }
    st.pow.note_status();
    let t = now();
    let c = st.db.lock().unwrap();
    let results: Vec<Value> = req.receipts.iter().map(|r| {
        match st.receipts.open(r.get(..64).unwrap_or(r)).and_then(|id| db::receipt_state(&c, &id, t)) {
            None => json!({ "state": "invalid" }),
            Some(db::Shown::Review) => json!({ "state": "review" }),
            Some(db::Shown::Live(id)) => json!({ "state": "live", "id": id }),
            Some(db::Shown::Rejected) => json!({ "state": "rejected" }),
            Some(db::Shown::Removed) => json!({ "state": "removed" }),
        }
    }).collect();
    (StatusCode::OK, Json(json!({ "results": results })))
}

#[derive(Deserialize)]
struct ReportReq { post_id: i64, reason: String, token: String, nonce: String }

async fn report(State(st): St, Json(req): Json<ReportReq>) -> Reply {
    if let Err(e) = st.pow.verify(&req.token, &req.nonce, pow::PURPOSE_REPORT) {
        return pow_error(e);
    }
    let reason: String = req.reason.trim().chars().take(300).collect();
    let t = now();
    let c = st.db.lock().unwrap();
    if !db::is_live(&c, req.post_id, t) { return reply(StatusCode::NOT_FOUND, "error", "找不到這則貼文"); }
    let _ = c.execute("INSERT INTO reports(post_id,reason,created_at) VALUES(?1,?2,?3)", rusqlite::params![req.post_id, reason, t]);
    let _ = c.execute("UPDATE posts SET reports = reports + 1 WHERE id=?1", [req.post_id]);
    db::bump_stat(&c, t, "report");
    reply(StatusCode::ACCEPTED, "ok", "謝謝，管理員會處理")
}
