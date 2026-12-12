//! veil: anonymous moderated posting board.
//!
//! Two listeners, both loopback-only:
//!   * public  127.0.0.1:8710 -> published as the Tor v3 onion service
//!   * admin   127.0.0.1:8711 -> moderator panel (local / client-auth onion only)
//!
//! Usage:
//!   veil                 run the server
//!   veil set-password    read a new moderator password from stdin

mod admin;
mod db;
mod moderation;
mod pow;
mod public;
mod receipt;
mod screen;
mod web;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

pub struct AppState {
    pub db: Mutex<rusqlite::Connection>,
    pub settings: RwLock<db::Settings>,
    pub pow: pow::Pow,
    pub rules: moderation::rules::Rules,
    pub guard: moderation::guard::Guard,
    pub judge: moderation::judge::Judge,
    pub admin: admin::Auth,
    pub web: web::Pages,
    pub receipts: receipt::Receipts,
    /// posts waiting for the background checks (screen.rs)
    pub screen: tokio::sync::mpsc::UnboundedSender<i64>,
}

pub fn now() -> i64 { pow::now() as i64 }

fn env(key: &str, default: &str) -> String { std::env::var(key).unwrap_or_else(|_| default.to_string()) }

fn loopback(addr: &str) -> SocketAddr {
    let a: SocketAddr = addr.parse().unwrap_or_else(|_| panic!("invalid address {addr}"));
    if !a.ip().is_loopback() && std::env::var("VEIL_ALLOW_NON_LOOPBACK").as_deref() != Ok("1") {
        eprintln!("refusing to listen on {a}: the origin must have no clearnet ports (set VEIL_ALLOW_NON_LOOPBACK=1 to override)");
        std::process::exit(2);
    }
    a
}

fn secret_file(path: &std::path::Path) -> [u8; 32] {
    if let Ok(b) = std::fs::read(path) {
        if b.len() == 32 { return b.try_into().unwrap(); }
    }
    let mut k = [0u8; 32];
    getrandom::getrandom(&mut k).expect("rng");
    write_private(path, &k);
    k
}

pub fn write_private(path: &std::path::Path, data: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)
        .unwrap_or_else(|e| panic!("cannot write {}: {e}", path.display()));
    f.write_all(data).unwrap();
}

fn main() {
    let data = PathBuf::from(env("VEIL_DATA", "data"));
    std::fs::create_dir_all(&data).expect("cannot create data dir");

    if std::env::args().nth(1).as_deref() == Some("set-password") {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        let pw = line.trim_end_matches(['\n', '\r']);
        if pw.chars().count() < 12 { eprintln!("use at least 12 characters"); std::process::exit(1); }
        admin::Auth::set_password(&data, pw);
        let _ = std::fs::remove_file(data.join("ADMIN_PASSWORD.txt"));
        println!("moderator password updated");
        return;
    }

    // small runtime: two worker threads are plenty for an onion service
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
        .block_on(run(data));
}

async fn run(data: PathBuf) {
    let conn = db::open(&data.join("veil.db")).expect("cannot open database");
    let settings = db::load_settings(&conn);
    let (screen_tx, screen_rx) = tokio::sync::mpsc::unbounded_channel();
    db::save_settings(&conn, &settings).unwrap();
    let state = Arc::new(AppState {
        db: Mutex::new(conn),
        settings: RwLock::new(settings),
        pow: pow::Pow::new(secret_file(&data.join("pow.key"))),
        rules: moderation::rules::Rules::new(include_str!("../assets/lexicon.tsv")),
        guard: moderation::guard::Guard::new(env("VEIL_GUARD", "127.0.0.1:8712")),
        // hold a post when the judge gives it at least this probability of breaking a rule
        judge: moderation::judge::Judge::new(env("VEIL_JUDGE", "127.0.0.1:8713"), env("VEIL_JUDGE_THRESHOLD", "0.2").parse().unwrap_or(0.2)),
        admin: admin::Auth::load(&data),
        web: web::Pages::load(std::env::var("VEIL_WEB").ok().map(PathBuf::from)),
        receipts: receipt::Receipts::new(secret_file(&data.join("receipt.key"))),
        screen: screen_tx.clone(),
    });
    tokio::spawn(screen::run(state.clone(), screen_tx, screen_rx));

    let public_addr = loopback(&env("VEIL_PUBLIC", "127.0.0.1:8710"));
    let admin_addr = loopback(&env("VEIL_ADMIN", "127.0.0.1:8711"));
    let pl = tokio::net::TcpListener::bind(public_addr).await.expect("bind public");
    let al = tokio::net::TcpListener::bind(admin_addr).await.expect("bind admin");
    println!("veil: public board on http://{public_addr}  moderator panel on http://{admin_addr}");
    if state.guard.health().await { println!("veil: guard model online"); }
    else { println!("veil: guard model OFFLINE - posts will be held for manual review until it is up"); }
    if state.judge.health().await { println!("veil: rules judge online (threshold {})", state.judge.threshold); }
    else { println!("veil: rules judge OFFLINE - posts will be held for manual review until it is up"); }

    // housekeeping: retention purges and replay-cache sweeps
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
            st.pow.sweep();
            let s = st.settings.read().unwrap().clone();
            let t = now();
            let c = st.db.lock().unwrap();
            let _ = c.execute("DELETE FROM posts WHERE status='removed' AND removed_at < ?1",
                              [t - s.removed_retention_days as i64 * 86_400]);
            // held posts nobody approved read as rejected from their reveal time on; they are
            // erased as long after it as removed posts are
            let _ = c.execute("DELETE FROM posts WHERE status='held' AND publish_at < ?1 AND flags NOT LIKE '%\"screening\"%'",
                              [t - s.removed_retention_days as i64 * 86_400]);
            let _ = c.execute("DELETE FROM critical WHERE created_at < ?1", [t - s.critical_retention_days as i64 * 86_400]);
            let _ = c.execute("DELETE FROM stats WHERE day < ?1", [db::day(t) - 60]);
            let _ = c.execute("DELETE FROM audit WHERE at < ?1", [t - 180 * 86_400]);
            let _ = c.execute("DELETE FROM receipts WHERE created_at < ?1", [t - 14 * 86_400]);
        }
    });

    // the signed shortcut for in-browser visitors (tools/fastdir.py): its relay list and the
    // service descriptor go stale within hours, so refresh it. `veilctl.py fast` republishes
    // only when something changed. Needs the publisher key; off with VEIL_FAST=0.
    let fast_cmd = (PathBuf::from(".venv/bin/python"), PathBuf::from("tools/veilctl.py"));
    if env("VEIL_FAST", "1") == "1" && fast_cmd.0.exists() && fast_cmd.1.exists() && data.join("publisher.key").exists() {
        tokio::spawn(async move {
            loop {
                let cmd = fast_cmd.clone();
                let out = tokio::task::spawn_blocking(move || {
                    std::process::Command::new("nice").args(["-n", "15"]).arg(&cmd.0).arg(&cmd.1).arg("fast").output()
                }).await;
                match out {
                    Ok(Ok(o)) => {
                        let text = String::from_utf8_lossy(if o.status.success() { &o.stdout } else { &o.stderr }).to_string();
                        if let Some(line) = text.lines().rev().find(|l| !l.trim().is_empty()) {
                            println!("veil: {line}");
                        }
                    }
                    other => eprintln!("veil: fast data refresh failed: {other:?}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            }
        });
    }

    let p = axum::serve(pl, public::router(state.clone()));
    let a = axum::serve(al, admin::router(state.clone()));
    let shutdown = async { let _ = tokio::signal::ctrl_c().await; };
    tokio::select! {
        r = p => { eprintln!("public server stopped: {r:?}"); }
        r = a => { eprintln!("admin server stopped: {r:?}"); }
        _ = shutdown => { println!("veil: shutting down"); }
    }
}
