//! Background screening. A post is stored as held with the flag "screening" and the poster is
//! answered at once; this task then runs the checks (rules, duplicates, guard model, rules
//! judge) one post at a time. The models may take minutes after an idle unload, and nobody
//! waits for them: the reply never depended on the outcome, and the outcome is only shown the
//! next day (receipt.rs).
//!
//! Outcomes, applied only while the post is still held (a moderator may have acted already):
//!   Allow           -> pending: goes live at its reveal time unless someone removes it
//!   Hold            -> stays held, with the reasons as flags, for a moderator
//!   Block           -> held with "auto_blocked" (a moderator can rescue a false positive)
//!   Block duplicate -> deleted;  Block threat -> moved to the critical log;  never-keep -> deleted

use crate::moderation::{self, Action, Retain};
use crate::{db, now, AppState};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

/// While a model is down, try again every 10 minutes for an hour before leaving the post to a
/// moderator as "unscreened".
const RETRY: Duration = Duration::from_secs(600);
const MAX_TRIES: u32 = 6;
/// At least this long from the start of one check to the next. Results only show the next day,
/// so there is slack, and it caps the load a flood of posts can put on the machine (the judge
/// runs ~7 s on 2 threads): load that other services on the same machine could otherwise feel, and
/// that someone could try to line up with the board. 4000+ posts a day still fit.
const PACE: Duration = Duration::from_secs(20);

pub async fn run(st: Arc<AppState>, tx: UnboundedSender<i64>, mut rx: UnboundedReceiver<i64>) {
    // posts a restart interrupted
    let left = db::screening(&st.db.lock().unwrap());
    if !left.is_empty() { println!("veil: screening {} post(s) left from before the restart", left.len()); }
    for id in left { let _ = tx.send(id); }
    let mut tries: HashMap<i64, u32> = HashMap::new();
    while let Some(id) = rx.recv().await {
        let started = tokio::time::Instant::now();
        let n = tries.entry(id).or_insert(0);
        *n += 1;
        let last_try = *n >= MAX_TRIES;
        if screen(&st, id, last_try).await || last_try {
            tries.remove(&id);
        } else {
            let tx = tx.clone();
            tokio::spawn(async move { tokio::time::sleep(RETRY).await; let _ = tx.send(id); });
        }
        // only checks that ran a model (rules-only outcomes take microseconds)
        if started.elapsed() > Duration::from_secs(1) { tokio::time::sleep_until(started + PACE).await; }
    }
}

/// Returns false when a model was unreachable and the post should be tried again.
pub async fn screen(st: &AppState, id: i64, last_try: bool) -> bool {
    let Some((text, created)) = db::screening_post(&st.db.lock().unwrap(), id) else { return true };
    let s = st.settings.read().unwrap().clone();
    let recent = db::recent_fingerprints_except(&st.db.lock().unwrap(), created - 3 * 86_400, id);
    let lim = moderation::Limits { max_len: s.max_len, guard_enabled: s.guard_enabled, block_terms: &s.block_terms, hold_terms: &s.hold_terms };
    let d = moderation::moderate(&text, &lim, &st.rules, &st.guard, &st.judge, &recent).await;
    if d.code == "unscreened" && !last_try { return false; }

    let c = st.db.lock().unwrap();
    db::bump_stat(&c, now(), d.code);
    let mut flags = d.flags.clone();
    let set = |status: &str, flags: &[String]| {
        let _ = c.execute("UPDATE posts SET status=?2, flags=?3, guard=?4 WHERE id=?1 AND status='held'",
                          rusqlite::params![id, status, serde_json::to_string(flags).unwrap(), d.guard]);
    };
    let delete = || { let _ = c.execute("DELETE FROM posts WHERE id=?1 AND status='held'", [id]); };
    match (d.action, d.retain) {
        (Action::Allow, _) => set("pending", &flags),
        (Action::Hold, _) => set("held", &flags),
        (Action::Block, Retain::Critical) => {
            let _ = c.execute("INSERT INTO critical(code,text,created_at) VALUES(?1,?2,?3)", rusqlite::params![d.code, text, created]);
            delete();
        }
        (Action::Block, Retain::Never) => delete(),
        (Action::Block, Retain::Normal) if d.code.contains("duplicate") => delete(),
        (Action::Block, Retain::Normal) => {
            if !flags.iter().any(|f| f == d.code) { flags.push(d.code.to_string()); }
            flags.push("auto_blocked".into());
            set("held", &flags);
        }
    }
    true
}
