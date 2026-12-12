//! SQLite storage. We keep as little as possible: post text, coarse timestamps
//! and moderation flags. No IPs (there are none behind Tor), no user agents,
//! no accounts.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;
CREATE TABLE IF NOT EXISTS posts(
  id INTEGER PRIMARY KEY,
  text TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  publish_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','held','approved','removed')),
  flags TEXT NOT NULL DEFAULT '[]',
  guard TEXT,
  content_hash BLOB NOT NULL,
  simhash INTEGER NOT NULL,
  reports INTEGER NOT NULL DEFAULT 0,
  removed_at INTEGER,
  removed_reason TEXT,
  prev_status TEXT
);
CREATE INDEX IF NOT EXISTS posts_feed ON posts(status, publish_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS posts_created ON posts(created_at);
CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY,
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  resolved INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS critical(
  id INTEGER PRIMARY KEY, code TEXT NOT NULL, text TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS stats(
  day INTEGER NOT NULL, code TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(day, code)
);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, at INTEGER NOT NULL, action TEXT NOT NULL, post_id INTEGER, detail TEXT
);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- receipts (receipt.rs): SHA-256 of the poster's random token -> post. post_id is NULL for a
-- post that was never kept (threat, duplicate, ...) and becomes NULL when a post is purged;
-- both read as "未通過" once reveal_at has passed. Erased after 14 days.
CREATE TABLE IF NOT EXISTS receipts(
  id BLOB PRIMARY KEY,
  post_id INTEGER REFERENCES posts(id) ON DELETE SET NULL,
  reveal_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS receipts_post ON receipts(post_id);
-- left over from the Instagram sharing, which was taken out
DROP TABLE IF EXISTS ig;
"#;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// hours a clean post waits in the review buffer before going live
    pub delay_hours: u32,
    /// base proof-of-work difficulty in bits (18 = ~262k hashes, well under a second in a browser)
    pub base_bits: u8,
    /// stop accepting new posts when this many are waiting for review
    pub max_queue: u32,
    pub max_len: usize,
    pub guard_enabled: bool,
    pub accepting_posts: bool,
    pub block_terms: Vec<String>,
    pub hold_terms: Vec<String>,
    /// removed posts are permanently erased after this many days
    pub removed_retention_days: u32,
    /// blocked threats kept for the moderator are erased after this many days
    pub critical_retention_days: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { delay_hours: 24, base_bits: 18, max_queue: 300, max_len: 2000, guard_enabled: true,
                   accepting_posts: true, block_terms: vec![], hold_terms: vec![],
                   removed_retention_days: 30, critical_retention_days: 90 }
    }
}

#[derive(Serialize)]
pub struct PublicPost { pub id: i64, pub text: String, pub at: i64 }

#[derive(Serialize)]
pub struct AdminPost {
    pub id: i64, pub text: String, pub created_at: i64, pub publish_at: i64, pub status: String,
    pub flags: serde_json::Value, pub guard: Option<String>, pub reports: i64,
    pub removed_at: Option<i64>, pub removed_reason: Option<String>,
}

pub fn open(path: &std::path::Path) -> rusqlite::Result<Connection> {
    let c = Connection::open(path)?;
    c.execute_batch(SCHEMA)?;
    Ok(c)
}

pub fn load_settings(c: &Connection) -> Settings {
    c.query_row("SELECT value FROM settings WHERE key='settings'", [], |r| r.get::<_, String>(0))
        .optional().ok().flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_settings(c: &Connection, s: &Settings) -> rusqlite::Result<()> {
    c.execute("INSERT INTO settings(key,value) VALUES('settings',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              params![serde_json::to_string(s).unwrap()])?;
    Ok(())
}

pub fn day(t: i64) -> i64 { t / 86_400 }

pub fn bump_stat(c: &Connection, t: i64, code: &str) {
    let _ = c.execute("INSERT INTO stats(day,code,n) VALUES(?1,?2,1) ON CONFLICT(day,code) DO UPDATE SET n=n+1",
                      params![day(t), code]);
}

pub fn audit(c: &Connection, t: i64, action: &str, post_id: Option<i64>, detail: &str) {
    let _ = c.execute("INSERT INTO audit(at,action,post_id,detail) VALUES(?1,?2,?3,?4)", params![t, action, post_id, detail]);
}

/// (content_hash, simhash) of posts since `since`, without the post being checked (it is
/// already stored while it waits).
pub fn recent_fingerprints_except(c: &Connection, since: i64, except: i64) -> Vec<(Vec<u8>, u64)> {
    let mut st = c.prepare_cached("SELECT content_hash, simhash FROM posts WHERE created_at > ?1 AND id != ?2").unwrap();
    st.query_map([since, except], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? as u64)))
        .unwrap().filter_map(Result::ok).collect()
}

/// Posts stored but not yet through the automatic checks (flag "screening").
pub fn screening(c: &Connection) -> Vec<i64> {
    let mut st = c.prepare("SELECT id FROM posts WHERE status='held' AND flags LIKE '%\"screening\"%' ORDER BY id").unwrap();
    st.query_map([], |r| r.get(0)).unwrap().filter_map(Result::ok).collect()
}

/// (text, created_at) of a post that still waits for the automatic checks.
pub fn screening_post(c: &Connection, id: i64) -> Option<(String, i64)> {
    c.query_row("SELECT text, created_at FROM posts WHERE id=?1 AND status='held' AND flags LIKE '%\"screening\"%'",
                [id], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten()
}

pub fn insert_receipt(c: &Connection, id: &[u8; 32], post_id: Option<i64>, reveal_at: i64, created: i64) -> rusqlite::Result<()> {
    c.execute("INSERT INTO receipts(id,post_id,reveal_at,created_at) VALUES(?1,?2,?3,?4)",
              params![&id[..], post_id, reveal_at, created])?;
    Ok(())
}

/// What a receipt shows: nothing but "審核中" before reveal_at; then the outcome.
#[derive(Debug, PartialEq, Eq)]
pub enum Shown { Review, Live(i64), Rejected, Removed }

pub fn receipt_state(c: &Connection, id: &[u8; 32], now: i64) -> Option<Shown> {
    type Row = (i64, Option<i64>, Option<String>, Option<i64>, Option<String>, Option<String>, Option<i64>);
    let row: Row = c.query_row(
        "SELECT r.reveal_at, p.id, p.status, p.publish_at, p.flags, p.prev_status, p.removed_at
         FROM receipts r LEFT JOIN posts p ON p.id = r.post_id WHERE r.id = ?1",
        [&id[..]], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
        .optional().ok().flatten()?;
    let (reveal, pid, status, publish_at, flags, prev, removed_at) = row;
    let revealed = now >= reveal;
    Some(match (pid, status.as_deref()) {
        (Some(id), Some("pending" | "approved")) => if now >= publish_at.unwrap_or(i64::MAX) { Shown::Live(id) } else { Shown::Review },
        // held by the checks and not approved by the reveal: rejected (nobody has to click). A
        // post the checks haven't finished with yet stays in review until they do.
        (Some(_), Some("held")) => if revealed && !flags.unwrap_or_default().contains("\"screening\"") { Shown::Rejected } else { Shown::Review },
        (Some(_), Some("removed")) => {
            let was_live = matches!(prev.as_deref(), Some("pending" | "approved")) && removed_at >= publish_at;
            if was_live { Shown::Removed } else if revealed { Shown::Rejected } else { Shown::Review }
        }
        _ => if revealed { Shown::Rejected } else { Shown::Review },
    })
}

pub fn queue_size(c: &Connection, now: i64) -> i64 {
    c.query_row("SELECT count(*) FROM posts WHERE status='held' OR (status IN ('pending') AND publish_at > ?1)",
                [now], |r| r.get(0)).unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
pub fn insert_post(c: &Connection, text: &str, created: i64, publish_at: i64, status: &str, flags: &[String],
                   guard: Option<&str>, hash: &[u8], simhash: u64) -> rusqlite::Result<i64> {
    c.execute("INSERT INTO posts(text,created_at,publish_at,status,flags,guard,content_hash,simhash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
              params![text, created, publish_at, status, serde_json::to_string(flags).unwrap(), guard, hash, simhash as i64])?;
    Ok(c.last_insert_rowid())
}

/// Live posts: auto-queued posts whose delay elapsed, or moderator-approved posts.
pub fn feed(c: &Connection, now: i64, cursor: Option<(i64, i64)>, limit: i64) -> Vec<PublicPost> {
    let (cp, ci) = cursor.unwrap_or((i64::MAX, i64::MAX));
    let mut st = c.prepare_cached(
        "SELECT id, text, publish_at FROM posts
         WHERE status IN ('pending','approved') AND publish_at <= ?1 AND (publish_at, id) < (?2, ?3)
         ORDER BY publish_at DESC, id DESC LIMIT ?4").unwrap();
    st.query_map(params![now, cp, ci, limit], |r| Ok(PublicPost { id: r.get(0)?, text: r.get(1)?, at: r.get(2)? }))
        .unwrap().filter_map(Result::ok).collect()
}

pub fn is_live(c: &Connection, id: i64, now: i64) -> bool {
    c.query_row("SELECT 1 FROM posts WHERE id=?1 AND status IN ('pending','approved') AND publish_at <= ?2",
                params![id, now], |_| Ok(())).optional().ok().flatten().is_some()
}

fn admin_row(r: &rusqlite::Row) -> rusqlite::Result<AdminPost> {
    Ok(AdminPost {
        id: r.get(0)?, text: r.get(1)?, created_at: r.get(2)?, publish_at: r.get(3)?, status: r.get(4)?,
        flags: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or(serde_json::Value::Null),
        guard: r.get(6)?, reports: r.get(7)?, removed_at: r.get(8)?, removed_reason: r.get(9)?,
    })
}

const ADMIN_COLS: &str = "id,text,created_at,publish_at,status,flags,guard,reports,removed_at,removed_reason";

pub fn admin_list(c: &Connection, view: &str, now: i64, limit: i64, offset: i64) -> Vec<AdminPost> {
    let (where_, order) = match view {
        // held first (need a decision), then by soonest to go live
        "queue" => ("status='held' OR (status='pending' AND publish_at > ?1)",
                    "CASE status WHEN 'held' THEN 0 ELSE 1 END, publish_at ASC"),
        "live" => ("status IN ('pending','approved') AND publish_at <= ?1", "publish_at DESC, id DESC"),
        "removed" => ("status='removed' AND ?1 = ?1", "removed_at DESC"),
        "reported" => ("reports > 0 AND status != 'removed' AND ?1 = ?1", "reports DESC, id DESC"),
        _ => return vec![],
    };
    let sql = format!("SELECT {ADMIN_COLS} FROM posts WHERE {where_} ORDER BY {order} LIMIT ?2 OFFSET ?3");
    let mut st = c.prepare(&sql).unwrap();
    st.query_map(params![now, limit, offset], admin_row).unwrap().filter_map(Result::ok).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c
    }

    /// One post with its receipt; returns the receipt id.
    fn post(c: &Connection, n: u8, status: &str, flags: &[&str], reveal: i64) -> [u8; 32] {
        let flags: Vec<String> = flags.iter().map(|f| f.to_string()).collect();
        let id = insert_post(c, &format!("post {n}"), 1000, reveal, status, &flags, None, &[n; 32], n as u64).unwrap();
        let rid = [n; 32];
        insert_receipt(c, &rid, Some(id), reveal, 1000).unwrap();
        rid
    }

    #[test]
    fn receipts_show_nothing_before_the_reveal_and_need_no_clicks_after() {
        let c = db();
        let reveal = 90_000;
        let clean = post(&c, 1, "pending", &[], reveal);
        let held = post(&c, 2, "held", &["rule4_insult"], reveal);
        let blocked = post(&c, 3, "held", &["pii_number", "auto_blocked"], reveal);
        let screening = post(&c, 4, "held", &["screening"], reveal);
        let gone = post(&c, 5, "held", &[], reveal);
        c.execute("DELETE FROM posts WHERE text='post 5'", []).unwrap();
        let never = [6u8; 32];
        insert_receipt(&c, &never, None, reveal, 1000).unwrap();
        for r in [clean, held, blocked, screening, gone, never] {
            assert_eq!(receipt_state(&c, &r, reveal - 1), Some(Shown::Review));
        }
        let id = |n: &str| c.query_row("SELECT id FROM posts WHERE text=?1", [n], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(receipt_state(&c, &clean, reveal), Some(Shown::Live(id("post 1"))));
        assert_eq!(receipt_state(&c, &held, reveal), Some(Shown::Rejected));
        assert_eq!(receipt_state(&c, &blocked, reveal), Some(Shown::Rejected));
        assert_eq!(receipt_state(&c, &screening, reveal), Some(Shown::Review));
        assert_eq!(receipt_state(&c, &gone, reveal), Some(Shown::Rejected));
        assert_eq!(receipt_state(&c, &never, reveal), Some(Shown::Rejected));
        assert_eq!(receipt_state(&c, &[9; 32], reveal), None);
        // a moderator rescues a held post after the reveal: it goes live at once
        c.execute("UPDATE posts SET status='approved', publish_at=MIN(publish_at, ?2) WHERE id=?1", [id("post 2"), reveal + 50]).unwrap();
        assert_eq!(receipt_state(&c, &held, reveal + 60), Some(Shown::Live(id("post 2"))));
        // removed before it went live reads as rejected; taken down after, as removed
        c.execute("UPDATE posts SET prev_status=status, status='removed', removed_at=?2 WHERE id=?1", [id("post 1"), reveal + 100]).unwrap();
        assert_eq!(receipt_state(&c, &clean, reveal + 200), Some(Shown::Removed));
    }
}
