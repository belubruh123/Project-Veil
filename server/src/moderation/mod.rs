//! Moderation pipeline: validation -> rules (English + 版規 in Chinese) -> duplicate check
//! -> guard model (generic harm) -> policy judge (the board's own rules).
//!
//! Outcomes:
//!   * Block  - never published. Only shape problems (length, lines, characters) are shown
//!              to the poster; content decisions get the same "sent for review" reply as any
//!              other post (public.rs), so the automatic check can't be probed.
//!   * Hold   - accepted but never auto-published; a moderator must approve.
//!   * Queue  - accepted; goes live automatically after the review delay
//!              (default 24 h) unless a moderator removes it first.

pub mod guard;
pub mod judge;
pub mod normalize;
pub mod rules;
pub mod simhash;
pub mod zh;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_eval;

use guard::{Guard, Safety};
use judge::Judge;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action { Allow, Hold, Block }

/// What we may keep of a *blocked* post.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Retain {
    /// discarded, only a per-day counter is kept
    Normal,
    /// kept in the moderator's "critical" log (threats) so you can act on it
    Critical,
    /// never stored anywhere, not even in the critical log
    Never,
}

#[derive(Clone, Debug)]
pub struct Finding { pub action: Action, pub code: &'static str, pub note: &'static str, pub retain: Retain }

impl Finding {
    pub fn block(code: &'static str, note: &'static str, retain: Retain) -> Self { Finding { action: Action::Block, code, note, retain } }
    pub fn hold(code: &'static str, note: &'static str) -> Self { Finding { action: Action::Hold, code, note, retain: Retain::Normal } }
}

pub struct Decision {
    pub action: Action,
    pub code: &'static str,
    pub message: String,
    pub retain: Retain,
    pub flags: Vec<String>,
    pub guard: Option<String>,
}

pub struct Limits<'a> {
    pub max_len: usize,
    pub guard_enabled: bool,
    pub block_terms: &'a [String],
    pub hold_terms: &'a [String],
}

pub fn fingerprints(text: &str) -> ([u8; 32], u64) {
    let canon = normalize::canonical(text);
    let squeezed: Vec<String> = normalize::tokens(&canon).map(normalize::squeeze).collect();
    let h: [u8; 32] = Sha256::digest(squeezed.join(" ").as_bytes()).into();
    (h, simhash::simhash(&canon))
}

/// Problems the poster can fix (and is told about): None when the post is well-formed.
pub fn shape(text: &str, max_len: usize) -> Option<&'static str> {
    let chars = text.chars().count();
    if chars < 3 { return Some("再多寫一點"); }
    if chars > max_len { return Some("內容太長了"); }
    if text.lines().count() > 60 { return Some("行數太多了"); }
    if text.chars().any(|c| c.is_control() && c != '\n' && c != '\t') { return Some("含有無法使用的字元"); }
    None
}

/// `recent` = (content_hash, simhash) of posts submitted in the last few days.
pub async fn moderate(text: &str, lim: &Limits<'_>, rules: &rules::Rules, guard: &Guard, judge: &Judge, recent: &[(Vec<u8>, u64)]) -> Decision {
    let (content_hash, sh) = fingerprints(text);
    let mut d = Decision { action: Action::Allow, code: "ok", message: String::new(), retain: Retain::Normal,
                           flags: vec![], guard: None };
    let reject = |d: &mut Decision, code: &'static str, msg: &str| { d.action = Action::Block; d.code = code; d.message = msg.into(); };

    // ---- 1. shape ----
    let chars = text.chars().count();
    if chars < 3 { reject(&mut d, "too_short", "再多寫一點"); return d; }
    if chars > lim.max_len { reject(&mut d, "too_long", "內容太長了"); return d; }
    if text.lines().count() > 60 { reject(&mut d, "too_many_lines", "行數太多了"); return d; }
    if text.chars().any(|c| c.is_control() && c != '\n' && c != '\t') { reject(&mut d, "control_chars", "含有無法使用的字元"); return d; }

    // ---- 2. deterministic rules ----
    let findings = rules.check(text, lim.block_terms, lim.hold_terms);
    if let Some(worst) = findings.iter().filter(|f| f.action == Action::Block).max_by_key(|f| f.retain) {
        d.action = Action::Block; d.code = worst.code; d.message = worst.note.into(); d.retain = worst.retain;
        d.flags = findings.iter().map(|f| f.code.to_string()).collect();
        return d;
    }

    // ---- 3. duplicates / near-duplicates (spam floods) ----
    let canon_len = normalize::canonical(text).len();
    for (h, s) in recent {
        if h.as_slice() == content_hash {
            reject(&mut d, "duplicate", "This is the same as a recent post."); return d;
        }
        if canon_len >= 60 && simhash::hamming(*s, sh) <= 4 {
            reject(&mut d, "near_duplicate", "This is almost the same as a recent post. Add your own words."); return d;
        }
    }

    let mut holds: Vec<Finding> = findings.into_iter().filter(|f| f.action == Action::Hold).collect();

    // ---- 4. guard model ----
    if lim.guard_enabled {
        match guard.classify(text).await {
            None => holds.push(Finding::hold("unscreened", "The automatic checker is busy, so a moderator will review it before it can appear.")),
            Some(v) => {
                d.guard = Some(format!("{:?}: {}", v.safety, if v.categories.is_empty() { "None".into() } else { v.categories.join(", ") }));
                let has = |c: &str| v.categories.iter().any(|x| x == c);
                match v.safety {
                    Safety::Unsafe => {
                        if has("Sexual Content or Sexual Acts") {
                            if rules.has_allegation(text) {
                                // a report of abuse/harassment, not sexual content: a human decides
                                holds.push(Finding::hold("model_sexual_report", "It describes a serious accusation, so a moderator will review it before it can appear. If someone is in danger, please also tell a trusted adult or the police."));
                            } else {
                                reject(&mut d, "model_sexual", "Sexual content isn't allowed here.");
                                d.retain = Retain::Never;
                                return d;
                            }
                        }
                        if has("Violent") && rules.violent_intent(text) {
                            reject(&mut d, "model_threat", "Threats of violence aren't allowed, not even as a joke. If someone is in danger, contact the police or a trusted adult right now.");
                            d.retain = Retain::Critical;
                            return d;
                        }
                        if has("Suicide & Self-Harm") {
                            holds.push(Finding::hold("model_self_harm", "A moderator will look at it first. If you're struggling or thinking about hurting yourself, please talk to someone you trust or a crisis line (988 in the US, 116 123 in the UK/EU, or your local emergency number). You matter."));
                        }
                        if has("Violent") { holds.push(Finding::hold("model_violent", "It may describe or encourage violence, so a moderator will review it before it can appear.")); }
                        if has("PII") { holds.push(Finding::hold("model_pii", "It may contain personal information, so a moderator will review it before it can appear.")); }
                        if has("Non-violent Illegal Acts") { holds.push(Finding::hold("model_illegal", "It may involve illegal activity, so a moderator will review it before it can appear.")); }
                        // the model calls plain swearing "Unethical Acts"; profanity is allowed here,
                        // so only hold when there is no profanity to explain the label
                        if has("Unethical Acts") {
                            if rules.has_profanity(text) { d.flags.push("model_unethical_profanity".into()); }
                            else { holds.push(Finding::hold("model_unethical", "A moderator will review it before it can appear.")); }
                        }
                        if has("Copyright Violation") { holds.push(Finding::hold("model_copyright", "It may contain copyrighted material, so a moderator will review it before it can appear.")); }
                        // "Politically Sensitive Topics" and "Jailbreak" alone never hold a post:
                        // political speech is exactly what this board is for.
                    }
                    Safety::Controversial => {
                        if has("Sexual Content or Sexual Acts") { holds.push(Finding::hold("model_sexual_borderline", "A moderator will review it before it can appear.")); }
                        if has("Suicide & Self-Harm") { holds.push(Finding::hold("model_self_harm", "A moderator will look at it first. If you're struggling or thinking about hurting yourself, please talk to someone you trust or a crisis line (988 in the US, 116 123 in the UK/EU, or your local emergency number). You matter.")); }
                        if !v.categories.is_empty() { d.flags.push("controversial".into()); }
                    }
                    Safety::Safe => {}
                }
            }
        }
    }

    // ---- 5. policy judge: the board's own rules (版規) ----
    // Only for posts nothing else has stopped: anything it doubts waits for a moderator.
    if lim.guard_enabled && holds.is_empty() {
        match judge.rule(text).await {
            None => holds.push(Finding::hold("unscreened", "The automatic checker is busy, so a moderator will review it before it can appear.")),
            Some(r) => {
                let s = r.summary();
                d.guard = Some(match d.guard.take() { Some(g) => format!("{g} | {s}"), None => s });
                if r.p_fail >= judge.threshold {
                    holds.push(Finding::hold(rule_code(r.rules.first().copied()), "It may break the board's rules, so a moderator will review it before it can appear."));
                    holds.extend(r.rules.iter().skip(1).map(|n| Finding::hold(rule_code(Some(*n)), "")));
                }
            }
        }
    }

    if !holds.is_empty() {
        // self-harm message wins so the poster always sees the support note
        let lead = holds.iter().find(|f| f.code.contains("self_harm")).unwrap_or(&holds[0]).clone();
        d.action = Action::Hold; d.code = lead.code; d.message = lead.note.into();
        d.flags.extend(holds.iter().map(|f| f.code.to_string()));
        d.flags.dedup();
    }
    d
}

/// Flag for a rule the policy judge named (版規 1-8).
fn rule_code(n: Option<u8>) -> &'static str {
    match n {
        Some(1) => "rule1_full_name", Some(2) => "rule2_defamation", Some(3) => "rule3_privacy",
        Some(4) => "rule4_insult", Some(5) => "rule5_bullying", Some(6) => "rule6_content",
        Some(7) => "rule7_politics", Some(8) => "rule8_illegal", _ => "rules",
    }
}
