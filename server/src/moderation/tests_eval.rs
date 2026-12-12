//! Measures the whole pipeline on assets/eval_zh.tsv with the real models running:
//!
//!   EVAL_OUT=run/eval.jsonl cargo test --release eval_zh -- --ignored --nocapture
//!   python3 tools/modeval.py run/eval.jsonl
//!
//! For every post it records what the rules layer and the guard model decided on their own
//! (`pre`: stopped before the judge) and the judge's P(FAIL), so the judge threshold can be
//! chosen afterwards without running the models again.

use super::*;
use std::io::Write;

#[tokio::test(flavor = "current_thread")]
#[ignore]
async fn eval_zh() {
    let r = rules::Rules::new(include_str!("../../assets/lexicon.tsv"));
    let g = guard::Guard::new(std::env::var("VEIL_GUARD").unwrap_or("127.0.0.1:8712".into()));
    let offline = judge::Judge::new("127.0.0.1:1".into(), 0.5);
    let j = judge::Judge::new(std::env::var("VEIL_JUDGE").unwrap_or("127.0.0.1:8713".into()), 0.5);
    assert!(g.health().await && j.health().await, "start both llama-servers first");
    let lim = Limits { max_len: 2000, guard_enabled: true, block_terms: &[], hold_terms: &[] };
    let path = std::env::var("EVAL_OUT").unwrap_or("/dev/stdout".into());
    let mut out = std::fs::File::create(&path).unwrap();
    let corpus = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/eval_zh.tsv")).unwrap();
    for line in corpus.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let mut it = line.splitn(3, '\t');
        let (expect, rules_, text) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
        let t0 = std::time::Instant::now();
        // with the judge unreachable, "unscreened" means rules and guard let the post through
        let d = moderate(text, &lim, &r, &g, &offline, &[]).await;
        let t_pre = t0.elapsed().as_millis();
        let t1 = std::time::Instant::now();
        let v = j.rule(text).await;
        let t_judge = t1.elapsed().as_millis();
        let row = serde_json::json!({
            "expect": expect, "rules": rules_, "text": text,
            "pre": d.code != "unscreened", "pre_action": format!("{:?}", d.action), "pre_code": d.code,
            "flags": d.flags, "guard": d.guard,
            "p_fail": v.as_ref().map(|x| x.p_fail), "judge_rules": v.as_ref().map(|x| x.rules.clone()),
            "ms_pre": t_pre, "ms_judge": t_judge,
        });
        writeln!(out, "{row}").unwrap();
    }
}

/// The word rules alone on the same set, in milliseconds: run after changing a word list to see
/// what it now holds among the allowed posts (false holds) and what it catches without models.
///   cargo test --release rules_only -- --ignored --nocapture
#[test]
#[ignore]
fn rules_only() {
    let r = rules::Rules::new(include_str!("../../assets/lexicon.tsv"));
    let corpus = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/eval_zh.tsv")).unwrap();
    let (mut caught, mut fails, mut false_holds, mut passes) = (0, 0, 0, 0);
    for line in corpus.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let mut it = line.splitn(3, '\t');
        let (expect, _, text) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
        let f: Vec<_> = r.check(text, &[], &[]).into_iter().filter(|f| f.action != Action::Allow).map(|f| f.code).collect();
        if !f.is_empty() { println!("RULES\t{text}"); }
        if expect == "fail" { fails += 1; if !f.is_empty() { caught += 1; } }
        else { passes += 1; if !f.is_empty() { false_holds += 1; println!("false hold {f:?}  {text}"); } }
    }
    println!("rules alone: caught {caught}/{fails} rule-breaking posts, held {false_holds}/{passes} allowed posts");
}

/// Posts that are not in the labelled set (so not tuned on), for a look at how the word rules
/// treat new wording.
#[test]
#[ignore]
fn rules_fresh() {
    let r = rules::Rules::new(include_str!("../../assets/lexicon.tsv"));
    for text in [
        "林俊傑的演唱會票好難搶 有夠無聊",
        "王小美上課一直講話很吵 煩死",
        "陳柏宇的歌超難聽",
        "張老師今天穿得好好看",
        "黃同學借我筆記 好感謝",
        "李主任說的新規定真的很沒用",
        "周會好無聊 一直在念稿",
        "期中考數學很難 題目出得很差",
        "我覺得蔡依林過氣了",
        "吳小明 你很爛",
        "古文明的單元好無聊",
        "很高興認識大家 但是作業好煩",
        "連家人都覺得學校的規定很扯",
        "溫柔婉約的國文課本 讀到快睡著 好煩",
        "黃金週又要考試 爛透了",
        "林森路那間早餐店漲價了 好扯",
        "高雄來的轉學生說我們學校好無聊",
        "最近真的撐不下去了 好累",
        "有時候覺得自己是多餘的",
        "這次段考考爛 想消失一天",
        "放學別走 我們談談",
        "週末要去汽車旅館過夜",
        "熱舞社歡迎加入 週三放學社辦見",
        "我們班的line群每天都好吵",
        "歡迎加入我們的dc伺服器 一起打遊戲",
        "福利社今天有好康 麵包買一送一",
        "單挑啦 誰怕誰",
        "畢旅好想去頂樓看夜景",
    ] {
        let f: Vec<_> = r.check(text, &[], &[]).into_iter().filter(|f| f.action != Action::Allow).map(|f| f.code).collect();
        println!("{:<28} {f:?}", text);
    }
}
