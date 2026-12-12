//! Text canonicalisation used before rule matching.
//!
//! People dodge word filters with look-alike letters (Cyrillic "а"), zero-width
//! characters, accents, leetspeak ("k1ll"), stretched letters ("fuuuck") and
//! spacing ("k i l l"). We fold all of that into a plain lowercase ASCII-ish
//! form *for matching only*; the stored post is always the original text.

use unicode_normalization::UnicodeNormalization;

/// Characters that render as nothing (or almost nothing) and are used to split words.
fn is_invisible(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 |
        0x180B..=0x180F | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F |
        0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xE0000..=0xE0FFF)
}

/// Combining marks (accents) left over after NFKD decomposition.
fn is_mark(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
}

/// Common Cyrillic / Greek / IPA homoglyphs of Latin letters.
fn confusable(c: char) -> char {
    match c {
        'а' | 'α' | 'ɑ' => 'a', 'в' | 'β' => 'b', 'с' | 'ϲ' => 'c', 'ԁ' => 'd',
        'е' | 'ё' | 'ε' | 'є' => 'e', 'ɡ' => 'g', 'һ' | 'н' => 'h',
        'і' | 'ї' | 'ι' | 'ı' | 'ɪ' => 'i', 'ј' => 'j', 'к' | 'κ' => 'k',
        'ℓ' | 'ӏ' => 'l', 'м' => 'm', 'п' | 'η' => 'n', 'о' | 'ο' | 'σ' => 'o',
        'р' | 'ρ' => 'p', 'ԛ' => 'q', 'г' => 'r', 'ѕ' => 's', 'т' | 'τ' => 't',
        'υ' | 'ս' => 'u', 'ν' | 'ѵ' => 'v', 'ԝ' | 'ω' => 'w', 'х' | 'χ' => 'x',
        'у' | 'γ' => 'y', 'ᴢ' => 'z',
        _ => c,
    }
}

/// Leetspeak substitutions, applied only inside tokens that also contain letters,
/// so that real numbers ("2024", "10th") survive.
fn leet(c: char) -> Option<char> {
    Some(match c {
        '0' => 'o', '1' | '!' | '|' => 'i', '3' => 'e', '4' | '@' => 'a',
        '5' | '$' => 's', '7' | '+' => 't', '8' => 'b', '9' => 'g',
        _ => return None,
    })
}

/// Step 1: NFKD, drop invisibles + accents, fold homoglyphs, lowercase.
pub fn fold(text: &str) -> String {
    text.nfkd()
        .filter(|c| !is_invisible(*c) && !is_mark(*c))
        .map(confusable)
        .flat_map(char::to_lowercase)
        .collect()
}

/// A canonical form for pattern matching: folded, leet-decoded, punctuation
/// turned into single spaces, letter runs capped at two ("fuuuck" -> "fuuck").
pub fn canonical(text: &str) -> String { canonical_capped(text, 2) }

/// Same as [`canonical`] but keeps letter runs intact (for the lexicon, which
/// compares run lengths itself).
pub fn canonical_full(text: &str) -> String { canonical_capped(text, usize::MAX) }

fn canonical_capped(text: &str, cap: usize) -> String {
    let folded = fold(text);
    // split into raw tokens on whitespace first so leet decoding is per token
    let mut out = String::with_capacity(folded.len());
    for raw in folded.split_whitespace() {
        let has_alpha = raw.chars().any(|c| c.is_alphabetic());
        let mut prev: Option<char> = None;
        let mut run = 0;
        let mut pushed_any = false;
        for c in raw.chars() {
            let c = if has_alpha { leet(c).unwrap_or(c) } else { c };
            let c = if c.is_alphanumeric() || c == '\'' { c } else { ' ' };
            if c == '\'' { continue; } // "i'll" -> "ill", "i'm" -> "im"
            if Some(c) == prev { run += 1; } else { run = 1; prev = Some(c); }
            if run > cap && c != ' ' { continue; }
            if c == ' ' && (out.ends_with(' ') || out.is_empty()) { continue; }
            out.push(c);
            pushed_any = true;
        }
        if pushed_any && !out.ends_with(' ') { out.push(' '); }
    }
    let trimmed = out.trim_end().to_string();
    join_spaced_letters(&trimmed)
}

/// "k i l l them" -> "kill them": merge runs of >=3 single-letter tokens.
fn join_spaced_letters(s: &str) -> String {
    let toks: Vec<&str> = s.split(' ').collect();
    let mut out: Vec<String> = Vec::with_capacity(toks.len());
    let mut i = 0;
    while i < toks.len() {
        let mut j = i;
        while j < toks.len() && toks[j].chars().count() == 1 && toks[j].chars().all(|c| c.is_alphabetic()) {
            j += 1;
        }
        if j - i >= 3 {
            out.push(toks[i..j].concat());
            i = j;
        } else {
            out.push(toks[i].to_string());
            i += 1;
        }
    }
    out.join(" ")
}

/// Collapse every run of a repeated character to one: "kill" -> "kil".
/// Lexicon terms are stored in this squeezed form so stretching never helps.
pub fn squeeze(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut prev = None;
    for c in token.chars() {
        if Some(c) != prev { out.push(c); }
        prev = Some(c);
    }
    out
}

/// Split a token into its squeezed letters and the length of each run:
/// "coon" -> ("con", [1, 2, 1]).
pub fn runs(token: &str) -> (String, Vec<u8>) {
    let mut sq = String::with_capacity(token.len());
    let mut r: Vec<u8> = Vec::with_capacity(token.len());
    let mut prev = None;
    for c in token.chars() {
        if Some(c) == prev { if let Some(l) = r.last_mut() { *l = l.saturating_add(1); } }
        else { sq.push(c); r.push(1); prev = Some(c); }
    }
    (sq, r)
}

pub fn tokens(canonical: &str) -> impl Iterator<Item = &str> {
    canonical.split(' ').filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_homoglyphs_and_invisibles() {
        // Cyrillic а/о + zero width space + accent
        assert_eq!(canonical("Hеllо\u{200B} wórld"), "hello world");
    }

    #[test]
    fn leet_only_inside_words() {
        assert_eq!(canonical("k1ll in 2024"), "kill in 2024");
        assert_eq!(canonical("$h00t"), "shoot");
    }

    #[test]
    fn caps_runs_and_joins_spaced_letters() {
        assert_eq!(canonical("fuuuuuck"), "fuuck");
        assert_eq!(canonical("k i l l them"), "kill them");
        assert_eq!(canonical("I'll go"), "ill go");
        assert_eq!(squeeze("kill"), "kil");
        assert_eq!(runs("coon"), ("con".to_string(), vec![1, 2, 1]));
        assert_eq!(canonical_full("xxxx"), "xxxx");
    }
}
