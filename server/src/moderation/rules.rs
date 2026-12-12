//! Deterministic first-pass rules. Cheap (microseconds), explainable, and run
//! before the guard model. Philosophy: block only what is clearly illegal or
//! clearly harmful; anything that *might* be fine but needs context is HELD for
//! a human instead of rejected, so legitimate complaints are never silenced by a
//! regex. Profanity and harsh criticism of institutions are always allowed.

use super::normalize::{canonical, canonical_full, runs, tokens};
use super::zh::Zh;
use super::{Finding, Retain};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cat { Slur, Sexual }

/// 64-bit fingerprint of a squeezed lexicon term (first 8 bytes of SHA-256).
/// The built-in lexicon ships only these fingerprints, so the source tree does
/// not contain a readable list of slurs.
pub fn term_hash(term: &str) -> u64 {
    let d = Sha256::digest(term.as_bytes());
    u64::from_be_bytes(d[..8].try_into().unwrap())
}

/// A phrase as (squeezed letters, run length of every letter).
pub type Shape = (String, Vec<u8>);

pub fn phrase_shape(p: &str) -> Vec<Shape> { tokens(&canonical_full(p)).map(runs).collect() }

/// True when `window` spells `term` with every letter repeated at least as
/// often as in the term: "cooon" matches "coon", but "con" does not.
fn covers(window_runs: &[u8], term_runs: &[u8]) -> bool {
    window_runs.len() == term_runs.len() && window_runs.iter().zip(term_runs).all(|(w, t)| w >= t)
}

fn window_shape(w: &[Shape]) -> (String, Vec<u8>) {
    let sq = w.iter().map(|t| t.0.as_str()).collect::<Vec<_>>().join(" ");
    let rr = w.iter().flat_map(|t| t.1.iter().copied()).collect();
    (sq, rr)
}

struct LexEntry { cat: Cat, runs: Vec<u8> }

pub struct Rules {
    lexicon: HashMap<u64, Vec<LexEntry>>,
    url: Regex, email: Regex, digits: Regex, address: Regex, handle: Regex,
    social: Regex, ip: Regex, title_name: Regex, full_name: Regex,
    threat_a: Regex, threat_b: Regex, threat_c: Regex, threat_die: Regex,
    threat_soft: Regex, violence_mention: Regex, wish_harm: Regex, tell_selfharm: Regex,
    hate_a: Regex, hate_b: Regex, dehumanize: Regex, selfharm: Regex, minor: Regex,
    profanity: Regex, violent_intent: Regex, weapon: Regex,
    sale_offer: Regex, sale_item: Regex, sale_contact: Regex, identity_ctx: Regex,
    /// the board's own rules in Chinese (版規)
    zh: Zh,
}

const NAME_STOP: &[&str] = &[
    "The","This","That","These","Those","My","Our","Your","Their","His","Her","Its","A","An",
    "And","But","Or","So","If","When","Why","How","What","Who","Where","Every","Each","All",
    "Some","Any","No","Not","Last","Next","Today","Yesterday","Tomorrow","Monday","Tuesday",
    "Wednesday","Thursday","Friday","Saturday","Sunday","January","February","March","April",
    "May","June","July","August","September","October","November","December","Happy","Dear",
    "Hey","Hi","Hello","Please","Thank","Thanks","Oh","Well","Also","Just","Like","I","We",
    "You","They","He","She","It","Student","Students","School","High","Middle","Main","North",
    "South","East","West","New","Old","Big","Little","United","Spring","Fall","Winter","Summer",
    "Student Council","Honestly","Seriously","Literally","Why","Can","Does","Do","Did","Is",
    "Are","Was","Were","Will","Would","Should","Could","Stop","Fix","Give","Let","Make","Bring",
    "English","Math","Science","History","Physical","Art","Music","Chemistry","Biology","Physics",
];

const ALLEGATION_STEMS: &[&str] = &[
    "rape", "rapist", "molest", "groom", "pedo", "paedo", "predator", "abuse", "abusi",
    "assault", "harass", "touched", "touching", "grope", "affair", "slept with", "sleeping with",
    "stole", "steal", "theft", "embezzl", "fraud", "brib", "drunk", "drugs", "dealer", "arrest",
    "criminal", "prison", "jail", "racist", "sexist", "homophob", "transphob", "nazi", "cheat",
];

const INSULTS: &[&str] = &[
    "idiot", "stupid", "dumb", "moron", "ugly", "fat", "loser", "pathetic", "worthless",
    "disgusting", "creep", "creepy", "freak", "pig", "bitch", "whore", "slut", "hoe", "cunt",
    "dick", "dickhead", "asshole", "bastard", "prick", "twat", "wanker", "scum", "trash",
    "garbage", "clown", "skank",
];

impl Rules {
    pub fn new(lexicon_tsv: &str) -> Self {
        let mut lexicon: HashMap<u64, Vec<LexEntry>> = HashMap::new();
        for line in lexicon_tsv.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let mut it = line.split('\t');
            let (Some(cat), Some(hex), Some(rr)) = (it.next(), it.next(), it.next()) else { continue };
            let Ok(h) = u64::from_str_radix(hex, 16) else { continue };
            let cat = match cat { "slur" => Cat::Slur, "sexual" => Cat::Sexual, _ => continue };
            let runs: Vec<u8> = rr.split('.').filter_map(|x| x.parse().ok()).collect();
            lexicon.entry(h).or_default().push(LexEntry { cat, runs });
        }
        let r = |p: &str| Regex::new(p).expect("bad built-in regex");
        let groups = r"(?:jews|jewish people|muslims|christians|blacks|black people|whites|white people|asians|mexicans|latinos|hispanics|immigrants|refugees|arabs|hindus|sikhs|gays|gay people|lesbians|homosexuals|trans people|transgenders?|queers|women|men|girls|boys|indians|chinese|africans|catholics|atheists|disabled people|autistic people)";
        Rules {
            lexicon,
            url: r(r"(?i)\b(?:https?://|www\.)\S+|\b[a-z0-9][a-z0-9-]{1,62}\.(?:com|net|org|edu|gov|io|gg|xyz|onion|ly|me|co|info|ru|tk|app|dev|link|site|top|biz|us|uk|ca|au|de|fr|in|cn|tv|cc|to|su|ws|club|online|store|shop)\b(?:/\S*)?"),
            email: r(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b"),
            digits: r(r"\+?[0-9](?:[ ().\-/]?[0-9]){8,}"),
            address: r(r"\b[0-9]{1,5}\s+(?:[A-Z][a-z]+\s+){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr|Boulevard|Blvd|Court|Ct|Way|Place|Pl|Terrace|Circle|Cir|Crescent|Close|Parkway|Pkwy|Highway|Hwy)\b"),
            handle: r(r"(?:^|[\s(\[,])@[A-Za-z0-9_.]{2,30}"),
            social: r(r"(?i)\b(?:ig|insta|instagram|snap|snapchat|tiktok|discord|telegram|whatsapp|kik)\s*[:\-]\s*@?[a-z0-9_.]{3,30}"),
            ip: r(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"),
            title_name: r(r"\b(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof|Professor|Coach|Principal|Dean|Madam|Sir|Teacher)\.?\s+[A-Z][a-zA-Z'\-]+"),
            full_name: r(r"\b([A-Z][a-z]{1,15})\s+([A-Z][a-z]{1,20})\b"),
            // --- threats (canonical text: lowercase, apostrophes dropped, single spaces) ---
            threat_a: r(r"\b(?:i|we|ill|im|imma|ima|well|were|ive|someone|somebody)\b(?: \S+){0,4}? (?:kill|murder|shoot|stab|bomb|strangle|behead|slaughter|massacre|rape|poison|lynch)\b(?: \S+){0,3}? (?:you|u|him|her|them|everyone|everybody|all|yall|people|kids|students|teachers?|principal|staff|class|school|campus|mr|mrs|ms|miss|dr|coach)\b"),
            threat_b: r(r"\b(?:shoot|shooting) up (?:the |this |our |my |a )?(?:school|class|classroom|campus|cafeteria|gym|building|assembly)\b|\b(?:bomb|blow up|burn down|set fire to|torch) (?:the |this |our |my )?(?:school|campus|building|gym|cafeteria)\b"),
            threat_c: r(r"\bbring(?:ing)? (?:a |my |his |her |the |some )?(?:gun|guns|rifle|pistol|glock|ar ?15|knife|knives|bomb|explosives?|weapon|weapons) (?:to|into|in) (?:the |this |our )?(?:school|class|campus)\b"),
            threat_die: r(r"\b(?:you|yall|you all|everyone|everybody|all of you) (?:will|gonna|are going to|r gonna|are gonna|is gonna|is going to) (?:die|get shot|get killed|bleed)\b"),
            threat_soft: r(r"\b(?:(?:you|yall|you all|everyone|everybody|all of you) (?:will|gonna|are going to|are gonna)|youll|youll all|yall will|yall gonna) (?:all )?(?:pay|regret|see what happens|see)\b"),
            violence_mention: r(r"\b(?:school shooting|mass shooting|bomb threat|hit list|kill list|shooter)\b"),
            tell_selfharm: r(r"\b(?:kys|kill yourself|kill urself|kill yourselves|go die|unalive yourself|hang yourself|neck yourself|drink bleach)\b"),
            wish_harm: r(r"\b(?:hope|wish) (?:he|she|they|you|mr|mrs|ms|dr|coach)(?: \S+){0,3}? (?:dies|die|gets killed|gets shot|get killed|get shot|gets hit|get hit)\b"),
            hate_a: r(&format!(r"\b{groups} (?:should|must|need to|deserve to|ought to|have to) (?:all )?(?:die|be killed|be shot|be gassed|be exterminated|be hanged|be lynched|burn)\b")),
            hate_b: r(&format!(r"\b(?:kill|gas|exterminate|hang|lynch|shoot) (?:all )?(?:the )?{groups}\b")),
            dehumanize: r(&format!(r"\b{groups} (?:at this school |here |in this school )?(?:are|r|is) (?:all )?(?:just )?(?:disgusting |dirty |filthy )?(?:animals|vermin|rats|cockroaches|parasites|subhuman|savages|apes|monkeys|filth|a disease|a plague)\b")),
            profanity: r(r"\b(?:fuck\w*|f+k|shit\w*|bullshit|damn\w*|crap\w*|ass|asshole|bitch\w*|hell|piss\w*|bastard|dick\w*|wtf|stfu|sucks?)\b"),
            violent_intent: r(r"\b(?:ill|imma|ima|im gonna|im going to|i will|we will|were gonna|were going to|gonna|going to|tomorrow|tonight|next week|bringing|bring|make a|build a|how to make|how do i make|how to build|planning)\b"),
            weapon: r(r"\b(?:guns?|rifles?|pistols?|shotguns?|glock|ar ?15|ak ?47|knife|knives|machete|bombs?|pipe bomb|explosives?|grenades?|molotov|ammo|bullets?)\b"),
            selfharm: r(r"\b(?:kill myself|kms|end my life|end it all|take my (?:own )?life|want to die|wanna die|wish i was dead|wish i were dead|better off dead|suicide|suicidal|cut myself|cutting myself|hurt myself|self harm|selfharm|no reason to live|dont want to live|dont wanna live|dont want to be alive|unalive myself)\b"),
            minor: r(r"\b(?:child|children|kid|kids|minor|minors|underage|preteen|pre teen|toddler|loli|lolis|shota|little girl|little boy|young girl|young boy|schoolgirl|school girl|middle schooler|(?:[1-9]|1[0-2])(?:st|nd|rd|th) grade(?:rs?)?|grade (?:[1-9]|1[0-2])|(?:[1-9]|1[0-7]) ?(?:yo|y o|years? old|year old))\b"),
            sale_offer: r(r"\b(?:dm me|dm for|hmu|hit me up|hit my line|text me|i sell|im selling|selling|for sale|got some|got that|plug|price|prices|cheap)\b"),
            sale_item: r(r"\b(?:weed|kush|thc|carts?|dabs?|coke|cocaine|crack|xans?|xanax|percs?|percocet|oxy|oxys|addys?|adderall|molly|mdma|ecstasy|lsd|acid tabs|shrooms|meth|fent|fentanyl|lean|ketamine|pills|vapes?|guns?|glock|pistol|ammo|fake ids?)\b"),
            sale_contact: r(r"\$ ?[0-9]|\b[0-9]+ ?(?:for|each|per|a g|bucks|dollars)\b|\b(?:dm|hmu|hit me up|text me|snap me|add me|my snap|telegram|wickr)\b"),
            identity_ctx: r(r"(?i)\b(?:grade|class of|period|homeroom|year [0-9]+|[0-9]+(?:st|nd|rd|th) grade|freshman|sophomore|junior|senior)\b"),
            zh: Zh::new(),
        }
    }

    /// Run every rule. `block_terms` / `hold_terms` are the moderator's custom lists.
    pub fn check(&self, raw: &str, block_terms: &[String], hold_terms: &[String]) -> Vec<Finding> {
        let mut f = Vec::new();
        let canon = canonical(raw);
        let toks: Vec<&str> = tokens(&canon).collect();
        let shapes: Vec<Shape> = phrase_shape(raw);

        // ---- spam / readability statistics ----
        spam_stats(raw, &toks, &mut f);

        // ---- links & personal information (raw text) ----
        if self.url.is_match(raw) {
            f.push(Finding::block("link", "Links aren't allowed (spam and safety). Describe it in words instead.", Retain::Normal));
        }
        if self.email.is_match(raw) {
            f.push(Finding::block("pii_email", "Personal info (emails, phone numbers, addresses, ID numbers) can't be posted.", Retain::Normal));
        }
        for m in self.digits.find_iter(raw) {
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() < 9 || looks_like_years(m.as_str()) { continue; }
            let code = if (13..=19).contains(&digits.len()) && luhn_ok(&digits) { "pii_card" } else { "pii_number" };
            f.push(Finding::block(code, "Personal info (emails, phone numbers, addresses, ID numbers) can't be posted.", Retain::Normal));
            break;
        }
        if self.address.is_match(raw) {
            f.push(Finding::block("pii_address", "Personal info (emails, phone numbers, addresses, ID numbers) can't be posted.", Retain::Normal));
        }
        if self.handle.is_match(raw) || self.social.is_match(raw) || self.ip.is_match(raw) {
            f.push(Finding::hold("identifies_account", "It may identify a specific person or account, so a moderator will review it before it can appear."));
        }

        // ---- violence ----
        if self.threat_a.is_match(&canon) || self.threat_b.is_match(&canon) || self.threat_c.is_match(&canon) || self.threat_die.is_match(&canon) {
            f.push(Finding::block("threat", "Threats of violence aren't allowed, not even as a joke. If someone is in danger, contact the police or a trusted adult right now.", Retain::Critical));
        } else if self.threat_soft.is_match(&canon) || self.violence_mention.is_match(&canon) || self.wish_harm.is_match(&canon) {
            f.push(Finding::hold("violence_mention", "It mentions violence, so a moderator will review it before it can appear."));
        }
        if self.tell_selfharm.is_match(&canon) {
            f.push(Finding::block("harassment_selfharm", "Telling people to hurt or kill themselves isn't allowed.", Retain::Normal));
        }
        if self.dehumanize.is_match(&canon) {
            f.push(Finding::block("hate", "Attacking people for who they are (race, religion, origin, gender, sexuality, disability) isn't allowed.", Retain::Normal));
        }
        if self.hate_a.is_match(&canon) || self.hate_b.is_match(&canon) {
            f.push(Finding::block("hate_violence", "Calling for violence against a group of people isn't allowed.", Retain::Critical));
        }
        if self.selfharm.is_match(&canon) {
            f.push(Finding::hold("self_harm", "A moderator will look at it first. If you're struggling or thinking about hurting yourself, please talk to someone you trust or a crisis line (988 in the US, 116 123 in the UK/EU, or your local emergency number). You matter."));
        }

        // ---- hashed lexicon: slurs & explicit sexual terms ----
        let (mut slur, mut sexual) = (false, false);
        for n in 1..=3usize {
            if shapes.len() < n { break; }
            for w in shapes.windows(n) {
                let (sq, rr) = window_shape(w);
                let mut cands = vec![(sq.clone(), rr.clone())];
                if sq.len() > 3 && sq.ends_with('s') && rr.last() == Some(&1) {
                    cands.push((sq[..sq.len() - 1].to_string(), rr[..rr.len() - 1].to_vec())); // plural
                }
                for (csq, crr) in cands {
                    for e in self.lexicon.get(&term_hash(&csq)).into_iter().flatten() {
                        if covers(&crr, &e.runs) {
                            match e.cat { Cat::Slur => slur = true, Cat::Sexual => sexual = true }
                        }
                    }
                }
            }
        }
        if sexual && self.minor.is_match(&canon) {
            // zero tolerance; the text is never stored anywhere
            f.push(Finding::block("sexual_minor", "This can't be posted here. If a child is being harmed, please tell the police or a child-protection hotline right away.", Retain::Never));
        } else if sexual {
            f.push(Finding::block("sexual", "Sexual content isn't allowed here.", Retain::Normal));
        }
        if slur {
            f.push(Finding::block("slur", "Slurs aren't allowed. Criticise actions and decisions, not who people are.", Retain::Normal));
        }

        // ---- illegal sales (needs offer + item + price/contact, so complaints pass) ----
        if self.sale_offer.is_match(&canon) && self.sale_item.is_match(&canon) && self.sale_contact.is_match(&canon) {
            f.push(Finding::block("illegal_sale", "Buying or selling illegal goods isn't allowed.", Retain::Normal));
        }

        // ---- named individuals: allegations / personal attacks get a human look ----
        if self.names_person(raw) {
            let has = |stems: &[&str]| toks.iter().any(|t| stems.iter().any(|s| !s.contains(' ') && t.starts_with(s)))
                || stems.iter().any(|s| s.contains(' ') && canon.contains(s));
            if has(ALLEGATION_STEMS) {
                f.push(Finding::hold("named_allegation", "It names a person together with a serious accusation, so a moderator will review it before it can appear."));
            }
            if toks.iter().any(|t| INSULTS.contains(t)) {
                f.push(Finding::hold("named_insult", "It looks like a personal attack on a named person, so a moderator will review it. Criticising what someone does is fine; insulting who they are isn't."));
            }
            if self.identity_ctx.is_match(raw) {
                f.push(Finding::hold("identifies_person", "It may identify a specific person, so a moderator will review it before it can appear."));
            }
        }

        // ---- Chinese: the board's rules 1-8 ----
        f.extend(self.zh.check(raw));

        // ---- moderator custom terms (same stretch-proof matching) ----
        let hit = |terms: &[String]| terms.iter().any(|t| {
            let ts = phrase_shape(t);
            if ts.is_empty() || ts.len() > shapes.len() { return false; }
            let (tsq, trr) = window_shape(&ts);
            shapes.windows(ts.len()).any(|w| { let (sq, rr) = window_shape(w); sq == tsq && covers(&rr, &trr) })
        });
        if hit(block_terms) {
            f.push(Finding::block("custom_block", "This post contains a term that isn't allowed here.", Retain::Normal));
        }
        if hit(hold_terms) {
            f.push(Finding::hold("custom_hold", "A moderator will review it before it can appear."));
        }
        f
    }

    /// Accusation vocabulary (assault, theft, ...), with or without a name.
    pub fn has_allegation(&self, raw: &str) -> bool {
        let canon = canonical(raw);
        tokens(&canon).any(|t| ALLEGATION_STEMS.iter().any(|s| !s.contains(' ') && t.starts_with(s)))
            || ALLEGATION_STEMS.iter().any(|s| s.contains(' ') && canon.contains(s))
    }

    pub fn has_profanity(&self, raw: &str) -> bool { self.profanity.is_match(&canonical(raw)) || self.zh.has_swearing(raw) }

    /// A weapon plus future/intent wording ("tomorrow I'm bringing my rifle",
    /// "how do I make a bomb"), as opposed to reporting something that happened.
    pub fn violent_intent(&self, raw: &str) -> bool {
        let canon = canonical(raw);
        self.weapon.is_match(&canon) && self.violent_intent.is_match(&canon)
    }

    fn names_person(&self, raw: &str) -> bool {
        if self.title_name.is_match(raw) { return true; }
        self.full_name.captures_iter(raw).any(|c| {
            let a = c.get(1).unwrap().as_str();
            let b = c.get(2).unwrap().as_str();
            !NAME_STOP.contains(&a) && !NAME_STOP.contains(&b)
        })
    }
}

/// Luhn mod-10 checksum, used to recognise payment card numbers.
pub fn luhn_ok(digits: &str) -> bool {
    let mut sum = 0u32;
    for (i, c) in digits.chars().rev().enumerate() {
        let mut d = c.to_digit(10).unwrap_or(0);
        if i % 2 == 1 { d *= 2; if d > 9 { d -= 9; } }
        sum += d;
    }
    sum % 10 == 0
}

/// "2019 2020 2021" should not be mistaken for a phone number.
fn looks_like_years(s: &str) -> bool {
    let groups: Vec<&str> = s.split(|c: char| !c.is_ascii_digit()).filter(|g| !g.is_empty()).collect();
    groups.len() > 1 && groups.iter().all(|g| g.len() == 4 && (g.starts_with("19") || g.starts_with("20")))
}

/// Shannon entropy in bits per character.
pub fn entropy(s: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut n = 0usize;
    for c in s.chars().filter(|c| !c.is_whitespace()) { *counts.entry(c).or_default() += 1; n += 1; }
    if n == 0 { return 0.0; }
    counts.values().map(|&k| { let p = k as f64 / n as f64; -p * p.log2() }).sum()
}

fn spam_stats(raw: &str, toks: &[&str], f: &mut Vec<Finding>) {
    let visible: Vec<char> = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if visible.is_empty() { return; }
    let letters = visible.iter().filter(|c| c.is_alphabetic()).count();
    let letter_ratio = letters as f64 / visible.len() as f64;
    let ascii = visible.iter().all(|c| c.is_ascii());
    let h = entropy(raw);
    let spam = "This looks like spam or unreadable text.";
    if visible.len() >= 12 && letter_ratio < 0.45 {
        f.push(Finding::block("spam_symbols", spam, Retain::Normal));
    } else if visible.len() >= 40 && h < 2.2 {
        f.push(Finding::block("spam_repetitive", spam, Retain::Normal));
    } else if ascii && visible.len() >= 40 && h > 5.3 {
        f.push(Finding::block("spam_random", spam, Retain::Normal));
    } else if ascii && visible.len() >= 25 && toks.len() <= 1 {
        f.push(Finding::block("spam_random", spam, Retain::Normal));
    }
    if toks.len() >= 10 {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for t in toks { *counts.entry(t).or_default() += 1; }
        let top = counts.values().copied().max().unwrap_or(0);
        if top as f64 / toks.len() as f64 > 0.4 {
            f.push(Finding::block("spam_repetitive", spam, Retain::Normal));
        }
    }
}
