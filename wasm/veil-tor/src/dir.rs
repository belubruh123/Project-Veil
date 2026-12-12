//! Tor directory: a fresh microdescriptor consensus, fetched through the bridge
//! (BEGIN_DIR), checked against the directory authorities' signatures, plus
//! the microdescriptors it lists.  The result is an arti `NetDir`, which gives
//! us the onion-service HSDir hash ring and relay selection.
//!
//! The signed documents can be handed back to JavaScript and cached; on the
//! next visit only what changed has to be downloaded.

use crate::circ;
use crate::error::{ctx, msg, Result};
use crate::rt;
use futures::{AsyncReadExt, AsyncWriteExt};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;
use tor_checkable::{ExternallySigned, SelfSigned, Timebound};
use tor_llcrypto::pk::rsa::RsaIdentity;
use tor_netdir::{MdReceiver as _, NetDir, PartialNetDir};
use tor_netdoc::doc::authcert::AuthCert;
use tor_netdoc::doc::microdesc::{MdDigest, Microdesc, MicrodescReader};
use tor_netdoc::doc::netstatus::MdConsensus;
use tor_netdoc::AllowAnnotations;
use tor_proto::channel::Channel;
use tor_proto::ClientTunnel;

/// v3 identities of the Tor directory authorities (from arti's tor-dircommon).
const AUTHORITIES: [&str; 9] = [
    "27102BC123E7AF1D4741AE047E160C91ADC76B21", // bastet
    "0232AF901C31A04EE9848595AF9BB7620D4C5B2E", // dannenberg
    "E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58", // dizum
    "70849B868D606BAECFB6128C5E3D782029AA394F", // faravahar
    "ED03BB616EB2F60BEC80151114BB25CEF515B226", // gabelmoo
    "23D15D965BC35114467363C165C4F724B64B4F66", // longclaw
    "49015F787433103580E3B66A1707A00E60F2D15B", // maatuska
    "F533C81CEF0BC0267857C99B2F471ADF249FA232", // moria1
    "2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C", // tor26
];

/// Microdescriptors per request and requests in flight.
const MD_CHUNK: usize = 128;
const MD_PARALLEL: usize = 4;
/// Clock-skew allowance for consensus and certificate lifetimes.
const SKEW: Duration = Duration::from_secs(12 * 3600);
const MAX_DOC: usize = 24 << 20;

/// The raw signed documents, for caching by the page.
#[derive(Clone, Default)]
pub struct DirCache {
    pub consensus: String,
    pub certs: String,
    pub microdescs: String,
}

pub struct Directory {
    pub netdir: Arc<NetDir>,
    pub cache: DirCache,
}

fn authorities() -> Vec<RsaIdentity> {
    AUTHORITIES
        .iter()
        .map(|h| RsaIdentity::from_hex(h).expect("authority id"))
        .collect()
}

/// One HTTP/1.0 GET over a BEGIN_DIR stream; `.z` documents are zlib-compressed.
pub async fn dir_get(tunnel: &Arc<ClientTunnel>, path: &str) -> Result<Vec<u8>> {
    dir_get_progress(tunnel, path, &|_| {}).await
}

/// Like `dir_get`, reporting bytes received so far.
pub async fn dir_get_progress(tunnel: &Arc<ClientTunnel>, path: &str, on_bytes: &dyn Fn(usize)) -> Result<Vec<u8>> {
    let mut s = tunnel.clone().begin_dir_stream().await.map_err(ctx("begin_dir"))?;
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: directory\r\nAccept-Encoding: deflate, identity\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.map_err(ctx("dir request"))?;
    s.flush().await.map_err(ctx("dir request"))?;
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let mut last_report = 0usize;
    loop {
        let n = s.read(&mut chunk).await.map_err(ctx("dir response"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_DOC {
            return Err(msg("directory document too large"));
        }
        if buf.len() - last_report >= 64 * 1024 {
            last_report = buf.len();
            tracing::debug!("{path}: {} KB", buf.len() / 1024);
            on_bytes(buf.len());
        }
    }
    let head_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| msg("dir response: no header"))?;
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        return Err(msg(format!("dir {path}: HTTP {status}")));
    }
    let body = &buf[head_end + 4..];
    // decide by magic bytes: relays answer .z with zlib, some caches with gzip
    let mut out = Vec::new();
    let zlib = matches!(body, [cmf, flg, ..] if cmf & 0x0f == 8 && (u16::from(*cmf) << 8 | u16::from(*flg)) % 31 == 0);
    match body {
        _ if zlib => flate2::read::ZlibDecoder::new(body)
            .take(MAX_DOC as u64)
            .read_to_end(&mut out)
            .map_err(ctx("inflate"))?,
        [0x1f, 0x8b, ..] => flate2::read::GzDecoder::new(body)
            .take(MAX_DOC as u64)
            .read_to_end(&mut out)
            .map_err(ctx("gunzip"))?,
        _ => {
            out.extend_from_slice(body);
            0
        }
    };
    if std::str::from_utf8(&out).is_err() {
        let enc = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-encoding"))
            .unwrap_or("no content-encoding");
        return Err(msg(format!(
            "{path}: undecodable body ({enc}, starts {})",
            hex::encode(&body[..body.len().min(8)])
        )));
    }
    Ok(out)
}

fn text(b: Vec<u8>) -> Result<String> {
    String::from_utf8(b).map_err(ctx("directory document is not UTF-8"))
}

/// Parse and fully check a consensus: lifetime (with skew allowance) and a
/// majority of authority signatures from valid, self-signed key certificates.
fn validate(consensus_text: &str, certs_text: &str) -> Result<MdConsensus> {
    let now = rt::now();
    let (_, _, unchecked) = MdConsensus::parse(consensus_text).map_err(ctx("consensus parse"))?;
    let unvalidated = unchecked
        .extend_tolerance(SKEW)
        .extend_pre_tolerance(SKEW)
        .check_valid_at(&now)
        .map_err(ctx("consensus is not live"))?
        .set_n_authorities(AUTHORITIES.len() as u16);

    let trusted: HashSet<RsaIdentity> = authorities().into_iter().collect();
    let mut certs: Vec<AuthCert> = Vec::new();
    if !certs_text.is_empty() {
        for c in AuthCert::parse_multiple(certs_text).map_err(ctx("certs parse"))? {
            let Ok(c) = c else { continue };
            let Ok(c) = c.check_signature() else { continue };
            let Ok(c) = c.extend_tolerance(SKEW).check_valid_at(&now) else { continue };
            if trusted.contains(c.id_fingerprint()) {
                certs.push(c);
            }
        }
    }
    unvalidated
        .check_signature(&certs)
        .map_err(ctx("consensus signatures"))
}

/// Fetch (or reuse) everything and build the NetDir.
pub async fn load(
    chan: &Arc<Channel>,
    cached: Option<DirCache>,
    progress: &dyn Fn(&str),
) -> Result<Directory> {
    let tunnel = circ::build::<tor_linkspec::OwnedCircTarget>(chan, &[]).await?;
    let cached = cached.unwrap_or_default();

    // 1. consensus + certificates: reuse the cache while it is still live
    let mut consensus_text = cached.consensus.clone();
    let mut certs_text = cached.certs.clone();
    let consensus = match (!consensus_text.is_empty())
        .then(|| validate(&consensus_text, &certs_text))
    {
        Some(Ok(c)) if fresh_enough(&consensus_text) => c,
        _ => {
            progress("Downloading the Tor network directory");
            let report = |n: usize| progress(&format!("Downloading the Tor network directory ({} KB)", n / 1024));
            consensus_text = text(
                dir_get_progress(&tunnel, "/tor/status-vote/current/consensus-microdesc.z", &report).await?,
            )?;
            match validate(&consensus_text, &certs_text) {
                Ok(c) => c,
                Err(_) => {
                    certs_text = text(dir_get(&tunnel, "/tor/keys/all.z").await?)?;
                    validate(&consensus_text, &certs_text)?
                }
            }
        }
    };

    // 2. microdescriptors: keep the cached ones still listed, fetch the rest
    let wanted: HashSet<MdDigest> = consensus.relays().iter().map(|r| *r.md_digest()).collect();
    let mut have: HashMap<MdDigest, (Microdesc, String)> = HashMap::new();
    add_mds(&cached.microdescs, &wanted, &mut have);
    let mut md_error: Option<String> = None;
    let missing: Vec<MdDigest> = wanted.iter().filter(|d| !have.contains_key(*d)).copied().collect();
    if !missing.is_empty() {
        let chunks: Vec<&[MdDigest]> = missing.chunks(MD_CHUNK).collect();
        let total = chunks.len();
        let mut done = 0usize;
        for batch in chunks.chunks(MD_PARALLEL) {
            progress(&format!(
                "Downloading relay descriptors {}%",
                done * 100 / total.max(1)
            ));
            let reqs = batch.iter().map(|chunk| {
                let path = format!(
                    "/tor/micro/d/{}.z",
                    chunk
                        .iter()
                        .map(|d| b64(d))
                        .collect::<Vec<_>>()
                        .join("-")
                );
                let tunnel = tunnel.clone();
                async move { dir_get(&tunnel, &path).await }
            });
            for body in futures::future::join_all(reqs).await {
                // a failed chunk is tolerated: NetDir only needs "enough"
                match body.and_then(text) {
                    Ok(body) => add_mds(&body, &wanted, &mut have),
                    Err(e) => md_error = Some(e.to_string()),
                }
            }
            done += batch.len();
            rt::yield_now().await;
        }
    }
    tunnel.terminate();

    // 3. NetDir
    let n_have = have.len();
    let mut partial = PartialNetDir::new(consensus, None);
    let mut md_text = String::with_capacity(have.len() * 450);
    for (_, (md, raw)) in have {
        md_text.push_str(&raw);
        if !raw.ends_with('\n') {
            md_text.push('\n');
        }
        partial.add_microdesc(md);
    }
    let netdir = partial
        .unwrap_if_sufficient()
        .map_err(|_| {
            msg(format!(
                "not enough relay descriptors to build circuits ({n_have} of {}; {})",
                wanted.len(),
                md_error.as_deref().unwrap_or("no error")
            ))
        })?;
    Ok(Directory {
        netdir: Arc::new(netdir),
        cache: DirCache {
            consensus: consensus_text,
            certs: certs_text,
            microdescs: md_text,
        },
    })
}

/// The publisher's small directory (fast path): its own Tor's consensus trimmed to a few
/// dozen relays, plus their microdescriptors. Trimming breaks the authorities' signatures;
/// what vouches for it instead is the publisher's signature, checked by the page before it
/// gets here (the same key that pins this client and the page). It is enough to build our
/// circuits, not to place the HSDir ring: the fast path brings the service descriptor along.
pub fn load_fast(f: &crate::FastData) -> Result<Directory> {
    from_fast(&f.consensus, &f.microdescs)
}

pub fn from_fast(consensus_text: &str, md_text: &str) -> Result<Directory> {
    let now = rt::now();
    let (_, _, unchecked) = MdConsensus::parse(consensus_text).map_err(ctx("fast consensus parse"))?;
    let consensus = unchecked
        .extend_tolerance(SKEW)
        .extend_pre_tolerance(SKEW)
        .check_valid_at(&now)
        .map_err(ctx("fast consensus is not live"))?
        .dangerously_assume_wellsigned();
    let wanted: HashSet<MdDigest> = consensus.relays().iter().map(|r| *r.md_digest()).collect();
    let mut have = HashMap::new();
    add_mds(md_text, &wanted, &mut have);
    let n = have.len();
    let mut partial = PartialNetDir::new(consensus, None);
    for (_, (md, _)) in have {
        partial.add_microdesc(md);
    }
    let netdir = partial
        .unwrap_if_sufficient()
        .map_err(|_| msg(format!("fast directory incomplete ({n} of {} relays)", wanted.len())))?;
    Ok(Directory {
        netdir: Arc::new(netdir),
        cache: DirCache::default(),
    })
}

/// Use a cached consensus only until its fresh-until time (about an hour):
/// after that the onion-service ring may have moved on.
fn fresh_enough(consensus_text: &str) -> bool {
    let Ok((_, _, unchecked)) = MdConsensus::parse(consensus_text) else {
        return false;
    };
    // fresh-until is not exposed on the unchecked type; valid-after + 1h is it
    let now = rt::now();
    let Ok(u) = unchecked.check_valid_at(&now) else {
        return false;
    };
    let lifetime = u.peek_lifetime();
    now < lifetime.fresh_until()
}

fn add_mds(text: &str, wanted: &HashSet<MdDigest>, have: &mut HashMap<MdDigest, (Microdesc, String)>) {
    let Ok(reader) = MicrodescReader::new(text, &AllowAnnotations::AnnotationsNotAllowed) else {
        return;
    };
    for item in reader {
        let Ok(annotated) = item else { continue };
        let raw = annotated.within(text).map(str::to_string);
        let md = annotated.into_microdesc();
        if wanted.contains(md.digest()) {
            if let Some(raw) = raw {
                have.insert(*md.digest(), (md, raw));
            }
        }
    }
}

fn b64(d: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The publisher's fast data (tools/fastdir.py) must build a NetDir and a valid descriptor:
    ///   FAST=<dir with c.txt m.txt d.txt> ONION=<address> cargo test fast_dir -- --ignored --nocapture
    #[test]
    #[ignore]
    fn fast_dir() {
        let d = std::env::var("FAST").expect("FAST");
        let read = |f: &str| std::fs::read_to_string(format!("{d}/{f}")).expect(f);
        let f = crate::FastData { consensus: read("c.txt"), microdescs: read("m.txt"), descriptor: read("d.txt") };
        let t = std::time::Instant::now();
        let dir = load_fast(&f).expect("fast directory");
        println!("fast netdir in {:?}: {} relays", t.elapsed(), dir.netdir.relays().count());
        let addr = std::env::var("ONION").expect("ONION");
        let (_, desc) = crate::hs::parse_fast_descriptor(&f.descriptor, &addr, &dir.netdir).expect("descriptor");
        println!("descriptor ok: {} intro points", desc.intro_points().len());
        // a descriptor for another onion must not pass
        let other = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        assert!(crate::hs::parse_fast_descriptor(&f.descriptor, other, &dir.netdir).is_err());
        // nor a tampered one
        let bad = f.descriptor.replacen("descriptor-lifetime 180", "descriptor-lifetime 179", 1);
        assert!(crate::hs::parse_fast_descriptor(&bad, &addr, &dir.netdir).is_err());
        // a consensus whose relays lack microdescriptors is not enough
        assert!(from_fast(&f.consensus, "").is_err());
    }

    /// Parse + verify our own tor daemon's cached documents and build a NetDir:
    ///   TOR_DATA=../../tor/data ONION=$(cat ../../tor/hs/app/hostname) cargo test -- --ignored --nocapture
    #[test]
    #[ignore]
    fn local_tor_cache() {
        let d = std::env::var("TOR_DATA").expect("TOR_DATA");
        let read = |f: &str| std::fs::read_to_string(format!("{d}/{f}")).unwrap_or_default();
        let cons = read("cached-microdesc-consensus");
        let certs = read("cached-certs");
        let mds: String = (read("cached-microdescs") + &read("cached-microdescs.new"))
            .lines()
            .filter(|l| !l.starts_with('@'))
            .map(|l| format!("{l}\n"))
            .collect();
        let t = std::time::Instant::now();
        let c = validate(&cons, &certs).expect("valid consensus");
        println!("validate: {:?}, {} relays", t.elapsed(), c.relays().len());
        assert!(validate(&cons, "").is_err(), "must not validate without certs");
        let mut tampered = cons.replacen("\nr ", "\nr X", 1);
        tampered.push('\n');
        assert!(validate(&tampered, &certs).is_err(), "tampered consensus must fail");

        let wanted: HashSet<MdDigest> = c.relays().iter().map(|r| *r.md_digest()).collect();
        let mut have = HashMap::new();
        let t = std::time::Instant::now();
        add_mds(&mds, &wanted, &mut have);
        println!("microdescs: {} of {} in {:?}", have.len(), wanted.len(), t.elapsed());
        let mut partial = PartialNetDir::new(c, None);
        for (_, (md, _)) in have {
            partial.add_microdesc(md);
        }
        let netdir = partial.unwrap_if_sufficient().ok().expect("enough");
        if let Ok(onion) = std::env::var("ONION") {
            let o = crate::hs::Onion::new(&onion, &netdir).expect("onion");
            let dirs = netdir
                .hs_dirs_download(o.blind_id_for_test(), netdir.hs_time_period(), &mut rand::rng())
                .unwrap();
            println!("period {:?}: {} hsdirs", netdir.hs_time_period(), dirs.len());
            assert!(dirs.len() >= 4);
        }
    }
}
