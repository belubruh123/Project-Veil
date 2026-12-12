//! v3 onion-service client (rend-spec-v3), ported from arti's tor-hsclient
//! to run on webtor's circuits inside a browser tab.
//!
//! descriptor:  bridge -> middle -> middle -> HSDir        (BEGIN_DIR, GET /tor/hs/3/<blinded id>)
//! rendezvous:  bridge -> middle -> RP                     (ESTABLISH_RENDEZVOUS)
//! introduce:   bridge -> middle -> middle -> intro point  (INTRODUCE1 + hs-ntor, optional PoW)
//! then the service builds its own circuit to the RP, we get RENDEZVOUS2 and
//! add the service as a virtual hop: 3 hops ours + 3 hops theirs.

use crate::circ;
use crate::dir::dir_get;
use crate::error::{ctx, msg, Result};
use crate::rt;
use futures::channel::oneshot;
use rand::Rng;
use std::sync::Arc;
use std::time::Duration;
use tor_bytes::Writeable;
use tor_cell::relaycell::hs::intro_payload::{IntroduceHandshakePayload, OnionKey};
use tor_cell::relaycell::hs::pow::{v1::ProofOfWorkV1, ProofOfWork};
use tor_cell::relaycell::hs::{AuthKeyType, EstablishRendezvous};
use tor_cell::relaycell::msg::{AnyRelayMsg, Body, Introduce1};
use tor_cell::relaycell::RelayMsg as _;
use tor_checkable::Timebound;
use tor_hscrypto::pk::{HsBlindId, HsId, HsIdKey};
use tor_hscrypto::pow::v1::{Effort, Instance, SolverInput};
use tor_hscrypto::time::TimePeriod;
use tor_hscrypto::{RendCookie, Subcredential};
use tor_linkspec::{decode::Strictness, CircTarget, OwnedChanTargetBuilder, OwnedCircTarget};
use tor_netdir::{FamilyRules, NetDir, Relay, SubnetConfig, WeightRole};
use tor_netdoc::doc::hsdesc::pow::PowParams;
use tor_netdoc::doc::hsdesc::{HsDesc, IntroPointDesc};
use tor_proto::channel::Channel;
use tor_proto::client::circuit::handshake::{self, hs_ntor};
use tor_proto::client::stream::{DataStream, StreamParameters};
use tor_proto::{ClientTunnel, MetaCellDisposition, MsgHandler, TargetHop};

const DESC_TIMEOUT: Duration = Duration::from_secs(60);
const STEP_TIMEOUT: Duration = Duration::from_secs(45);
const REND2_TIMEOUT: Duration = Duration::from_secs(60);
/// Introduction attempts: the full path keeps trying; the fast path gives up sooner and
/// falls back to the full directory (its descriptor may name intro points that rotated).
pub const MAX_INTRO_ATTEMPTS: usize = 6;
pub const FAST_INTRO_ATTEMPTS: usize = 3;
/// When to start another attempt beside a slow one, and how many may run at once.
const STAGGER: Duration = Duration::from_secs(10);
const MAX_PARALLEL: usize = 3;
const MAX_POW_EFFORT: u32 = 10_000;

pub struct Onion {
    pub hsid: HsId,
    blind_id: HsBlindId,
    subcredential: Subcredential,
}

impl Onion {
    #[cfg(test)]
    pub fn blind_id_for_test(&self) -> HsBlindId {
        self.blind_id
    }

    pub fn new(address: &str, netdir: &NetDir) -> Result<Self> {
        Self::for_period(address, netdir.hs_time_period())
    }

    pub fn for_period(address: &str, period: TimePeriod) -> Result<Self> {
        let hsid: HsId = address.trim().parse().map_err(ctx("onion address"))?;
        let (blind, subcredential) = HsIdKey::try_from(hsid)
            .map_err(ctx("onion key"))?
            .compute_blinded_key(period)
            .map_err(ctx("key blinding"))?;
        Ok(Onion {
            hsid,
            blind_id: blind.id(),
            subcredential,
        })
    }
}

/// Pick a relay for `role` that is not related to anything already chosen.
fn pick<'a>(
    netdir: &'a NetDir,
    role: WeightRole,
    avoid: &[Relay<'a>],
    extra: impl Fn(&Relay<'a>) -> bool,
) -> Result<Relay<'a>> {
    let subnets = SubnetConfig::default();
    let family = FamilyRules::from(netdir.params());
    netdir
        .pick_relay(&mut rand::rng(), role, |r| {
            extra(r)
                && r.low_level_details().is_flagged_fast()
                && avoid.iter().all(|a| {
                    !r.low_level_details().in_same_family(a, family)
                        && !r.low_level_details().in_same_subnet(a, &subnets)
                })
        })
        .ok_or_else(|| msg("no suitable relay in the directory"))
}

/// Middle relays for a path to `target`, avoiding its family and subnet.
fn middles<'a>(netdir: &'a NetDir, n: usize, target: Option<&Relay<'a>>) -> Result<Vec<Relay<'a>>> {
    let mut chosen: Vec<Relay<'a>> = target.cloned().into_iter().collect();
    for _ in 0..n {
        let r = pick(netdir, WeightRole::Middle, &chosen, |_| true)?;
        chosen.push(r);
    }
    if target.is_some() {
        chosen.remove(0);
    }
    Ok(chosen)
}

fn owned(r: &Relay<'_>) -> OwnedCircTarget {
    OwnedCircTarget::from_circ_target(r)
}

/// Fetch and decrypt the service descriptor from one of its HSDirs.
pub async fn fetch_descriptor(
    chan: &Arc<Channel>,
    netdir: &NetDir,
    onion: &Onion,
    progress: &dyn Fn(&str),
) -> Result<HsDesc> {
    let hsdirs = netdir
        .hs_dirs_download(onion.blind_id, netdir.hs_time_period(), &mut rand::rng())
        .map_err(ctx("hsdir ring"))?;
    if hsdirs.is_empty() {
        return Err(msg("no onion-service directories in the consensus"));
    }
    let path = format!("/tor/hs/3/{}", b64(onion.blind_id.as_ref()));
    let mut last = msg("descriptor not found");
    for (i, hsdir) in hsdirs.iter().enumerate().take(6) {
        progress(&format!("Looking up the onion service ({}/{})", i + 1, hsdirs.len().min(6)));
        let attempt = async {
            let mut hops: Vec<OwnedCircTarget> = middles(netdir, 2, Some(hsdir))?.iter().map(owned).collect();
            hops.push(owned(hsdir));
            let tunnel = circ::build(chan, &hops).await?;
            let body = dir_get(&tunnel, &path).await;
            tunnel.terminate();
            let text = String::from_utf8(body?).map_err(ctx("descriptor"))?;
            parse_descriptor(&text, onion)
        };
        match rt::timeout(DESC_TIMEOUT, "descriptor fetch", attempt).await {
            Ok(d) => return Ok(d),
            Err(e) => {
                tracing::debug!("hsdir {} failed: {e}", i);
                last = e;
            }
        }
    }
    Err(last)
}

/// Decrypt and check a descriptor: it must be signed by this period's blinded key of the
/// onion address, so it can come from anywhere (an HSDir, or the publisher's fast data).
pub fn parse_descriptor(text: &str, onion: &Onion) -> Result<HsDesc> {
    HsDesc::parse_decrypt_validate(text, &onion.blind_id, rt::now(), &onion.subcredential, None)
        .map_err(ctx("descriptor"))?
        .check_valid_at(&rt::now())
        .map_err(ctx("descriptor lifetime"))
}

/// The fast data's descriptor: the service keeps one live for each of two neighbouring time
/// periods and the publisher hands over one of them, so try the periods around ours. Each try
/// is the full blinded-key check, so this widens nothing an attacker could use.
pub fn parse_fast_descriptor(text: &str, address: &str, netdir: &NetDir) -> Result<(Onion, HsDesc)> {
    let p = netdir.hs_time_period();
    let mut last = msg("descriptor matches no time period");
    for period in [Some(p), p.prev(), p.next()].into_iter().flatten() {
        let onion = Onion::for_period(address, period)?;
        match parse_descriptor(text, &onion) {
            Ok(d) => return Ok((onion, d)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Intro point -> circuit target (link specifiers verbatim, as the service gave them).
fn intro_target(ipt: &IntroPointDesc, netdir: &NetDir) -> Result<impl CircTarget + Clone> {
    let mut b = OwnedCircTarget::builder();
    *b.chan_target() = OwnedChanTargetBuilder::from_encoded_linkspecs(Strictness::Standard, ipt.link_specifiers())
        .map_err(ctx("intro point link specifiers"))?;
    let chan_target = b.chan_target().build().map_err(ctx("intro point"))?;
    let protocols = match netdir.by_ids_detailed(&chan_target) {
        Ok(Some(relay)) => relay.protovers().clone(),
        _ => netdir.relay_protocol_status().required_protocols().clone(),
    };
    b.protocols(protocols);
    b.ntor_onion_key(*ipt.ipt_ntor_key());
    let t = b.build().map_err(ctx("intro point"))?;
    Ok(tor_linkspec::verbatim::VerbatimLinkSpecCircTarget::new(
        t,
        ipt.link_specifiers().to_vec(),
    ))
}

/// Proof-of-work state (hspow-spec v1, Equi-X), when the service asks for it.
struct Pow {
    instance: Option<Instance>,
    effort: u32,
}

impl Pow {
    fn new(blind: &HsBlindId, desc: &HsDesc) -> Self {
        for p in desc.pow_params() {
            #[allow(irrefutable_let_patterns)]
            if let PowParams::V1(v1) = p {
                let effort = u32::from(v1.suggested_effort()).min(MAX_POW_EFFORT);
                let instance = v1
                    .seed()
                    .clone()
                    .extend_tolerance(Duration::from_secs(3600))
                    .check_valid_at(&rt::now())
                    .ok()
                    .map(|seed| Instance::new(*blind, seed));
                return Pow { instance, effort };
            }
        }
        Pow { instance: None, effort: 0 }
    }

    fn increase(&mut self) {
        if self.instance.is_some() {
            self.effort = if self.effort < 1000 {
                (self.effort * 2).max(8)
            } else {
                self.effort + self.effort / 2
            }
            .min(MAX_POW_EFFORT);
        }
    }

    /// Solve in small steps, yielding so the page stays responsive.
    async fn solve(instance: Option<Instance>, effort: u32, progress: &dyn Fn(&str)) -> Result<Option<ProofOfWork>> {
        let Some(instance) = instance else { return Ok(None) };
        if effort == 0 {
            return Ok(None);
        }
        progress(&format!("Solving the service's anti-spam puzzle (effort {effort})"));
        let input = SolverInput::new(instance, Effort::new(effort));
        let mut solver = input.solve(&mut rand::rng());
        loop {
            match solver.run_step() {
                Ok(Some(s)) => {
                    return Ok(Some(ProofOfWork::V1(ProofOfWorkV1::new(
                        s.nonce().to_owned(),
                        s.effort(),
                        s.seed_head(),
                        s.proof_to_bytes(),
                    ))))
                }
                Ok(None) => rt::yield_now().await,
                Err(e) => return Err(msg(format!("pow: {e}"))),
            }
        }
    }
}

/// Delivers the first message to `first` and the second to `second`.
struct TwoStep {
    first: Option<oneshot::Sender<AnyRelayMsg>>,
    second: Option<oneshot::Sender<AnyRelayMsg>>,
}

impl MsgHandler for TwoStep {
    fn handle_msg(&mut self, m: AnyRelayMsg) -> tor_proto::Result<MetaCellDisposition> {
        if let Some(tx) = self.first.take() {
            let _ = tx.send(m);
            if self.second.is_some() {
                return Ok(MetaCellDisposition::Consumed);
            }
            return Ok(MetaCellDisposition::ConversationFinished);
        }
        if let Some(tx) = self.second.take() {
            let _ = tx.send(m);
        }
        Ok(MetaCellDisposition::ConversationFinished)
    }
}

async fn recv(rx: oneshot::Receiver<AnyRelayMsg>, what: &'static str, t: Duration) -> Result<AnyRelayMsg> {
    rt::timeout(t, what, async { rx.await.map_err(|_| msg(format!("{what}: circuit closed"))) }).await
}

/// A rendezvous circuit that has been established and is waiting for RENDEZVOUS2.
struct Rendezvous<'a> {
    tunnel: Arc<ClientTunnel>,
    cookie: RendCookie,
    relay: Relay<'a>,
    rend2: oneshot::Receiver<AnyRelayMsg>,
}

async fn establish_rendezvous<'a>(chan: &Arc<Channel>, netdir: &'a NetDir) -> Result<Rendezvous<'a>> {
    let rp = pick(netdir, WeightRole::HsRend, &[], |r| r.low_level_details().is_hs_rend_point())?;
    let mut hops: Vec<OwnedCircTarget> = middles(netdir, 1, Some(&rp))?.iter().map(owned).collect();
    hops.push(owned(&rp));
    let tunnel = circ::build(chan, &hops).await?;
    let cookie: RendCookie = rand::rng().random();
    let (est_tx, est_rx) = oneshot::channel();
    let (r2_tx, r2_rx) = oneshot::channel();
    let handler = TwoStep {
        first: Some(est_tx),
        second: Some(r2_tx),
    };
    tunnel
        .start_conversation(Some(EstablishRendezvous::new(cookie).into()), handler, TargetHop::LastHop)
        .await
        .map_err(ctx("ESTABLISH_RENDEZVOUS"))?;
    match recv(est_rx, "RENDEZVOUS_ESTABLISHED", STEP_TIMEOUT).await? {
        AnyRelayMsg::RendezvousEstablished(_) => {}
        other => return Err(msg(format!("rendezvous point replied {}", other.cmd()))),
    }
    Ok(Rendezvous {
        tunnel,
        cookie,
        relay: rp,
        rend2: r2_rx,
    })
}

/// Full connection: descriptor -> rendezvous + introduction -> virtual hop.
///
/// Attempts overlap: one that has not finished after STAGGER gets a second one beside it,
/// through the next intro point on new circuits, and the first to finish wins (the others are
/// dropped, which closes their circuits). One slow relay then costs seconds instead of a
/// 45 s step timeout. A failed attempt is replaced at once, with more proof-of-work if the
/// service asks for it.
pub async fn connect(
    chan: &Arc<Channel>,
    netdir: &NetDir,
    onion: &Onion,
    desc: &HsDesc,
    progress: &dyn Fn(&str),
    attempts: usize,
) -> Result<Arc<ClientTunnel>> {
    use futures::stream::{FuturesUnordered, StreamExt};
    if desc.requires_intro_authentication() {
        return Err(msg("this onion service requires client authorization"));
    }
    let mut ipts: Vec<&IntroPointDesc> = desc.intro_points().iter().collect();
    if ipts.is_empty() {
        return Err(msg("descriptor lists no introduction points"));
    }
    // random order, like tor
    for i in (1..ipts.len()).rev() {
        let j = rand::rng().random_range(0..=i);
        ipts.swap(i, j);
    }
    let mut pow = Pow::new(&onion.blind_id, desc);
    let protocols = netdir.client_protocol_status().required_protocols().clone();
    let mut last = msg("could not reach the onion service");
    let mut running = FuturesUnordered::new();
    let mut started = 0usize;
    loop {
        if running.is_empty() {
            if started >= attempts {
                return Err(last);
            }
            progress(&format!("Opening a rendezvous with the service (try {})", started + 1));
            running.push(attempt(chan, netdir, onion, ipts[started % ipts.len()], pow.instance.clone(), pow.effort, &protocols, progress));
            started += 1;
        }
        let stagger = rt::sleep(STAGGER);
        futures::pin_mut!(stagger);
        match futures::future::select(running.next(), stagger).await {
            futures::future::Either::Left((Some(Ok(t)), _)) => return Ok(t),
            futures::future::Either::Left((Some(Err(e)), _)) => {
                tracing::debug!("onion attempt failed: {e}");
                pow.increase();
                last = e;
                if running.len() < MAX_PARALLEL && started < attempts {
                    progress(&format!("Opening a rendezvous with the service (try {})", started + 1));
                    running.push(attempt(chan, netdir, onion, ipts[started % ipts.len()], pow.instance.clone(), pow.effort, &protocols, progress));
                    started += 1;
                }
            }
            futures::future::Either::Left((None, _)) => {}
            futures::future::Either::Right(_) => {
                if running.len() < MAX_PARALLEL && started < attempts {
                    tracing::debug!("onion attempt slow, starting another beside it");
                    running.push(attempt(chan, netdir, onion, ipts[started % ipts.len()], pow.instance.clone(), pow.effort, &protocols, progress));
                    started += 1;
                }
            }
        }
    }
}

/// One rendezvous + introduction through `ipt`.
#[allow(clippy::too_many_arguments)]
async fn attempt(
    chan: &Arc<Channel>,
    netdir: &NetDir,
    onion: &Onion,
    ipt: &IntroPointDesc,
    pow: Option<Instance>,
    effort: u32,
    protocols: &tor_protover::Protocols,
    progress: &dyn Fn(&str),
) -> Result<Arc<ClientTunnel>> {
    // rendezvous circuit and introduction circuit in parallel
    let target = intro_target(ipt, netdir)?;
    let intro_path = async {
        let mut hops: Vec<OwnedCircTarget> = middles(netdir, 2, None)?.iter().map(owned).collect();
        let last_hop = OwnedCircTarget::from_circ_target(&target);
        hops.push(last_hop);
        rt::timeout(STEP_TIMEOUT, "introduction circuit", circ::build(chan, &hops)).await
    };
    let rend = rt::timeout(STEP_TIMEOUT, "rendezvous circuit", establish_rendezvous(chan, netdir));
    let (rend, intro) = futures::future::join(rend, intro_path).await;
    let rend = rend?;
    let intro = match intro {
        Ok(t) => t,
        Err(e) => {
            rend.tunnel.terminate();
            return Err(e);
        }
    };

    let proof = Pow::solve(pow, effort, progress).await?;

    // INTRODUCE1: header (authenticated) + hs-ntor encrypted payload
    let header = {
        let mut h = vec![];
        Body::encode_onto(
            Introduce1::new(AuthKeyType::ED25519_SHA3_256, ipt.ipt_sid_key().as_bytes().to_vec(), vec![]),
            &mut h,
        )
            .map_err(ctx("introduce1 header"))?;
        h
    };
    let payload = {
        let mut p = vec![];
        IntroduceHandshakePayload::new(
            rend.cookie,
            OnionKey::NtorOnionKey(*rend.relay.ntor_onion_key()),
            rend.relay.linkspecs().map_err(ctx("rendezvous link specifiers"))?,
            proof,
        )
        .write_onto(&mut p)
        .map_err(ctx("introduce1 payload"))?;
        p
    };
    let service = hs_ntor::HsNtorServiceInfo::new(
        ipt.svc_ntor_key().clone(),
        ipt.ipt_sid_key().clone(),
        onion.subcredential,
    );
    let state = hs_ntor::HsNtorClientState::new(&mut rand::rng(), service);
    let encrypted = state
        .client_send_intro(&header, &payload)
        .map_err(ctx("hs-ntor"))?;
    let intro1 = Introduce1::new(
        AuthKeyType::ED25519_SHA3_256,
        ipt.ipt_sid_key().as_bytes().to_vec(),
        encrypted,
    );

    progress("Introducing ourselves to the service");
    let (ack_tx, ack_rx) = oneshot::channel();
    intro
        .start_conversation(
            Some(intro1.into()),
            TwoStep {
                first: Some(ack_tx),
                second: None,
            },
            TargetHop::LastHop,
        )
        .await
        .map_err(ctx("INTRODUCE1"))?;
    let ack = recv(ack_rx, "INTRODUCE_ACK", STEP_TIMEOUT).await;
    intro.terminate();
    match ack? {
        AnyRelayMsg::IntroduceAck(a) => {
            a.success().map_err(|s| msg(format!("introduction refused ({s:?})")))?;
        }
        other => return Err(msg(format!("introduction point replied {}", other.cmd()))),
    }

    progress("Waiting for the service to meet us");
    let rend2 = match recv(rend.rend2, "RENDEZVOUS2", REND2_TIMEOUT).await? {
        AnyRelayMsg::Rendezvous2(r) => r,
        other => return Err(msg(format!("rendezvous point sent {}", other.cmd()))),
    };
    let keygen = state
        .client_receive_rend(rend2.handshake_info())
        .map_err(ctx("rendezvous handshake"))?;
    rend.tunnel
        .as_single_circ()
        .map_err(ctx("rendezvous circuit"))?
        .extend_virtual(
            handshake::RelayProtocol::HsV3,
            handshake::HandshakeRole::Initiator,
            keygen,
            &circ::params()?,
            &protocols,
        )
        .await
        .map_err(ctx("virtual hop"))?;
    Ok(rend.tunnel)
}

/// Open a TCP stream to `port` on the service.
pub async fn open_stream(tunnel: &Arc<ClientTunnel>, port: u16) -> Result<DataStream> {
    let mut p = StreamParameters::new();
    // optimistic: the request goes out right behind BEGIN instead of a round trip later (tor's
    // own clients do this for onion services too); a refused stream shows up as a read error
    p.suppress_hostname().suppress_begin_flags().optimistic(true);
    rt::timeout(
        STEP_TIMEOUT,
        "stream",
        async { tunnel.begin_stream("", port, Some(p)).await.map_err(ctx("BEGIN")) },
    )
    .await
}

fn b64(d: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(d)
}
