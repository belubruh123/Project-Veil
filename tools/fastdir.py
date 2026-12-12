"""Fast-connect data for the in-browser Tor client (Nostr kind 30078, d=veil-fast).

A first visit would otherwise download the whole Tor directory through the Snowflake bridge
(about 3.5 MB of consensus and 5 MB of microdescriptors, ~2 MB compressed on the wire) and then
look the service up on its HSDirs: most of the waiting on a phone. This builds the shortcut from
our own Tor daemon instead, small enough for one Nostr event:

  c  its current microdesc consensus, trimmed to a few dozen fast, stable, well-spread relays
  m  their microdescriptors, byte-exact (the client still checks each against the consensus)
  d  the onion service's current descriptor, signed with the onion's blinded key: the client
     checks it against the onion address itself, so it is as good as one from an HSDir

Trimming breaks the directory authorities' signatures on the consensus; the publisher's
signature on the event vouches for it instead (the same key that pins the page and the Tor
client, so it adds no new trust). The client falls back to the full directory if it fails.
"""
import base64
import gzip
import hashlib
import ipaddress
import json
import random
import re
import socket
from pathlib import Path

D_TAG = "veil-fast"
N_RELAYS = 40
NEED = {"Fast", "Running", "Stable", "Valid"}


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode().rstrip("=")


def split_consensus(text: str):
    """-> (header, [router blocks], footer-without-signatures, [signature blocks])"""
    i = text.index("\nr ") + 1
    j = text.index("\ndirectory-footer\n") + 1
    k = text.index("\ndirectory-signature ", j) + 1
    routers = re.split(r"(?m)^(?=r )", text[i:j])
    sigs = re.split(r"(?m)^(?=directory-signature )", text[k:])
    return text[:i], [r for r in routers if r], text[j:k], [s for s in sigs if s]


def parse_router(block: str) -> dict:
    r = {"block": block, "flags": set(), "bw": 0, "pr": ""}
    for line in block.splitlines():
        kw, _, rest = line.partition(" ")
        if kw == "r":
            f = rest.split()
            r.update(nick=f[0], id=f[1], ip=f[4], port=int(f[5]))
        elif kw == "m":
            r["md"] = rest.strip()
        elif kw == "s":
            r["flags"] = set(rest.split())
        elif kw == "w":
            m = re.search(r"Bandwidth=(\d+)", rest)
            r["bw"] = int(m.group(1)) if m else 0
        elif kw == "pr":
            r["pr"] = rest
    return r


def read_mds(paths) -> dict:
    """Microdescriptor digest (base64, unpadded) -> exact text, from Tor's cache files."""
    out = {}
    for p in paths:
        p = Path(p)
        if not p.exists():
            continue
        cur = []

        def flush():
            if cur:
                t = "".join(cur)
                out[_b64(hashlib.sha256(t.encode()).digest())] = t
                cur.clear()
        for line in p.read_text(errors="replace").splitlines(keepends=True):
            if line.startswith("@"):
                flush()
                continue
            starts = line.startswith("onion-key") or (
                line.startswith("ntor-onion-key") and any(c.startswith("ntor-onion-key") for c in cur))
            if starts and cur:
                flush()
            cur.append(line)
        flush()
    return out


def _family(md: str) -> set:
    fam = set()
    for line in md.splitlines():
        if line.startswith("family "):
            fam |= {w[1:41].upper() for w in line.split()[1:] if w.startswith("$")}
        elif line.startswith("family-ids "):
            fam |= set(line.split()[1:])
    return fam


def _ids(r: dict, md: str) -> set:
    rsa = base64.b64decode(r["id"] + "=" * (-len(r["id"]) % 4)).hex().upper()
    ed = re.search(r"(?m)^id ed25519 (\S+)", md)
    return {rsa} | ({"ed25519:" + ed.group(1)} if ed else set())


def choose(routers, mds, n=N_RELAYS, rng=None):
    """Bandwidth-weighted sample of fast, stable relays: one per /16, no two in one family."""
    rng = rng or random.SystemRandom()
    pool = [r for r in routers if NEED <= r["flags"] and r.get("md") in mds and r["bw"] > 0
            and "HSRend=" in r["pr"] and ":" not in r["ip"]]
    chosen, nets, fams, ids = [], set(), set(), set()
    while pool and len(chosen) < n:
        r = rng.choices(pool, weights=[x["bw"] for x in pool])[0]
        pool.remove(r)
        md = mds[r["md"]]
        net = ipaddress.ip_network(r["ip"] + "/16", strict=False)
        mine, fam = _ids(r, md), _family(md)
        if net in nets or mine & fams or fam & ids:
            continue
        chosen.append(r)
        nets.add(net)
        fams |= fam
        ids |= mine
    return chosen


def descriptor(onion: str, cookie: Path, control=("127.0.0.1", 9051)) -> str:
    """The service's current descriptor, from our Tor's control port (cookie auth)."""
    addr = onion.strip().removesuffix(".onion")
    with socket.create_connection(control, timeout=20) as s:
        f = s.makefile("rwb")
        f.write(f"AUTHENTICATE {cookie.read_bytes().hex()}\r\n"
                f"GETINFO hs/service/desc/id/{addr}\r\nQUIT\r\n".encode())
        f.flush()
        lines = f.read().decode(errors="replace").split("\r\n")
    if not lines or not lines[0].startswith("250"):
        raise RuntimeError(f"control port: {lines[:1]}")
    try:
        start = next(i for i, l in enumerate(lines) if l.startswith("250+hs/service/desc/id/")) + 1
    except StopIteration:
        raise RuntimeError("tor has no descriptor for the service yet: " + " ".join(lines[1:3])) from None
    body = []
    for line in lines[start:]:
        if line == ".":
            break
        body.append(line[1:] if line.startswith("..") else line)  # dot-unescape
    return "\n".join(body) + "\n"


def build(tor_data: Path, onion: str, n=N_RELAYS, rng=None) -> dict:
    tor_data = Path(tor_data)
    text = (tor_data / "cached-microdesc-consensus").read_text(errors="replace")
    header, blocks, footer, sigs = split_consensus(text)
    routers = [parse_router(b) for b in blocks]
    mds = read_mds([tor_data / "cached-microdescs", tor_data / "cached-microdescs.new"])
    chosen = choose(routers, mds, n, rng)
    if len(chosen) < 12:
        raise RuntimeError(f"only {len(chosen)} usable relays with microdescriptors")
    keep = {id(r) for r in chosen}
    # consensus order (by identity) is part of the format: keep it
    body = "".join(r["block"] for r in routers if id(r) in keep)
    return {
        "v": 1,
        "c": header + body + footer + sigs[0],  # one (now unverifiable) signature: the parser wants one
        "m": "".join(mds[r["md"]] for r in chosen),
        "d": descriptor(onion, tor_data / "control_auth_cookie"),
    }


def encode(data: dict) -> str:
    return base64.b64encode(gzip.compress(json.dumps(data, separators=(",", ":")).encode(), 9, mtime=0)).decode()
