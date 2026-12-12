#!/usr/bin/env python3
"""Publish the board's clearnet entry layers (all network traffic goes over Tor).

  keygen     create the throwaway Nostr publisher key   (data/publisher.key)
  bundle     build dist/app.html (onion address, WASM Tor client glue + its hash baked in)
             and dist/veil-tor.wasm.gz (the in-browser Tor client, from scripts/build_wasm.sh)
  upload     upload both blobs to Blossom mirrors (BUD-02, kind:24242 auth)
  announce   sign + broadcast the kind:10063 mirror list to Nostr relays
  fast       sign + broadcast the shortcut for in-browser visitors (kind:30078, tools/fastdir.py)
  stub       build dist/stub.html + dist/loader.html + the fragment entry link
  entry      host stub.html + loader.html on the mirrors that render HTML (entry links)
  publish    bundle -> upload -> announce -> stub -> entry
  short      shorten the entry link with several URL shorteners (writes LINKS.md)
  forget     delete old builds from the mirrors (BUD-02 DELETE)
  probe      read-only check of which relays / mirrors in the config respond
  discover   find candidate relays / Blossom servers from what Nostr users publish
             (kind:10002, kind:10063), probe them over Tor; --write updates the config

Config: tools/publish.json (relays, blossom servers, loader URL).
Everything is sent through Tor (SOCKS 127.0.0.1:9050).
"""
import argparse
import asyncio
import base64
import gzip
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import zlib
from urllib.parse import quote

import aiohttp
from aiohttp_socks import ProxyConnector

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import nostr  # noqa: E402
import fastdir  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
KEYFILE = ROOT / "data" / "publisher.key"
TOR = "socks5://127.0.0.1:9050"


def load_cfg(path):
    return json.loads(pathlib.Path(path).read_text())


def session(args, urls, isolate=None, total=120):
    """isolate: a label; Tor builds separate circuits per SOCKS username (IsolateSOCKSAuth),
    so per-server labels spread uploads over many circuits and keep exits from linking them."""
    timeout = aiohttp.ClientTimeout(total=total, sock_connect=90)
    url = TOR if isolate is None else TOR.replace("://", f"://{re.sub(r'[^a-z0-9]', '', isolate.lower())[:40]}{os.getpid()}:x@")
    return aiohttp.ClientSession(connector=ProxyConnector.from_url(url, rdns=True), timeout=timeout)


def seckey():
    if not KEYFILE.exists():
        sys.exit("no publisher key: run `veilctl.py keygen` first")
    return bytes.fromhex(KEYFILE.read_text().strip())


# ---------------------------------------------------------------- commands

def cmd_keygen(args, cfg):
    if KEYFILE.exists() and not args.force:
        sk = seckey()
        print("publisher key already exists (use --force to replace it)")
    else:
        KEYFILE.parent.mkdir(exist_ok=True)
        while True:
            sk = os.urandom(32)
            if 1 <= int.from_bytes(sk, "big") < nostr.N:
                break
        fd = os.open(KEYFILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, sk.hex().encode() + b"\n")
        os.close(fd)
        print(f"wrote {KEYFILE} (keep it secret, back it up offline)")
    pk = nostr.pubkey(sk)
    print("npub :", nostr.npub(pk))
    print("hex  :", pk.hex())


PKG = ROOT / "build/veil-tor-pkg"


def cmd_bundle(args, cfg, mirrors=None):
    """mirrors: servers known to hold the WASM blob (baked in as the app's fallback list)."""
    onion = (ROOT / "tor/hs/app/hostname").read_text().strip()
    html = (ROOT / "web/app.html").read_text()
    for ph in ("__VEIL_ONION__", "__VEIL_WASM__", "__VEIL_MIRRORS__", "<!--VEIL_TOR_GLUE-->"):
        if ph not in html:
            sys.exit(f"web/app.html has no {ph} placeholder")
    if not (PKG / "veil_tor_bg.wasm").exists():
        sys.exit("no WASM Tor client: run scripts/build_wasm.sh first")
    DIST.mkdir(exist_ok=True)
    # the Tor client travels gzipped (about a third of the size) and is pinned by hash
    gz = gzip.compress((PKG / "veil_tor_bg.wasm").read_bytes(), compresslevel=9, mtime=0)
    w = hashlib.sha256(gz).hexdigest()
    (DIST / "veil-tor.wasm.gz").write_bytes(gz)
    glue = (PKG / "veil_tor.js").read_text()
    if re.search(r"</script|<!--", glue, re.I):
        sys.exit("wasm-bindgen glue cannot be inlined safely")
    if mirrors is None:
        wf = DIST / "wasm-mirrors.json"
        mirrors = json.loads(wf.read_text()) if wf.exists() and (DIST / "veil-tor.sha256").exists() \
            and (DIST / "veil-tor.sha256").read_text().strip() == w else cfg["blossom"]
    mirrors = ",".join(u.rstrip("/") for u in mirrors if re.match(r"^https://[^/]+/?$", u))
    out = (html.replace("__VEIL_ONION__", onion).replace("__VEIL_WASM__", w)
           .replace("__VEIL_MIRRORS__", mirrors)
           .replace("<!--VEIL_TOR_GLUE-->", "<script>\n" + glue + "\n</script>")).encode()
    (DIST / "veil-tor.sha256").write_text(w + "\n")
    (DIST / "app.html").write_bytes(out)
    h = hashlib.sha256(out).hexdigest()
    (DIST / "app.sha256").write_text(h + "\n")
    print(f"dist/veil-tor.wasm.gz  {len(gz)} bytes  sha256 {w}")
    print(f"dist/app.html  {len(out)} bytes  sha256 {h}")
    return h


BLOBS = [("app.html", "text/html", ".html"), ("veil-tor.wasm.gz", "application/octet-stream", ""),
         ("stub.html", "text/html", ".html"), ("loader.html", "text/html", ".html")]
PAYLOAD = ["veil-tor.wasm.gz", "app.html"]


async def _put(s, server, sk, data, ctype, ext, name):
    """BUD-02 upload, then read it back: the mirror counts only if it serves the same bytes with CORS."""
    h = hashlib.sha256(data).hexdigest()
    auth = nostr.make_event(sk, 24242, [["t", "upload"], ["x", h], ["expiration", str(int(time.time()) + 600)]],
                            f"Upload {name}")
    hdr = {"Authorization": "Nostr " + base64.b64encode(json.dumps(auth).encode()).decode(),
           "Content-Type": ctype, "X-SHA-256": h}
    async with s.head(f"{server}/{h}{ext}") as r:
        exists = r.status == 200
    if not exists:
        async with s.put(server + "/upload", data=data, headers=hdr) as r:
            body = await r.text()
            if r.status not in (200, 201):
                raise RuntimeError(f"{name}: HTTP {r.status} {body[:120]}")
    async with s.get(f"{server}/{h}{ext}") as r:
        got = await r.read()
        cors = r.headers.get("access-control-allow-origin")
    if hashlib.sha256(got).hexdigest() != h:
        raise RuntimeError(f"{name}: stored but served different bytes")
    if cors not in ("*",):
        raise RuntimeError(f"{name}: no CORS header, browsers cannot fetch it")


async def _upload(args, cfg, names=None, servers=None):
    blobs = [((DIST / n).read_bytes(), t, e, n) for n, t, e in BLOBS if names is None or n in names]
    servers = servers if servers is not None else cfg["blossom"]
    sk = seckey()
    ok = []
    sem = asyncio.Semaphore(8)

    async def one(server):
        server = server.rstrip("/")
        async with sem:
            for attempt in (1, 2):  # a fresh circuit (new isolation label) on the second try
                try:
                    async with session(args, [server], isolate=f"{server}{attempt}", total=300) as s:
                        for data, ctype, ext, name in blobs:
                            await _put(s, server, sk, data, ctype, ext, name)
                    ok.append(server)
                    return print(f"  ok {server}")
                except RuntimeError as e:  # the server answered: no point retrying
                    return print(f"  x {server}: {e}")
                except Exception as e:  # noqa: BLE001
                    if attempt == 2:
                        print(f"  x {server}: {type(e).__name__} {e}")
    await asyncio.gather(*(one(b) for b in servers), return_exceptions=True)
    return [u.rstrip("/") for u in servers if u.rstrip("/") in ok]  # keep config order


def cmd_upload(args, cfg):
    ok = asyncio.run(_upload(args, cfg, names=PAYLOAD))
    print(f"{len(ok)}/{len(cfg['blossom'])} mirrors hold the bundle")
    (DIST / "mirrors.json").write_text(json.dumps(ok, indent=1))
    return ok


def cmd_forget(args, cfg):
    """Delete superseded builds of the Tor client from every mirror (BUD-02 DELETE, signed by
    the publisher key). Old builds are found in the upload lists of the mirrors that offer one
    (GET /list/<pubkey>, signed when asked); then every mirror is asked to delete each of them,
    lists or not. Only octet-stream blobs over 300 kB that aren't the current build count: the
    page, the entry stubs and the current build are never touched. Extra hashes can be named."""
    keep = {(DIST / "veil-tor.sha256").read_text().strip(), (DIST / "app.sha256").read_text().strip()}
    sk = seckey()
    pub = nostr.pubkey(sk).hex()
    servers = [u.rstrip("/") for u in cfg["blossom"]]
    old = set(h for h in (args.hashes or []) if re.fullmatch(r"[0-9a-f]{64}", h)) - keep

    def auth(t, h=None):
        tags = [["t", t], ["expiration", str(int(time.time()) + 600)]] + ([["x", h]] if h else [])
        ev = nostr.make_event(sk, 24242, tags, f"{t} old build")
        return {"Authorization": "Nostr " + base64.b64encode(json.dumps(ev).encode()).decode()}

    async def listing(server):
        try:
            async with session(args, [server], isolate="list" + server, total=120) as s:
                for hdr in ({}, auth("list")):
                    async with s.get(f"{server}/list/{pub}", headers=hdr) as r:
                        if r.status == 200:
                            for b in await r.json(content_type=None):
                                if isinstance(b, dict) and b.get("sha256") not in keep and int(b.get("size") or 0) > 300_000 \
                                        and "html" not in (b.get("type") or ""):
                                    old.add(b["sha256"])
                            return
        except Exception:  # noqa: BLE001
            pass

    async def delete(server):
        gone = 0
        try:
            async with session(args, [server], isolate="forget" + server, total=300) as s:
                for h in sorted(old):
                    async with s.delete(f"{server}/{h}", headers=auth("delete", h)) as r:
                        gone += r.status in (200, 204)
                    async with s.head(f"{server}/{h}") as r:
                        left = r.status == 200
                    if left:
                        print(f"  !  {server} still serves {h[:12]}")
            print(f"  ok {server}: deleted {gone}")
        except Exception as e:  # noqa: BLE001
            print(f"  x  {server}: {type(e).__name__} {e}")

    async def run():
        await asyncio.gather(*(asyncio.wait_for(listing(u), 150) for u in servers), return_exceptions=True)
        print(f"{len(old)} old build(s): " + " ".join(h[:12] for h in sorted(old)))
        await asyncio.gather(*(asyncio.wait_for(delete(u), 400) for u in servers), return_exceptions=True)
    asyncio.run(run())


MAX_MIRRORS = 10  # Blossom servers named in the signed list: page hosts first, then app mirrors
MIN_PAGE_HOSTS = 5  # hosts the itty link can hop to; below this, discover more (veilctl discover)


def operator(url):
    """Who runs a host, roughly: its registrable domain (relay.primal.net and premium.primal.net
    are one company, so one takedown or outage hits both)."""
    host = re.sub(r"^\w+://", "", url).split("/")[0].split(":")[0].lower()
    parts = host.split(".")
    n = 3 if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "ac", "gov", "edu") and len(parts[-1]) == 2 else 2
    return ".".join(parts[-n:])


def diverse(urls):
    """Same order, but one host per operator first and the second ones after: a list cut to its
    first N then spreads over as many independent operators as it can."""
    seen, first, later = set(), [], []
    for u in urls:
        (later if operator(u) in seen else first).append(u)
        seen.add(operator(u))
    return first + later


async def _serves_page(args, servers, h):
    """Servers that serve <h>.html as a normal web page: text/html, no sandbox CSP, no forced
    download. Only these can host the entry page the itty.bitty link moves the tab to."""
    good = []

    async def check(server):
        try:
            async with session(args, [server], isolate="chk" + server) as s, s.get(f"{server}/{h}.html") as r:
                csp, disp = r.headers.get("content-security-policy", ""), r.headers.get("content-disposition", "")
                if r.status == 200 and r.headers.get("content-type", "").startswith("text/html") \
                        and "sandbox" not in csp and "attachment" not in disp:
                    good.append(server)
        except Exception:  # noqa: BLE001
            pass
    await asyncio.gather(*(check(u) for u in servers))
    return [u for u in servers if u in good]


async def _readback(args, relays, ev):
    """Relays that hand the event back, fastest first: the stub carries only the best few."""
    found = {}
    async with session(args, relays) as s:
        async def one(relay):
            t0 = time.time()
            try:
                async with s.ws_connect(relay) as ws:
                    await ws.send_str(json.dumps(["REQ", "r", {"ids": [ev["id"]]}]))
                    async for m in ws:
                        d = json.loads(m.data)
                        if d[0] == "EVENT" and d[2].get("id") == ev["id"]:
                            found[relay] = time.time() - t0
                            return
                        if d[0] in ("EOSE", "CLOSED"):
                            return
            except Exception:  # noqa: BLE001
                pass
        await asyncio.gather(*(asyncio.wait_for(one(r), 45) for r in relays), return_exceptions=True)
    # temporary relays (temp.*) drop events: never bake them into a link
    return [r for r in sorted(found, key=found.get) if not re.match(r"^wss://temp\.", r)]


async def _announce(args, cfg, servers, web=()):
    # "server": BUD-03 mirror list. "web": the subset that can host the entry page (our own tag)
    # "app": SHA-256 of app.html. The stub reads it from here (signed), so updating the app
    # never changes the entry links.
    app = (DIST / "app.sha256").read_text().strip()
    ev = nostr.make_event(seckey(), 10063, [["server", u] for u in servers] + [["web", u] for u in web] + [["app", app]])
    accepted = []
    async with session(args, cfg["relays"]) as s:
        async def one(relay):
            try:
                async with s.ws_connect(relay, heartbeat=30) as ws:
                    await ws.send_str(json.dumps(["EVENT", ev]))
                    async for m in ws:
                        d = json.loads(m.data)
                        if d[0] == "OK" and d[1] == ev["id"]:
                            (accepted.append(relay) if d[2] else None)
                            return print(f"  {'ok' if d[2] else 'x '} {relay} {d[3] if len(d) > 3 else ''}")
            except Exception as e:  # noqa: BLE001
                print(f"  x {relay}: {type(e).__name__} {e}")
        # one slow relay must not cancel the others
        await asyncio.gather(*(asyncio.wait_for(one(r), 60) for r in cfg["relays"]), return_exceptions=True)
    return ev, accepted


def cmd_announce(args, cfg):
    mf, wf = DIST / "mirrors.json", DIST / "web.json"
    servers = (json.loads(mf.read_text()) if mf.exists() else cfg["blossom"])[:MAX_MIRRORS]
    web = [u for u in (json.loads(wf.read_text()) if wf.exists() else []) if u in servers]
    if not servers:
        sys.exit("no working mirrors to announce")
    ev, ok = asyncio.run(_announce(args, cfg, servers, web))
    print(f"kind:10063 {ev['id'][:16]}… ({len(servers)} mirrors, {len(web)} can host pages) accepted by {len(ok)}/{len(cfg['relays'])} relays")
    if not ok:
        sys.exit("no relay accepted the mirror list")
    # the stub only needs relays that really hand the event back; fastest first
    back = diverse(asyncio.run(_readback(args, ok, ev)))
    print(f"  {len(back)} relays return it; the stub carries the fastest {min(len(back), MAX_STUB_RELAYS)}")
    (DIST / "relays.json").write_text(json.dumps(back or [r for r in cfg["relays"] if r in ok], indent=1))


async def _send(args, relays, ev):
    """Publish one event; -> relays that accepted it."""
    accepted = []
    async with session(args, relays) as s:
        async def one(relay):
            try:
                async with s.ws_connect(relay, heartbeat=30) as ws:
                    await ws.send_str(json.dumps(["EVENT", ev]))
                    async for m in ws:
                        d = json.loads(m.data)
                        if d[0] == "OK" and d[1] == ev["id"]:
                            return d[2] and accepted.append(relay)
            except Exception:  # noqa: BLE001
                pass
        await asyncio.gather(*(asyncio.wait_for(one(r), 60) for r in relays), return_exceptions=True)
    return accepted


def cmd_fast(args, cfg):
    """Refresh the signed shortcut for in-browser visitors (see tools/fastdir.py). Cheap to run
    often: republishes only when the consensus or the service descriptor changed, or hourly."""
    tor_data, onion = ROOT / "tor/data", (ROOT / "tor/hs/app/hostname").read_text().strip()
    state_f = DIST / "fast.json"
    state = json.loads(state_f.read_text()) if state_f.exists() else {}
    data = fastdir.build(tor_data, onion)
    va = re.search(r"(?m)^valid-after (.+)$", data["c"]).group(1)
    rev = re.search(r"(?m)^revision-counter (\d+)$", data["d"]).group(1)
    if not args.force and state.get("valid_after") == va and state.get("rev") == rev \
            and time.time() - state.get("at", 0) < 3300:
        return print(f"fast data unchanged (consensus {va}, descriptor {rev})")
    content = fastdir.encode(data)
    now = int(time.time())
    ev = nostr.make_event(seckey(), 30078, [["d", fastdir.D_TAG], ["expiration", str(now + 4 * 3600)]], content, now)
    rf = DIST / "relays.json"
    relays = list(dict.fromkeys((json.loads(rf.read_text()) if rf.exists() else []) + cfg["relays"]))
    ok = asyncio.run(_send(args, relays, ev))
    stub = json.loads(rf.read_text())[:MAX_STUB_RELAYS] if rf.exists() else []
    print(f"fast data {len(content)} bytes (consensus {va}, descriptor {rev}): accepted by {len(ok)}/{len(relays)} relays,"
          f" {len([r for r in stub if r in ok])}/{len(stub)} of the stub's")
    if ok:
        state_f.write_text(json.dumps({"valid_after": va, "rev": rev, "at": now, "id": ev["id"], "relays": len(ok)}))


def minify(js_html: str) -> str:
    """terser (build/minify, installed with npm) when present, else just drop comments/indent."""
    node, tool = ROOT / "build/node/bin/node", ROOT / "tools/minify.mjs"
    if node.exists() and (ROOT / "build/minify/node_modules/terser").exists():
        r = subprocess.run([str(node), str(tool)], input=js_html, capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout
        print("terser failed, falling back:", r.stderr[:200])
    out = []
    for line in js_html.splitlines():
        t = line.strip()
        if not t or t.startswith("//"):
            continue
        out.append(t)
    return "\n".join(out)


MAX_STUB_RELAYS = 12  # fast relays from different operators: any one can hand over the list


def build_stub(cfg, hop=(), self_hash=""):
    """hop/self_hash: https hosts holding a copy of the plain stub, and its SHA-256. Set only in the
    itty.bitty variant: that host renders pages in a data: frame (not a secure context), so the
    stub moves the tab to a hash-checked copy of itself on one of those hosts."""
    pk = nostr.pubkey(seckey()).hex()
    rf = DIST / "relays.json"
    relays = (json.loads(rf.read_text()) if rf.exists() else cfg["relays"])[:MAX_STUB_RELAYS]
    stub = (ROOT / "web/stub.html").read_text()
    for k, v in {"__PK__": pk, "__RELAYS__": json.dumps(relays, separators=(",", ":")),
                 "__HOP__": json.dumps(list(hop), separators=(",", ":")), "__SELF__": self_hash}.items():
        stub = stub.replace(k, v)
    return minify(stub), len(relays)


def itty_link(raw: bytes) -> str:
    # itty.bitty.site: "#title/<base64 zlib>"
    return "https://itty.bitty.site/#veil/" + base64.b64encode(zlib.compress(raw, 9)).decode()


def cmd_stub(args, cfg):
    stub, n = build_stub(cfg)
    (DIST / "stub.html").write_text(stub)
    (DIST / "loader.html").write_text((ROOT / "web/loader.html").read_text())
    raw = stub.encode()
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    frag = base64.urlsafe_b64encode(c.compress(raw) + c.flush()).decode().rstrip("=")
    # "itty" is replaced by the hopping variant once `entry` has hosted the plain stub
    links = {"loader": cfg.get("loader_url", "https://YOUR-STATIC-HOST/loader.html") + "#" + frag,
             "itty": itty_link(raw)}
    (DIST / "entry-link.txt").write_text(links["loader"] + "\n")
    (DIST / "entry-links.json").write_text(json.dumps(links, indent=1))
    print(f"dist/stub.html  {len(raw)} bytes, {n} relays, ~{len(frag) * 3 // 4} bytes compressed")
    for k, v in links.items():
        print(f"  {k:7s} link: {len(v)} chars")


async def _host_entry(args, cfg, servers):
    """Put the stub + fragment loader on the mirrors that serve HTML as a normal page
    (text/html, no sandbox CSP, no forced download): a disposable static host for the entry."""
    up = await _upload(args, cfg, names=["stub.html", "loader.html"], servers=servers)
    hs = hashlib.sha256((DIST / "stub.html").read_bytes()).hexdigest()
    return await _serves_page(args, up, hs)


def cmd_publish(args, cfg):
    # 1. the WASM Tor client first, so the app can name the mirrors that really hold it
    cmd_bundle(args, cfg)
    print("uploading the WASM Tor client")
    wasm_ok = asyncio.run(_upload(args, cfg, names=["veil-tor.wasm.gz"]))
    if not wasm_ok:
        sys.exit("no mirror accepted the WASM Tor client")
    (DIST / "wasm-mirrors.json").write_text(json.dumps(wasm_ok, indent=1))
    # 2. the app, with that list baked in, to the same servers
    cmd_bundle(args, cfg, mirrors=wasm_ok)
    print("uploading the app")
    ok = asyncio.run(_upload(args, cfg, names=["app.html"], servers=wasm_ok))
    print(f"{len(ok)}/{len(cfg['blossom'])} mirrors hold the bundle")
    if not ok:
        sys.exit("no mirror accepted the upload; not announcing")
    # 5-8 mirrors in the signed list, the ones that can also host the entry page first
    web = diverse(asyncio.run(_serves_page(args, ok, (DIST / "app.sha256").read_text().strip())))
    ok = (web + diverse([u for u in ok if u not in web]))[:MAX_MIRRORS]
    pages = [u for u in web if u in ok]
    print(f"page hosts: {len(pages)} ({len(set(map(operator, pages)))} operators): {', '.join(pages)}")
    if len(pages) < MIN_PAGE_HOSTS:
        print(f"warning: only {len(pages)} hosts can serve the entry page (want {MIN_PAGE_HOSTS}+): run `veilctl discover --write`")
    if len(ok) < 5:
        print(f"warning: only {len(ok)} mirrors hold the bundle (aim for 5-8)")
    (DIST / "mirrors.json").write_text(json.dumps(ok, indent=1))
    (DIST / "web.json").write_text(json.dumps([u for u in web if u in ok], indent=1))
    # 3. signed mirror list (names the app's hash) -> relays
    cmd_announce(args, cfg)
    # 4. entry stub + links, 5. entry page on HTML-serving mirrors. The stub holds no app hash,
    # so the links stay the same across updates unless --new-link (or there is no stub yet).
    if args.new_link or not (DIST / "stub-itty.html").exists():
        cmd_stub(args, cfg)
        cmd_entry(args, cfg)
    else:
        web = json.loads((DIST / "web.json").read_text())
        kept = asyncio.run(_upload(args, cfg, names=["stub.html", "loader.html"], servers=web))
        print(f"entry links unchanged; entry page re-checked on {len(kept)} host(s)")


# URL shorteners for the ~4.7k-character itty link. Several, because each is one company that
# can disable a link after a complaint; the long link and the page hosts stay as backups.
# Left out: TinyURL (stores "#" as "%23", which breaks the link) and v.gd (shows browsers a
# preview page instead of redirecting).
BROWSER_UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"
async def _short_isgd(s, url, host):
    async with s.get(f"https://{host}/create.php?format=simple&url={quote(url, safe='')}") as r:
        return (await r.text()).strip()


async def _short_dagd(s, url, host):
    async with s.get(f"https://da.gd/s?url={quote(url, safe='')}") as r:
        return (await r.text()).strip()


async def _short_spoo(s, url, host):
    async with s.post("https://spoo.me/", data={"url": url}, headers={"Accept": "application/json"}) as r:
        return str((await r.json(content_type=None)).get("short_url", "")).replace("http://", "https://", 1)


SHORTENERS = [("is.gd", _short_isgd), ("da.gd", _short_dagd), ("spoo.me", _short_spoo)]


async def _shorten(args, url):
    """Short links for `url`, each made over its own Tor circuit and kept only if it redirects
    to exactly `url` (a shortener that re-encodes + / # would break the itty fragment)."""
    got = {}

    async def target(name, short, attempt):
        async with session(args, [short], isolate=f"check{name}{attempt}", total=60) as s, \
                s.get(short, allow_redirects=False, headers={"User-Agent": BROWSER_UA}) as r:  # as a phone would
            return r.headers.get("location", "")

    async def one(name, make):
        try:
            async with session(args, [f"https://{name}"], isolate="short" + name, total=90) as s:
                short = await make(s, url, name)
            if not re.fullmatch(r"https://[\w.-]+/[\w-]+", short or ""):
                return print(f"  x  {name}: {str(short)[:80]}")
            loc = await target(name, short, 1)
            if not loc:  # a rate-limit or interstitial page on that exit: ask once more elsewhere
                loc = await target(name, short, 2)
            if loc != url:
                return print(f"  x  {name}: {short} points somewhere else ({loc[:50] or 'no redirect'})")
            got[name] = short
            print(f"  ok {name}: {short}")
        except Exception as e:  # noqa: BLE001
            print(f"  x  {name}: {type(e).__name__} {e}")
    await asyncio.gather(*(asyncio.wait_for(one(n, f), 200) for n, f in SHORTENERS), return_exceptions=True)
    return [got[n] for n, _ in SHORTENERS if n in got]


def write_links_md(links):
    """LINKS.md: what to hand out, short links first."""
    onion = (ROOT / "tor/hs/app/hostname")
    out = ["# veil links", "", "## Short links (any one works; all open the itty link below)", ""]
    out += [f"- {u}" for u in links.get("itty_short", [])] or ["- (none yet: run `veilctl short`)"]
    out += ["", "## Main link (itty.bitty: the page lives in the link, nothing to take down)", "", links.get("itty", ""), "",
            "## Backups: the same entry page on independent hosts (any one is enough)", ""]
    out += [f"- {u}" for u in links.get("blossom_stub", [])]
    if onion.exists():
        out += ["", "## Tor Browser (safest)", "", f"http://{onion.read_text().strip()}"]
    (ROOT / "LINKS.md").write_text("\n".join(out) + "\n")


def cmd_short(args, cfg):
    links = json.loads((DIST / "entry-links.json").read_text())
    print(f"shortening the itty link ({len(links['itty'])} chars)")
    links["itty_short"] = asyncio.run(_shorten(args, links["itty"]))
    (DIST / "entry-links.json").write_text(json.dumps(links, indent=1))
    write_links_md(links)
    print(f"{len(links['itty_short'])}/{len(SHORTENERS)} short links; LINKS.md updated")
    if not links["itty_short"]:
        sys.exit("no shortener worked")


def cmd_entry(args, cfg):
    servers = json.loads((DIST / "mirrors.json").read_text())
    hosts = asyncio.run(_host_entry(args, cfg, servers))
    links = json.loads((DIST / "entry-links.json").read_text())
    hs = hashlib.sha256((DIST / "stub.html").read_bytes()).hexdigest()
    hl = hashlib.sha256((DIST / "loader.html").read_bytes()).hexdigest()
    frag = links["loader"].split("#", 1)[1]
    links["blossom_stub"] = [f"{h}/{hs}.html" for h in hosts]
    links["blossom_loader"] = [f"{h}/{hl}.html#{frag}" for h in hosts]
    if hosts:
        links["blossom"] = links["blossom_stub"][0]
        itty, _ = build_stub(cfg, hop=hosts, self_hash=hs)
        (DIST / "stub-itty.html").write_text(itty)
        links["itty"] = itty_link(itty.encode())
        links.pop("itty_short", None)  # short links point at the previous itty link
        print(f"  itty link: {len(links['itty'])} chars (hops to the stub on {len(hosts)} host(s))")
    (DIST / "entry-links.json").write_text(json.dumps(links, indent=1))
    print(f"entry page hosted on {len(hosts)} mirror(s): {', '.join(hosts) or 'none'}")
    if hosts:  # a new itty link: shorten it right away
        cmd_short(args, cfg)


async def _probe(args, cfg):
    async with session(args, cfg["relays"] + cfg["blossom"]) as s:
        async def relay(u):
            t0 = time.time()
            try:
                async with s.ws_connect(u) as ws:
                    await ws.send_str(json.dumps(["REQ", "p", {"kinds": [10063], "limit": 1}]))
                    async for m in ws:
                        if json.loads(m.data)[0] in ("EOSE", "EVENT"):
                            return print(f"  ok relay  {u}  {time.time() - t0:.1f}s")
            except Exception as e:  # noqa: BLE001
                print(f"  x  relay  {u}  {type(e).__name__}")

        async def blossom(u):
            try:
                async with s.head(u.rstrip("/") + "/upload") as r:
                    print(f"  {'ok' if r.status < 500 else 'x '} mirror {u}  HTTP {r.status}")
            except Exception as e:  # noqa: BLE001
                print(f"  x  mirror {u}  {type(e).__name__}")
        await asyncio.gather(*(asyncio.wait_for(relay(u), 60) for u in cfg["relays"]),
                             *(asyncio.wait_for(blossom(u), 60) for u in cfg["blossom"]), return_exceptions=True)


async def _discover(args, cfg):
    """Rank relays / Blossom servers by how many users list them, then probe each over Tor."""
    norm = lambda u: u.strip().rstrip("/").lower()  # noqa: E731
    rcount, bcount = {}, {}
    sem = asyncio.Semaphore(24)
    async with session(args, ["wss://x"]) as s:
        async def harvest(relay):
            try:
                async with sem, s.ws_connect(relay, heartbeat=30) as ws:
                    await ws.send_str(json.dumps(["REQ", "a", {"kinds": [10002], "limit": 1500}]))
                    await ws.send_str(json.dumps(["REQ", "b", {"kinds": [10063], "limit": 1500}]))
                    eose = 0
                    async for m in ws:
                        d = json.loads(m.data)
                        if d[0] == "EOSE":
                            eose += 1
                            if eose == 2:
                                break
                        elif d[0] == "EVENT":
                            ev = d[2]
                            for t in ev.get("tags", []):
                                if ev["kind"] == 10002 and len(t) > 1 and t[0] == "r" and (len(t) == 2 or t[2] == "write"):
                                    u = norm(t[1])
                                    if re.match(r"^wss://[a-z0-9.-]+(:\d+)?(/[\w./-]*)?$", u) and ".onion" not in u:
                                        rcount.setdefault(u, set()).add(ev["pubkey"])
                                if ev["kind"] == 10063 and len(t) > 1 and t[0] == "server":
                                    u = norm(t[1])
                                    if re.match(r"^https://[a-z0-9.-]+(:\d+)?$", u):
                                        bcount.setdefault(u, set()).add(ev["pubkey"])
            except Exception as e:  # noqa: BLE001
                print(f"  (harvest {relay}: {type(e).__name__})")
        await asyncio.gather(*(asyncio.wait_for(harvest(r), 90) for r in cfg["relays"][:12]), return_exceptions=True)
        rel = sorted(rcount, key=lambda u: -len(rcount[u]))[: args.top]
        blo = sorted(bcount, key=lambda u: -len(bcount[u]))[: args.top // 2]
        print(f"candidates: {len(rcount)} relays, {len(bcount)} blossom servers (probing top {len(rel)} / {len(blo)})")

        good_r, good_b = {}, {}

        async def relay_once(u):
            t0 = time.time()
            async with s.ws_connect(u, heartbeat=30) as ws:
                await ws.send_str(json.dumps(["REQ", "p", {"kinds": [10063], "limit": 1}]))
                async for m in ws:
                    if json.loads(m.data)[0] in ("EOSE", "EVENT"):
                        good_r[u] = time.time() - t0
                        return

        async def relay(u):
            async with sem:  # time only the probe itself, not the wait for a slot
                try:
                    await asyncio.wait_for(relay_once(u), 40)
                except Exception:  # noqa: BLE001
                    pass

        sizes = [(DIST / n).stat().st_size if (DIST / n).exists() else 2_000_000 for n in ("app.html", "veil-tor.wasm.gz")]

        async def blossom_once(u):
            # BUD-06 upload requirements: would this server take our two blobs?
            res = []
            for (name, ctype, _), size in zip(BLOBS, sizes):
                hdr = {"X-SHA-256": "0" * 63 + "1", "X-Content-Length": str(size), "X-Content-Type": ctype}
                async with s.head(u + "/upload", headers=hdr) as r:
                    res.append((r.status, r.headers.get("X-Reason", "")[:60]))
            async with s.get(u + "/" + "0" * 64) as r:
                cors = r.headers.get("access-control-allow-origin")
            good_b[u] = (res, cors)

        async def blossom(u):
            async with sem:
                try:
                    await asyncio.wait_for(blossom_once(u), 60)
                except Exception as e:  # noqa: BLE001
                    good_b[u] = ([("ERR", type(e).__name__)], None)

        await asyncio.gather(*(relay(u) for u in rel), *(blossom(u) for u in blo), return_exceptions=True)
    relays = sorted(good_r, key=lambda u: (-len(rcount[u]), good_r[u]))
    print(f"\n{len(relays)}/{len(rel)} relays answer over Tor:")
    for u in relays:
        print(f"  {u:45s} users {len(rcount[u]):4d}  {good_r[u]:.1f}s")
    print("\nblossom servers (BUD-06 answers for app.html / wasm.gz, CORS):")
    usable = []
    for u in blo:
        res, cors = good_b.get(u) or ([("timeout", "")], None)
        # 401 = wants the upload auth we will send; 404/405 = no BUD-06 support. Only a real
        # upload (veilctl upload) proves a server works, so keep everything that answered.
        ok = all(isinstance(st, int) and st in (200, 401, 404, 405) for st, _ in res)
        if ok:
            usable.append(u)
        print(f"  {'+' if ok else '-'} {u:40s} users {len(bcount[u]):4d}  {res}  cors={cors}")
    if args.write:
        if len(relays) < 10 or not usable:
            sys.exit("too few answers; not overwriting the config")
        cfg["relays"] = relays[: args.keep]
        cfg["blossom"] = list(dict.fromkeys(usable + cfg["blossom"]))[: args.keep_blossom]
        pathlib.Path(args.config).write_text(json.dumps(cfg, indent=2) + "\n")
        print(f"\nwrote {len(cfg['relays'])} relays, {len(cfg['blossom'])} blossom servers to {args.config}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["keygen", "bundle", "upload", "announce", "stub", "entry", "publish", "forget", "short", "probe",
                                        "discover", "fast"])
    ap.add_argument("--config", default=str(ROOT / "tools/publish.json"))
    ap.add_argument("--force", action="store_true")
    ap.add_argument("hashes", nargs="*", help="forget: more SHA-256 hashes of old builds to delete")
    ap.add_argument("--new-link", action="store_true", help="publish: rebuild the stub (new entry links)")
    ap.add_argument("--write", action="store_true", help="discover: save the results to the config")
    ap.add_argument("--top", type=int, default=120, help="discover: candidates to probe")
    ap.add_argument("--keep", type=int, default=90, help="discover: relays to keep (announce narrows them)")
    ap.add_argument("--keep-blossom", type=int, default=30, help="discover: blossom servers to keep")
    args = ap.parse_args()
    cfg = load_cfg(args.config)
    {"keygen": cmd_keygen, "bundle": cmd_bundle, "upload": cmd_upload, "announce": cmd_announce, "entry": cmd_entry,
     "stub": cmd_stub, "publish": cmd_publish, "forget": cmd_forget, "short": cmd_short, "fast": cmd_fast, "probe": lambda a, c: asyncio.run(_probe(a, c)),
     "discover": lambda a, c: asyncio.run(_discover(a, c))}[args.command](args, cfg)


if __name__ == "__main__":
    main()
