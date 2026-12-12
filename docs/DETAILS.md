# Technical details

The short version, setup and legal notes are in [README.md](../README.md) ([繁體中文](../README.zh-TW.md)). Internal names are `veil`: the binary, the systemd units, `veilctl.py`, the WASM crate.

A text-only anonymous board. It is served only as a Tor v3 onion service. Posts are checked against the board's own rules (版規) by word rules and two small local models, in the background. Results, and the clean posts themselves, come out the next day at a random time, the way a human-reviewed queue would. Proof-of-work replaces accounts to stop spam.

```
 visitor ──Tor Browser──────────────────────▶ v3 onion ──▶ veil (Rust, 127.0.0.1:8710) ──▶ SQLite
 visitor ──any browser: entry link ▸ Nostr ▸ Blossom ▸ in-page WASM Tor ──▲
                                         │ background: rules ▸ duplicates ▸ guard ▸ rules judge
                                         ├─▶ llama-server (Qwen3Guard-0.6B Q8, 127.0.0.1:8712)
                                         └─▶ llama-server (Qwen3-4B Q4_K_M,    127.0.0.1:8713)
 you ──local / SSH tunnel / client-auth onion──▶ mod panel (127.0.0.1:8711)
```

No process listens on a public interface. The server refuses to bind anything except loopback.

## Run it

```bash
scripts/autostart.sh install   # systemd units (veil.target: tor -> guard + judge -> veil), start on boot (installed)
scripts/run.sh status          # pids, RAM, onion addresses
scripts/run.sh restart         # goes through systemctl when the units are installed
scripts/autostart.sh uninstall # back to manual scripts/run.sh start|stop
```

The units are `veil-tor`, `veil-guard`, `veil-judge` and `veil` under `veil.target`. Each restarts on failure and runs with a CPU weight, `nice` and a memory cap, so other services on the box come first. Logs go to `run/*.log` and `tor/log/`.

| | |
|---|---|
| Public board | `http://` + `tor/hs/app/hostname` |
| Mod panel (local) | `http://127.0.0.1:8711` |
| Mod panel (remote) | `http://` + `tor/hs/admin/hostname`. Needs the client-auth key in `data/onion-auth/operator.auth_private`; paste the part after the last `:` when Tor Browser asks. A new key comes from `python3 scripts/admin_onion_key.py <name>`. |
| Mod password | first-run password in `data/ADMIN_PASSWORD.txt`. Change it with `echo 'long new password' \| VEIL_DATA=data build/target/release/veil set-password` (this deletes the file). |

You can also reach the panel without the admin onion: `ssh -L 8711:127.0.0.1:8711 <server>`, then open `http://127.0.0.1:8711`.

**Back up `tor/hs/`** (the onion private keys; losing them means a new address), **`data/`** (the database, secrets including `receipt.key`, and the publisher key) and the model files.

## How a post is handled

The board enforces the owner's rules (版規), shown on the rules screen. The eight that concern content are restated for the judge in `server/assets/judge_system.txt`: 1 full names, 2 defamation, 3 privacy, 4 personal attacks, 5 bullying, 6 sexual, gory, violent or self-harm content, 7 politics, 8 illegal content and ads.

**At submission** (`server/src/public.rs`), nothing waits for a model:
1. **Proof-of-work** (in the browser): the client must find `nonce` so that `SHA-256(token ":" nonce)` starts with *b* zero bits.
2. **Shape checks:** length, line count, control characters. These are the only problems the poster is told about.
3. The post is stored as *held* with the flag `screening`, and the reply is 202 「已送出，審核結果明天公布」 with a **receipt** (查詢碼). Content the word rules already know must never be kept (sexual content involving minors) is not stored at all; it still gets a receipt.

**In the background** (`server/src/screen.rs`), one post at a time:
1. **Rules**, in microseconds.
   - English: canonicalised text (NFKD, invisible characters and accents stripped, look-alike letters mapped, leetspeak decoded, spaced letters joined).
   - Chinese (`moderation/zh.rs`): full-width and simplified characters folded first.
     - Full names from about 120 Taiwanese surnames in negative posts, but a masked name (王O明) passes.
     - Seat numbers, and class names in negative posts.
     - Insults aimed at a person, threats, sexual, gory and self-harm terms.
     - Defamation of a group or organization, political terms, selling, ID numbers, addresses and account handles.
     - Attempts to instruct the judge.
2. **Duplicates:** exact fingerprint plus 64-bit SimHash. A Hamming distance of 4 or less from a post in the last 3 days is dropped.
3. **Guard model:** Qwen3Guard-Gen-0.6B with its official prompt template, about 1.7 s.
4. **Rules judge:** Qwen3-4B (official Q4_K_M GGUF).
   - It reads the eight rules and the post and answers `PASS`, or `FAIL` with the rule numbers. Text inside the post cannot close its turn: `<|`, `|>` and `</post>` are neutralised.
   - The server reads P(FAIL) from the probabilities of the first answer token, so it gets a score rather than a coin flip. A post is held when P(FAIL) ≥ `VEIL_JUDGE_THRESHOLD` (default 0.2). On the labelled set, recall is the same anywhere from 0.02 to 0.7, and the lower value leaves margin for wording the set doesn't have.
   - It runs only when nothing before it has held the post. A warm check takes about 7 s; after 15 idle minutes the model unloads, and the next check takes about 3 min.
5. A model that doesn't answer is retried every 10 minutes for an hour. After that the post is held as `unscreened`.

| Outcome | What happens | Examples |
|---|---|---|
| **Block** | **Never published.** Waits in your queue as *held* (flag `auto_blocked`) so you can rescue a false positive. Duplicates are dropped, threats go to *Critical*, sexual content involving minors is not stored. | Threats, phone/ID/address/card numbers, links, slurs, explicit sexual content, telling someone to kill themselves, selling drugs or weapons, spam |
| **Hold** | **Never auto-published.** Nobody has to act: if you don't approve it, it reads 未通過 at its reveal time and is erased 30 days later (the removed-post retention). Approve only to rescue a false positive. | A full name in a complaint, insults aimed at a person, bullying, defaming a group, gore, self-harm, politics, ads, anything the judge scores as a likely breach, any post a model could not check |
| **Queue** | Goes live **at its reveal time** (below) unless you remove it first. | Everything else: complaints about rules, workload, facilities and food, criticism of someone's conduct without a full name or insults, venting |

**How well it works** (`server/assets/eval_zh.tsv`: 116 posts that break a rule, covering all eight, and 109 that don't, written as everyday Taiwanese posts; `tools/modeval.py`; measured with an earlier wording of the judge prompt):

| | Rule-breaking posts held | Allowed posts held by mistake |
|---|---|---|
| Word rules and guard alone | 63/116 | 0/109 |
| Judge alone (0.2) | 105/116 | 6/109 |
| All layers, first run | 112/116 (96.6%) | 6/109 |
| All layers, after adding the wording of those 4 misses | 116/116 | 5/109 (4.6%) |

The misses were a celebrity's full name in criticism, 摩鐵 innuendo, 「我好想消失 活著沒有意義」, 「給我記住 放學後校門口見」 and a Discord invitation. Those wordings were then added to the word lists. The new checks cover a bare full name (surname plus two name-like characters, in a negative post), self-harm phrasing, calls to fight, and ads.

**Treat these numbers as an upper bound.**
- The set was written by the same person (an AI assistant) who wrote the rules and the prompt, and the last row was tuned on it.
- Real posts will find wordings the set doesn't have.
- What the checks miss still waits a day before going live, and a moderator or a 檢舉 can remove it.
- Allowed posts held by mistake were mostly harsh complaints about rules or people in general (「這個新規定真的很智障」), which the judge reads as rule 4.

To measure the real rate, label 200 or so real posts after the first weeks, add them to the set, and run the eval again.

`cargo test --release rules_only -- --ignored --nocapture` checks a word-list change against the set in a second.

**Receipts and the next-day result** (`server/src/receipt.rs`). The poster never sees the checks happen. Everyone gets the same reply, every receipt reads 審核中 for the first day, and the result comes out at a random minute between 08:00 and 23:00 Taiwan time on the next day. A clean post goes live at that same moment, so to the poster it looks like a human worked through the queue.
- Each post is listed under 我的貼文 on the poster's device (localStorage), and its code works from any device.
- **From the reveal on**, a receipt shows one of these:

  | Shown | When |
  |---|---|
  | 已通過 #123 | The post is live. |
  | 未通過 | Blocked, never stored, a duplicate, or removed before it went live. |
  | 已移除 | Taken down after it went live. |
  | 審核中 | Still being checked (a model was down). |

- **Nothing needs a click.** A clean post goes live at its reveal time unless you remove it first. A held post reads 未通過 then unless you approve it. **Approve** publishes at once, even after the reveal, and the receipt then shows 已通過.
- **Code format:**

  ```
  receipt = Crockford-base32( r ‖ HMAC-SHA256(k, "veil-receipt-v1" ‖ r)[0..5] )
  ```

  `r` is 15 random bytes. The result is 32 characters in groups of four, for example `K7Q2-M9XA-…`.
- **Why it resists guessing and floods:**
  - The 120 random bits make someone else's receipt unguessable (about 2^119 tries).
  - The 40-bit MAC rejects a made-up code after one HMAC, in constant time, **before the database is touched**.
  - The database stores only SHA-256(r), so a copy of it can't query anything.
  - A lookup (up to 20 codes per request) costs its own proof of work: base − 4 bits, plus one bit per doubling of lookups beyond 30 in 10 minutes, at most +10. It has its own counter, so a lookup flood doesn't make posting harder.
  - Receipts are erased after 14 days.

Moderators can remove a post at any time, before or after it goes live, and the board has an anonymous **Report** button. Because posters never see why a post was held, the rules always show Taiwan's crisis lines (1925, 1995, 1980) and 110/119.

**Retention:**
- Held and blocked posts are never published unless approved. They are erased 30 days after their reveal time, like removed posts. Duplicates are discarded. A per-day counter is kept.
- Blocked **threats** are kept in the *Critical* tab for 90 days so you can act on them (for example, tell the police).
- Sexual content involving minors is **never stored anywhere**.
- Removed posts are erased after 30 days.
- Receipts are erased after 14 days.
- All retention periods except receipts can be changed in Settings.

Tune everything from the panel under **Settings**: delay, PoW difficulty, queue cap, extra blocked words and words that trigger a hold. The built-in English lexicon is stored as SHA-256 fingerprints plus run-length patterns (`tools/lexicon.py add slur|sexual`). That catches stretched spellings ("cooon") without matching innocent words ("con", "Niger").

## The page (`web/app.html`)

Traditional Chinese (Taiwan), black with white and silver, no accent colours, gradients or icons, except post avatars. White is the highlight: the writing card's header bar and the 發佈 button. No dots anywhere in the visible text. The logo is "veil" set in Exo 2 Black Italic (OFL), solid white, stored as SVG outlines, so no font is downloaded.

1. **Rules screen.** The board's rules (版規), as the owner wrote them, as a numbered sheet: 一 社群基本版規 (1-2), 二 詳細審文標準 (3-8, each with its title in bold), 三 免責聲明與條款 (9-13). Punctuation the page never shows (、 ： 。) became ， or a line break. Under the sheet: when posts go live, and Taiwan's crisis lines (1925, 1995, 1980, 110/119). While the connection is built, a countdown (「大約還要 24 秒」) with the current step, the download speed, why the first load takes a moment, and a rotating tip.
2. **When connected**, the countdown is replaced by 「我已閱讀並同意使用規則」 and 繼續. The feed is already loaded by then. Agreement is remembered on that device.
3. **The board:**
   - The logo is centred at the top. Below it is the writing card: a white header bar (寫下你想說的) over a dark writing area with a prompt in the placeholder (a different one per visit). The white 發佈 button sits under the card, then one line 完全匿名，審核通過後才會公開.
   - While a post is sent, the button counts down the proof of work (「送出中 約 3 秒」). After 已送出 there is a link to 我的貼文.
   - Two tabs follow: **最新貼文** and **我的貼文**. Posts are dark rounded cards: avatar, 匿名, time, number (#123, which rule 13 asks people to quote) and a small 檢舉. There are no replies.
   - The avatar is the default profile picture other platforms use: a white person on a solid colour. The colour is one of 16, picked from the post number with Fibonacci hashing, so a post keeps its colour and neighbouring posts differ. It says nothing about the writer.
   - 我的貼文 lists what this device sent. Each card shows its state (審核中, 已通過 #123 in white, 未通過, 已移除), when the result comes out (明天公布結果), the text, and its 查詢碼 with 複製 and 移除. A code from another device can be typed in.
4. **Footer:** the rules (expandable) and the Tor address with a copy button.

How the countdown is computed: each step has a typical duration measured on live runs over Snowflake (shortcut path: client 2-4 s, bridge 3 s, rendezvous 5 s, feed 2 s; the full directory adds about 35 s). The client download is timed from its own byte rate; a step that reports progress (directory kilobytes, descriptor percent) counts down with it. The clock ticks down once a second and only jumps when the estimate moves by more than a few seconds, for example when the shortcut fails and the full directory has to be downloaded. On the send button, the proof of work is timed from the measured hash rate. The speed counts bytes on the bridge's WebSocket or WebRTC data channel and on the client download.

**Mobile data:**
- **Signed shortcut.** A first visit used to download the whole Tor directory through the Snowflake bridge (about 2 MB on the wire) and then look the service up on its HSDirs. Now the server's own Tor provides a shortcut, refreshed every 10 minutes and published as one signed Nostr event (kind 30078, about 29 KB): the consensus trimmed to 40 fast, stable relays (one per /16, no shared families), their microdescriptors, and the service's current descriptor. The client goes straight to the rendezvous. The descriptor is still checked against the onion address itself. The trimmed consensus is vouched for by the publisher's signature, the same key that pins the page and the client, and the client falls back to the full directory if anything fails.
- The Tor client is optimised with Binaryen `wasm-opt -Oz`: 0.81 MB compressed instead of 1.07 MB, and 2.0 MB to compile instead of 4.4 MB.
- The Tor client comes from one mirror at a time. The next mirror only starts if the current one is slow to answer, and the rest are aborted. Before, every mirror was downloaded in parallel.
- The client and the Tor directory are cached in the browser (IndexedDB), checked against their hashes and signatures on load.
- Mirrors are tried in a fixed order, so a returning visitor lands on the same host and its cached client.
- **Rendezvous without stalls.** An attempt that is not done after 10 s gets a second one beside it, through another intro point, and the first to finish wins. Before, one slow relay cost a 45 s step timeout.
- **Requests in parallel.** Each request is its own stream on the one circuit, sent optimistically (right behind BEGIN, as tor's own clients do for onion services), and the feed and the settings load side by side. Connected to feed went from about 6 s to 1.5 s.
- The stub opens about 10 relay connections instead of 37, and the itty link passes the verified list on, so the relays are asked only once.

## Anti-spam

Behind Tor everyone shares one IP address, so per-IP limits don't work. Instead:
- **Hashcash PoW.** The base is 18 bits (about 262k hashes, well under a second in a browser). Difficulty rises under load: `bits = base + ⌊log₂(1 + n/10)⌋`, where *n* is the number of posts in the last 10 minutes, up to +6 bits. Every extra bit doubles the cost of a flood. Receipt lookups have their own scale (base − 4, see above), and reports use base − 2.
- **Stateless HMAC-SHA256 challenges.** Each token is `rand | expiry | bits | purpose | MAC₉₆`, used once, valid for 10 minutes. The server keeps nothing until a token is spent, and forged or lowered difficulty values fail the MAC check.
- **Text checks:** SimHash near-duplicate detection, Shannon entropy and letter-ratio checks for gibberish, Luhn mod-10 to recognise card numbers, and a cap on how many posts can wait for review at once (300), which protects your queue.
- **Onion-level defences:** Tor's onion-service DoS protection and Equi-X proof-of-work (`HiddenServicePoWDefensesEnabled`) apply before a request reaches the app.

## Clearnet entry layers (published)

People without Tor Browser reach the board through four layers. The origin server never talks to any of them: it has no clearnet port, and the publishing below goes over Tor with a throwaway key.

| layer | what it is | where |
|---|---|---|
| 1. entry stub (~3.3 KB compressed) | publisher pubkey and relay seeds only, so app updates keep the links | `dist/entry-links.json`: **the itty.bitty.site link is the main one** (the stub lives in the link itself, so there is nothing to take down); backups are the stub on each HTML-serving Blossom host, and `dist/loader.html` (a DecompressionStream loader for any static host) with the stub in the `#fragment` |
| 2. discovery | signed kind:10063 list (mirrors, hosts that can serve the entry page, the app's SHA-256) and the kind:30078 shortcut for the Tor client | about 35 of 90 relays accept it and about 30 hand it back (`dist/relays.json`, fastest first, one per operator first). The stub races the 12 fastest and checks each event id and BIP-340 signature against the pinned key. |
| 3. payload | `app.html` (board + WASM glue) and `veil-tor.wasm.gz` (in-browser Tor client), both content-addressed | The app goes to every working Blossom server out of 60 in the config, and the signed list names up to 10 (`dist/mirrors.json`): hosts that can serve the entry page first, one per operator first. The stub checks the app's SHA-256, the app checks the WASM's SHA-256. |
| 4. transport | WASM Tor client: Snowflake (WebSocket, or WebRTC) to a bridge, a 3-hop rendezvous to the v3 onion | runs in the visitor's tab; `wasm/veil-tor` |

```bash
scripts/build_wasm.sh                          # build the WASM Tor client (pinned webtor-rs + wasm/patches)
.venv/bin/python tools/veilctl.py discover --write   # rank relays/Blossom servers by use, probe over Tor
.venv/bin/python tools/veilctl.py publish      # WASM -> app -> kind:10063 (entry links unchanged; --new-link rebuilds them)
.venv/bin/python tools/veilctl.py fast         # the signed shortcut; the server runs this every 10 min (VEIL_FAST=0 turns it off)
.venv/bin/python tools/veilctl.py short        # short links for the itty link (publish --new-link does this itself) -> LINKS.md
.venv/bin/python tools/veilctl.py forget       # delete superseded Tor-client builds from the mirrors
```

**Takedown resilience.** No single host or relay going away breaks the entry:
- **The itty link** can't be removed: its page lives in the link.
- **Relays:** it asks 12 relays run by different operators for the signed list. Any one answering is enough.
- **Page hosts:** the list names the Blossom hosts that can serve the entry page (`publish` warns below 5), and the itty link hops to the first that answers.
- **Lists go stale-proof:** the link reads the page hosts from the *current* signed list, so hosts added later are used by old links too. If every relay is gone, it falls back to the hosts baked into it.
- **App mirrors:** the app is on every working Blossom server, and any mirror in the list can serve it.
- **Topping up:** `veilctl discover --write` finds more relays and Blossom servers, and `publish` uses them.
- **Short links:** the itty link is about 4,700 characters, so it is also shortened through is.gd, da.gd and spoo.me (three companies), each over its own Tor circuit. Each short link is kept only if it sends a phone browser straight to the exact itty link. TinyURL is left out because it turns `#` into `%23`, which breaks the link; v.gd is left out because it shows browsers a preview page.
  - A shortener sees each click (IP address) and can disable a link after a complaint. That's why there are three, plus the long link and the page hosts behind them.
  - All current links are in `LINKS.md`, short ones first.

**The itty.bitty link.** itty.bitty.site renders a link's page in a sandboxed `data:` iframe. That frame has an opaque origin and is not a secure context, so it has no `crypto.subtle` (the Tor client's TLS needs it) and no IndexedDB. The itty variant of the stub therefore does the relay step itself: it races the relays, checks the signatures with a pure-JS SHA-256 and BIP-340, and moves the whole tab (`top.location`; itty's sandbox allows top navigation) to a hash-checked copy of the plain stub on one of the hosts the signed list names as able to serve pages. The verified events travel in the copy's `#fragment`, so the copy renders the app without asking the relays again. If no relay answers, it falls back to the hosts it was built with. `entry` builds this variant (`dist/stub-itty.html`) after hosting the plain stub.

Every hop is pinned by hash or signature, so a hostile relay or mirror can withhold content but can't change it. The app's hash travels in the signed list, not in the stub, so updating the app keeps the entry links. Only `publish --new-link` (a new relay set or new page hosts) changes them.

**The in-browser Tor client (`wasm/veil-tor`).** It's built on webtor-rs's Snowflake / Turbo / KCP / SMUX / TLS stack and Arti 0.37's tor-proto, plus an onion-service client ported from tor-hsclient:

- **Directory:** a validated consensus and microdescriptors; the 9 authority keys are pinned. The directory is cached in IndexedDB.
- **Finding the service:** HSDir ring, then descriptor decrypt. With the shortcut: the publisher's descriptor, checked against the address for this time period and its neighbours (the service keeps one live for each of two periods).
- **Connecting:** rendezvous, INTRODUCE1 with Equi-X proof-of-work when the service asks for it, then hs-ntor.

Three upstream transport bugs are fixed in `wasm/patches/`:

1. KCP never polled without input, dropped ACKs and merged packets.
2. SMUX never sent window updates, which stalled downloads after 64 KB.
3. TLS records over 16 KiB were rejected by the peer, and a write that returned Pending was duplicated.

A first visit now downloads about 0.92 MB before the Snowflake handshake (0.81 MB client, 85 KB app, 29 KB shortcut, a few KB of stub and list), then only builds the rendezvous. From the published links the board was ready 19.2 s (itty) and 26.0 s (Blossom page) after opening the link, and 11.6 to 15.9 s with a local relay and mirror; the old path, with 1.07 MB of client and about 2 MB of directory, took 45 to 160 s. That test is pessimistic: its headless Chromium sends its own traffic through Tor too. On 4G at 1 MB/s the client download is about a second; at 1 Mbit/s about 7 s, once, because it is cached.

**Trade-offs.** Tor Browser straight to the onion remains the safest path, and the page offers that address too. Loading the clearnet entry exposes the visitor's IP address to the entry host, the relays, the mirrors and the Snowflake proxy, but not what they read or post, and the origin stays hidden. itty.bitty.site loads Google Analytics, which sees a hash of the link, so prefer the Blossom-hosted stub or your own copy of `loader.html` where that matters.

## Resource use (measured)

| | RAM | CPU |
|---|---|---|
| veil (Rust) | ~8 MB | idle ≈ 0 |
| guard (llama-server, 0.6B Q8, 2 threads, `nice 10`) | ~0.9 GB; unloads after 15 idle min | ~1.7 s per post |
| judge (llama-server, Qwen3-4B Q4_K_M, 2 threads, `nice 10`, cap 3.6 GB) | ~2.2 GB; unloads after 15 idle min | ~7 s per post warm, ~3 min after an unload |
| tor | ~60–100 MB | low |

The WASM Tor client runs in visitors' browsers, so it costs the server nothing. Set `VEIL_GUARD_THREADS=1` for an even lighter guard. The two models answer one post at a time, in the background, so a burst of posts queues up instead of adding load. If a model is down for over an hour, its posts are held: never auto-published, read as 未通過 at their reveal time unless approved.

## Tests

```bash
source scripts/env.sh && (cd server && cargo test --release)   # 25 unit + policy-corpus tests (English and 版規), receipts, reveal times
(cd server && EVAL_OUT=../run/eval.jsonl cargo test --release eval_zh -- --ignored --nocapture)
python3 tools/modeval.py run/eval.jsonl [threshold]            # recall and false holds on server/assets/eval_zh.tsv with both models (~40 min)
(cd server && cargo test --release rules_ -- --ignored --nocapture)  # the word rules alone on the set and on fresh sentences, in a second
(cd wasm/veil-tor && FAST=<dir with c.txt m.txt d.txt> ONION=$(cat ../../tor/hs/app/hostname) \
  cargo test fast_dir -- --ignored --nocapture)                # shortcut data -> NetDir + descriptor; another onion and tampering rejected
```

The browser tests run headless Chromium behind the project Tor (`--proxy-server=socks5://127.0.0.1:9050`), with WebRTC limited to proxied traffic so the server's IP address never leaks. That's also why only the Snowflake WebSocket path is exercised here: WebRTC needs UDP, which can't go through Tor.

## Who can find what

| Who | Can learn | Can't learn |
|---|---|---|
| Visitors and other users | The onion address and the entry links | The server's IP address, who wrote a post |
| A network the visitor is on (work or public Wi-Fi) | That the device opened an entry host and Snowflake/Tor | What was read or posted. Posts go live at a random time the next day, so the time someone used the board doesn't point to a post. |
| Someone holding the phone | The 我的貼文 check codes and send times (the post text is not stored) | The text |
| Mirror and relay operators | An anonymous upload over Tor, signed by the publisher key | Where it came from |
| You, the moderator | Post text, when it was sent, model scores | IP addresses, accounts, devices |

**Published files are checked.** They contain no build paths, username, email or server IP. `scripts/build_wasm.sh` remaps source paths and refuses a build that still names one. `veilctl.py forget` deletes superseded client builds from the mirrors.

**The weak point is the machine.** If it also runs services whose address is public (a game server, a website), someone who already suspects the operator can line the two up:
- Watch both over days for shared outages (reboots, network drops, power).
- Load one and see whether the other slows down.

That doesn't take a state. It takes a motivated person with a server-status page or a cheap flooding service. The pacing of the background checks (`screen.rs`) and Tor's onion-service PoW make the load signal small, but not zero.

An operator who wants to stay anonymous should run veil on a machine that has nothing else of theirs on it, rented without their name and administered only over Tor. After that, what is left is the usual onion-service exposure: traffic correlation by someone who watches large parts of the network, or legal pressure on a hosting company that knows who they are.

Other habits that matter:
- Never use the publisher key or the admin onion anywhere else.
- Don't moderate at times only you would (takedowns right after a class you're in). The no-click default helps here, because posts publish on their own.

## Legal and operational notes (not legal advice)

- The rules page tells visitors what is allowed, that results come out the next day, and that moderators can remove posts at any time. Act on reports promptly, because notice-and-takedown is what most safe-harbour regimes expect of hosts.
- If you ever see child sexual abuse material or a credible threat, report it to the authorities (for example NCMEC's CyberTipline in the US, or the police). Don't keep copies.
- Data minimisation: only post text and coarse timestamps are stored. There are no IP addresses (Tor), accounts or cookies, except the moderator session cookie.
- Keep the publisher key and onion keys off machines tied to your identity, and only ever upload or announce over Tor.

## Layout

```
server/        Rust server -> build/target/release/veil
                 src/moderation/ (rules, zh.rs, guard.rs, judge.rs), screen.rs (background checks),
                 receipt.rs (查詢碼, reveal times), pow.rs, public.rs, admin.rs
                 assets/judge_system.txt (the rules as the judge reads them), assets/eval_zh.tsv (labelled posts)
web/           app.html (board + Tor transport), admin.html (panel), stub.html, loader.html
wasm/          veil-tor/ (in-browser Tor + onion client, Rust -> WASM), patches/ (webtor-rs fixes)
tools/         veilctl.py (discover/publish over Tor), fastdir.py (the signed shortcut), nostr.py (BIP-340, NIP-01/19), lexicon.py, modeval.py,
               minify.mjs (terser for the stub), publish.json (relays and mirrors)
scripts/       run.sh, tor.sh, env.sh, autostart.sh, build_wasm.sh, admin_onion_key.py
deploy/        systemd/ unit templates (rendered by autostart.sh)
dist/          published artifacts: app.html, veil-tor.wasm.gz, stub.html, stub-itty.html, mirrors.json,
               web.json, relays.json, entry-links.json, fast.json (last shortcut published)
build/minify/  terser (npm, installed through the Tor HTTP tunnel)
build/binaryen/ wasm-opt (Binaryen 134 release, checked against its published SHA-256)
tor/           Tor 16.0.4 expert bundle (signature verified), torrc.template, hs/ (onion keys)
models/        qwen3guard-gen-0.6b-q8_0.gguf (converted from the official Qwen weights), qwen3-4b-q4_k_m.gguf (official, SHA-256 checked)
data/          veil.db, secrets, publisher key   (private, back up)
docs/          this file
third_party/   licence texts of code this project borrows from
```
