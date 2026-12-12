# veil

[繁體中文](README.zh-TW.md) · English

An anonymous, moderated text board, served only as a Tor onion service. There are no accounts, no IP addresses and no cookies. It was built to show that an anonymous board really can stay anonymous.

Full technical notes: [docs/DETAILS.md](docs/DETAILS.md).

## What it does

- **Onion only.** The server listens on 127.0.0.1 only. The only way in is a Tor v3 onion service, so its IP address stays hidden.
- **Any browser works.** People without Tor Browser get in through the chain below.
- **No sign-up.** The browser solves a small proof of work instead.
- **Moderation.** Word rules and two small local models (Qwen3Guard-0.6B, Qwen3-4B) check each post in the background, against the board's rules (版規).
- **No timing clue.** Results and clean posts come out the next day at a random time, so when someone posted doesn't point to a post.
- **Very little is stored.** Only the post text and rough times.

## How a visit works

```
short link ─▶ itty.bitty link ─▶ 12 Nostr relays ─▶ signed list ─▶ Blossom host ─▶ app ─▶ Tor in the page ─▶ Snowflake ─▶ Tor ─▶ onion ─▶ veil
                (page in the link)   (any 1 is enough)  (checked)     (first that works)  (hash checked)
```

1. **The link.** You open the itty.bitty link, or a short link (is.gd, da.gd, spoo.me) that leads to it. itty.bitty.site keeps the whole entry page inside the link, after the `#`, so there's no file on any server to delete. The backups are the same entry page on several Blossom hosts, and a loader for any static host.
2. **Relays.** The entry page asks 12 Nostr relays, run by different people, at the same time for the board's signed list. It checks the signature against the publisher key built into the link, so a fake or edited list is thrown away. One honest relay answering is enough.
3. **Blossom.** The list names the Blossom hosts that hold the board, and the app's SHA-256. The page jumps to the first host that answers and loads the app (about 85 KB), checking its hash. If a host is gone, it tries the next. If every relay is down, it falls back to the hosts built into the link. Hosts added later are used by old links too, because the list is read fresh each time.
4. **Tor in the page.** The app loads the Tor client (WebAssembly, about 0.8 MB, hash checked, kept in the browser for next time) from the same hosts. It connects through Snowflake, volunteer proxies whose traffic looks like a video call, so it works even where Tor is blocked.
5. **Finding the board.** A signed shortcut from the relays (about 29 KB: 40 fast Tor relays and the board's current onion descriptor) lets the client skip downloading the whole Tor directory. It still checks the descriptor against the onion address. If the shortcut fails, it downloads the full directory instead.
6. **The onion.** Tor builds a 3-hop rendezvous with the onion service. The server sees only "a Tor user", and nobody along the way sees both who you are and what you post.
7. **Posting.** The browser solves a proof of work, the post is saved as held and checked in the background, and it comes out the next day at a random time.

No step depends on one server: the link can't be deleted, there are many relays and many hosts, and everything is signed or hashed. A bad relay or host can hide the board, but it can't change it. Tor Browser users skip steps 1 to 5 and go straight to the onion address.

## Setup

You need Linux x86-64 with about 4 GB of free RAM for the models, plus `git`, `python3` (3.10 or newer), `curl`, `cmake` and a C/C++ compiler.

Everything except the first download goes through the project's own Tor (SOCKS `127.0.0.1:9050`, HTTP tunnel `127.0.0.1:9080`).

```bash
# 1. Tor: unpack the Tor Expert Bundle (torproject.org/download/tor, check its signature) so tor/bundle/tor/tor exists
mkdir -p tor/bundle && tar -xzf tor-expert-bundle-linux-x86_64-*.tar.gz -C tor/bundle
scripts/tor.sh start                  # makes the onion keys in tor/hs/ and prints the addresses

# 2. Rust and the server
source scripts/env.sh                 # Rust in build/rust, downloads through Tor
curl -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal
(cd server && cargo build --release)  # -> build/target/release/veil

# 3. Python tools
python3 -m venv .venv && .venv/bin/pip install --proxy http://127.0.0.1:9080 -r requirements.txt

# 4. The two models (optional: without them every post waits for a moderator)
git -c http.proxy=socks5h://127.0.0.1:9050 clone https://github.com/ggml-org/llama.cpp build/llama.cpp
cmake -S build/llama.cpp -B build/llama.cpp/out -DLLAMA_CURL=OFF && cmake --build build/llama.cpp/out --target llama-server -j 2
mkdir -p models && curl --proxy socks5h://127.0.0.1:9050 -L -o models/qwen3-4b-q4_k_m.gguf \
  https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/main/Qwen3-4B-Q4_K_M.gguf
# Qwen3Guard-Gen-0.6B: convert with llama.cpp's convert_hf_to_gguf.py --outtype q8_0
#   -> models/qwen3guard-gen-0.6b-q8_0.gguf

# 5. Run
scripts/run.sh start                  # or scripts/autostart.sh install, to start on boot with systemd
scripts/run.sh status
```

- **The board:** open `http://` plus the address in `tor/hs/app/hostname` in Tor Browser.
- **The moderator panel:** `http://127.0.0.1:8711` on the server, or over `ssh -L 8711:127.0.0.1:8711`. The first password is in `data/ADMIN_PASSWORD.txt`.
- **Make it yours:**
  - The rules are in `web/app.html`, `server/assets/judge_system.txt` and `server/src/moderation/zh.rs`.
  - Extra blocked words, the delay and the proof-of-work difficulty are in the panel under Settings.
- **Back up** `tor/hs/` (lose it and you get a new address) and `data/` (the database and the keys). Never publish either.

## Entry for any browser: Blossom, itty.bitty and relays

- **Nostr relays** are public servers that keep small signed messages. The board publishes two of them to about 90 relays, and any one relay answering is enough:
  - a signed list saying where the files are, with the app's hash;
  - a shortcut for the Tor client.
- **Blossom servers** are public file hosts that name files by their SHA-256. They hold the app and the Tor client, and some can also show the entry page.
- **itty.bitty.site** keeps a whole page inside the link itself, after the `#`, so there is nothing on a server to take down. This is the main link.

```bash
scripts/build_wasm.sh                                # build the Tor client for the page (fetches webtor-rs, applies wasm/patches)
.venv/bin/python tools/veilctl.py keygen             # data/publisher.key signs everything: keep it secret
.venv/bin/python tools/veilctl.py discover --write   # find working relays and Blossom servers -> tools/publish.json
.venv/bin/python tools/veilctl.py publish            # upload to Blossom, sign the list, send it to relays, make the entry links
.venv/bin/python tools/veilctl.py short              # short links for the itty link (is.gd, da.gd, spoo.me) -> LINKS.md
```

- **Where the links end up:** `dist/entry-links.json` (the itty link first) and `LINKS.md`.
- **After you change the app:** run `publish` again. The links stay the same; only `publish --new-link` changes them.
- **The shortcut refreshes itself:** while the publisher key exists, the server republishes it every 10 minutes (`VEIL_FAST=0` turns that off).
- **Optional tools:** wasm-opt in `build/binaryen` and terser in `build/minify` make the files smaller, but the build works without them.

## Disclaimer

- **No warranty.** This software is provided "AS IS", without warranties or conditions of any kind. The authors are not liable for any damages arising from its use (Apache License 2.0, sections 7 and 8).
- **Whoever runs a copy is its operator.** The operator alone is responsible for:
  - moderating it;
  - the content posted on it;
  - acting on reports;
  - following the laws where they are and the terms of every service it uses (Tor, Snowflake, Nostr relays, Blossom servers, itty.bitty.site, URL shorteners).

  The authors do not run, control or moderate anyone else's copy.
- **The checks are not perfect.** The automatic moderation makes mistakes in both directions, so a human moderator is still needed.
- **Do not use it to harm people.** That includes harassment, threats, doxxing, defamation and sexual content involving minors. Report threats and child sexual abuse material to the police (in Taiwan: 110, and iWIN for harmful content online).
- **Anonymity has limits.** Tor Browser straight to the onion address is the safest way in. The browser entry shows the visitor's IP address to the entry host, the relays, the Blossom servers and the Snowflake proxy, though not what they read or write. itty.bitty.site loads Google Analytics.
- **No affiliation.** The project is not affiliated with or endorsed by the Tor Project, itty.bitty.site, or any relay or Blossom operator.
- **Not legal advice.** Nothing here is legal advice.

## License

[Apache License 2.0](LICENSE). Code borrowed from Arti and webtor-rs, and the font behind the logo, are credited in [NOTICE](NOTICE).
