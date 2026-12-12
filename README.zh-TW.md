# veil

繁體中文 · [English](README.md)

一個有審核的匿名文字留言板，只透過 Tor 洋蔥服務提供。沒有帳號、不記 IP、不用 cookie。做這個是想證明匿名版真的可以做到匿名。

完整技術說明（英文）：[docs/DETAILS.md](docs/DETAILS.md)

## 功能

- **只有洋蔥服務**：伺服器只監聽 127.0.0.1，唯一的入口是 Tor v3 洋蔥服務，所以伺服器的 IP 不會曝光。
- **一般瀏覽器也能用**：沒有 Tor 瀏覽器的人，走下面那條路進來。
- **不用註冊**：改由瀏覽器算一小段工作量證明（proof of work）。
- **審核**：關鍵字規則加上兩個本機小模型（Qwen3Guard-0.6B、Qwen3-4B），在背景依照版規檢查每一則貼文。
- **看不出發文時間**：審核結果和通過的貼文會在隔天的隨機時間公布，所以沒辦法從發文時間對到是哪一則。
- **存的資料很少**：只有貼文內容和大概的時間。

## 連進來的過程

```
短網址 ─▶ itty.bitty 連結 ─▶ 12 個 Nostr 中繼站 ─▶ 簽章清單 ─▶ Blossom 主機 ─▶ app ─▶ 頁面內的 Tor ─▶ Snowflake ─▶ Tor ─▶ 洋蔥服務 ─▶ veil
          （頁面就在連結裡）   （一個回應就夠）    （核對簽章）  （第一個能用的）  （核對雜湊）
```

1. **連結**：打開 itty.bitty 連結，或是導向它的短網址（is.gd、da.gd、spoo.me）。itty.bitty.site 把整個入口頁放在連結本身（`#` 後面），任何伺服器上都沒有檔案可以刪。備援是放在好幾個 Blossom 主機上的同一個入口頁，以及一個可以放在任何靜態主機的載入頁。
2. **中繼站**：入口頁同時向 12 個由不同人經營的 Nostr 中繼站要留言板的簽章清單，再用連結裡內建的發布者公鑰核對簽章，假的或被改過的清單會直接丟掉。只要有一個誠實的中繼站回應就夠了。
3. **Blossom**：清單裡寫著哪些 Blossom 主機有留言板，以及 app 的 SHA-256。入口頁會跳到第一個有回應的主機，載入 app（大約 85 KB）並核對雜湊值。主機不見了就換下一個；如果所有中繼站都連不上，就改用連結裡內建的主機。清單每次都是重新讀取，所以之後新增的主機，舊連結也用得到。
4. **頁面裡的 Tor**：app 從同一批主機載入 Tor（WebAssembly，大約 0.8 MB，核對雜湊值，存在瀏覽器裡下次不用再下載）。它經由 Snowflake 連線，Snowflake 是志工提供的代理，流量看起來像視訊通話，所以在封鎖 Tor 的地方也能用。
5. **找到留言板**：中繼站上有一份簽章過的捷徑資料（大約 29 KB：40 個快速的 Tor 節點和留言板目前的洋蔥服務描述），讓 Tor 不用下載整份 Tor 目錄。描述還是會用洋蔥網址核對。捷徑失敗的話，就改下載完整目錄。
6. **洋蔥服務**：Tor 和洋蔥服務建立三跳的會合連線。伺服器只看得到「一個 Tor 使用者」，路上也沒有人能同時知道你是誰和你發了什麼。
7. **發文**：瀏覽器算完工作量證明，貼文先存成待審，在背景檢查，隔天的隨機時間才公布。

整條路沒有任何一步只靠一台伺服器：連結刪不掉，中繼站和主機都有很多個，每一樣東西都有簽章或雜湊值。壞掉的中繼站或主機只能讓留言板暫時打不開，沒辦法竄改內容。用 Tor 瀏覽器的人會跳過第 1 到第 5 步，直接連洋蔥網址。

## 安裝

需要 Linux x86-64，模型要大約 4 GB 的可用記憶體，另外要有 `git`、`python3`（3.10 以上）、`curl`、`cmake` 和 C/C++ 編譯器。

除了第一個下載以外，全部都走專案自己的 Tor（SOCKS `127.0.0.1:9050`，HTTP 通道 `127.0.0.1:9080`）。

```bash
# 1. Tor：解壓 Tor Expert Bundle（torproject.org/download/tor，記得驗證簽章），要有 tor/bundle/tor/tor
mkdir -p tor/bundle && tar -xzf tor-expert-bundle-linux-x86_64-*.tar.gz -C tor/bundle
scripts/tor.sh start                  # 在 tor/hs/ 產生洋蔥金鑰並顯示網址

# 2. Rust 和伺服器
source scripts/env.sh                 # Rust 裝在 build/rust，下載都走 Tor
curl -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal
(cd server && cargo build --release)  # 產生 build/target/release/veil

# 3. Python 工具
python3 -m venv .venv && .venv/bin/pip install --proxy http://127.0.0.1:9080 -r requirements.txt

# 4. 兩個模型（可省略，沒有的話每一則都要等管理員手動審核）
git -c http.proxy=socks5h://127.0.0.1:9050 clone https://github.com/ggml-org/llama.cpp build/llama.cpp
cmake -S build/llama.cpp -B build/llama.cpp/out -DLLAMA_CURL=OFF && cmake --build build/llama.cpp/out --target llama-server -j 2
mkdir -p models && curl --proxy socks5h://127.0.0.1:9050 -L -o models/qwen3-4b-q4_k_m.gguf \
  https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/main/Qwen3-4B-Q4_K_M.gguf
# Qwen3Guard-Gen-0.6B：用 llama.cpp 的 convert_hf_to_gguf.py --outtype q8_0 轉檔
#   存成 models/qwen3guard-gen-0.6b-q8_0.gguf

# 5. 啟動
scripts/run.sh start                  # 或 scripts/autostart.sh install，用 systemd 開機自動啟動
scripts/run.sh status
```

- **留言板**：用 Tor 瀏覽器打開 `http://` 加上 `tor/hs/app/hostname` 裡的網址。
- **管理後台**：在伺服器上開 `http://127.0.0.1:8711`，或用 `ssh -L 8711:127.0.0.1:8711` 連過去。第一次的密碼在 `data/ADMIN_PASSWORD.txt`。
- **改成你自己的**：
  - 版規在 `web/app.html`、`server/assets/judge_system.txt` 和 `server/src/moderation/zh.rs`。
  - 額外的封鎖字詞、公布延遲和工作量證明難度，在後台的 Settings 調整。
- **一定要備份** `tor/hs/`（遺失就會換新網址）和 `data/`（資料庫和金鑰），而且這兩個絕對不能公開。

## 一般瀏覽器的入口：Blossom、itty.bitty 和中繼站

- **Nostr 中繼站**是公開的伺服器，專門存小則的簽章訊息。留言板會把兩則訊息發到大約 90 個中繼站，只要有一個回應就夠了：
  - 一份簽章清單，寫檔案放在哪裡和 app 的雜湊值；
  - 一份給 Tor 用的捷徑資料。
- **Blossom 伺服器**是公開的檔案主機，用 SHA-256 當檔名。它們存放 app 和 Tor，有些也能顯示入口頁。
- **itty.bitty.site** 把整個頁面放在連結本身（`#` 後面），伺服器上沒有東西可以被下架。這是主要連結。

```bash
scripts/build_wasm.sh                                # 建置頁面用的 Tor（下載 webtor-rs 並套用 wasm/patches）
.venv/bin/python tools/veilctl.py keygen             # data/publisher.key 用來簽所有東西，要保密
.venv/bin/python tools/veilctl.py discover --write   # 找能用的中繼站和 Blossom 伺服器，存進 tools/publish.json
.venv/bin/python tools/veilctl.py publish            # 上傳到 Blossom、簽清單、發到中繼站、產生入口連結
.venv/bin/python tools/veilctl.py short              # 幫 itty 連結做短網址（is.gd、da.gd、spoo.me），寫進 LINKS.md
```

- **連結在哪裡**：`dist/entry-links.json`（第一個是 itty 連結）和 `LINKS.md`。
- **改了 app 之後**：再跑一次 `publish` 就好，連結不會變。只有 `publish --new-link` 會換連結。
- **捷徑會自動更新**：只要發布金鑰還在，伺服器每 10 分鐘會重發一次（`VEIL_FAST=0` 可以關掉）。
- **選用工具**：`build/binaryen` 裡的 wasm-opt 和 `build/minify` 裡的 terser 可以讓檔案更小，沒有也能建置。

## 免責聲明

- **不提供任何保證**：本軟體依「現狀」提供，不附帶任何明示或默示的保證或條件。作者不負責因使用本軟體造成的任何損害（Apache License 2.0 第 7、8 條）。
- **誰架設，誰就是營運者**：營運者要自己負責：
  - 審核；
  - 站上的內容；
  - 處理檢舉；
  - 遵守當地法律，以及每個用到的服務的使用條款（Tor、Snowflake、Nostr 中繼站、Blossom 伺服器、itty.bitty.site、短網址服務）。

  作者不經營、不控制也不審核任何別人架設的站。
- **審核不完美**：自動審核兩個方向都會出錯，一定還是要有人工審核。
- **不能拿來傷害別人**：包括騷擾、威脅、肉搜、誹謗，以及任何涉及未成年人的性內容。遇到威脅或兒少性剝削內容，請報警（110），網路上的有害內容可以向 iWIN 網路內容防護機構申訴。
- **匿名有極限**：用 Tor 瀏覽器直接連洋蔥網址最安全。一般瀏覽器入口會讓入口主機、中繼站、Blossom 伺服器和 Snowflake 代理看到訪客的 IP，但看不到他讀了或寫了什麼。itty.bitty.site 會載入 Google Analytics。
- **沒有關聯**：本專案和 Tor Project、itty.bitty.site，或任何中繼站、Blossom 營運者都沒有關係，也沒有得到他們的認可。
- **不是法律意見**：以上內容都不是法律意見。

## 授權

[Apache License 2.0](LICENSE)。借用的 Arti、webtor-rs 程式碼，以及標誌用到的字型，出處都寫在 [NOTICE](NOTICE)。
