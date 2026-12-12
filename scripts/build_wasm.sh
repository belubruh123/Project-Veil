#!/usr/bin/env bash
# Build the in-browser Tor client (wasm/veil-tor) into build/veil-tor-pkg/:
#   veil_tor.js (no-modules glue, inlined into the app) + veil_tor_bg.wasm (put on the mirrors)
#   scripts/build_wasm.sh [release|fast]
# Sources are fetched over the project Tor: webtor-rs at a pinned commit (it vendors Arti).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/env.sh"
PROFILE="${1:-release}"
WEBTOR="$ROOT/build/src/webtor-rs"
WEBTOR_REPO="https://github.com/privacy-ethereum/webtor-rs"
WEBTOR_COMMIT="654c03d44294fbceffdbc702b72b86ab9c82334a"   # v0.5.7
WB_VERSION="0.2.106"                                        # = wasm-bindgen in Cargo.lock

if [[ ! -d "$WEBTOR/.git" ]]; then
  git -c http.proxy=socks5h://127.0.0.1:9050 clone "$WEBTOR_REPO" "$WEBTOR"
fi
if [[ "$(git -C "$WEBTOR" rev-parse HEAD)" != "$WEBTOR_COMMIT" ]]; then
  git -C "$WEBTOR" -c http.proxy=socks5h://127.0.0.1:9050 fetch --depth 1 origin "$WEBTOR_COMMIT"
  git -C "$WEBTOR" checkout -q "$WEBTOR_COMMIT"
fi
# our fixes on top of upstream (idempotent)
for p in "$ROOT"/wasm/patches/*.patch; do
  git -C "$WEBTOR" apply --reverse --check "$p" 2>/dev/null || git -C "$WEBTOR" apply "$p"
done
command -v wasm-bindgen >/dev/null && [[ "$(wasm-bindgen --version)" == *"$WB_VERSION"* ]] || \
  (cd "$WEBTOR" && CARGO_TARGET_DIR="$ROOT/build/target-tools" cargo install wasm-bindgen-cli --version "$WB_VERSION" --locked -j 4)

export CARGO_TARGET_DIR="$ROOT/build/target-wasm"
# The .wasm is published: strip this machine's paths (panic and tracing messages embed source
# file names). The last matching prefix wins, so the cargo registry inside $ROOT comes last.
# Both spellings of each path: cargo hands rustc symlink-resolved paths for path dependencies.
real() { (cd "$1" && pwd -P); }
remap=""
for pair in "$HOME=/home" "$(real "$HOME")=/home" "$ROOT=/src" "$(real "$ROOT")=/src" "$CARGO_HOME=/cargo" "$(real "$CARGO_HOME")=/cargo"; do
  remap+=" --remap-path-prefix=$pair"
done
export RUSTFLAGS="${RUSTFLAGS:-}$remap"
cd "$ROOT/wasm/veil-tor"
nice -n 15 cargo build --target wasm32-unknown-unknown --profile "$PROFILE" -j "${JOBS:-2}"
OUT="$ROOT/build/veil-tor-pkg"; rm -rf "$OUT"; mkdir -p "$OUT"
wasm-bindgen --target no-modules --no-typescript --out-dir "$OUT" \
  "$CARGO_TARGET_DIR/wasm32-unknown-unknown/$PROFILE/veil_tor.wasm"
# Binaryen (wasm-opt): about -55% raw, -25% gzipped. Put build/binaryen/ there from
# https://github.com/WebAssembly/binaryen/releases (checked against its .sha256), or have it on PATH
[[ -x "$ROOT/build/binaryen/bin/wasm-opt" ]] && export PATH="$ROOT/build/binaryen/bin:$PATH"
export BINARYEN_CORES="${JOBS:-2}"
if command -v wasm-opt >/dev/null && [[ $PROFILE == release ]]; then
  wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals \
    "$OUT/veil_tor_bg.wasm" -o "$OUT/veil_tor_bg.wasm"
fi
# refuse to hand over a build that still names a local path
# (no grep -q: with pipefail its early exit would make the pipeline fail and skip this check)
if strings -n 6 "$OUT/veil_tor_bg.wasm" "$OUT/veil_tor.js" | grep -F -e "$ROOT" -e "$(real "$ROOT")" -e "$HOME" -e "$(real "$HOME")" -e "$(whoami)" >/dev/null; then
  echo "local paths left in the build; not publishing this" >&2; exit 1
fi
ls -l "$OUT"; sha256sum "$OUT/veil_tor_bg.wasm"
