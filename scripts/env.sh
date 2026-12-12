# source me: project-local Rust toolchain, all downloads through Tor
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export RUSTUP_HOME="$ROOT/build/rust/rustup" CARGO_HOME="$ROOT/build/rust/cargo"
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_HTTP_PROXY="http://127.0.0.1:9080" https_proxy="http://127.0.0.1:9080" HTTPS_PROXY="http://127.0.0.1:9080"
export CARGO_TARGET_DIR="$ROOT/build/target"
