#!/usr/bin/env bash
# Start / stop the whole stack:  tor -> guard model + rules judge -> veil server
#   scripts/run.sh start|stop|restart|status
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN="$ROOT/run"; mkdir -p "$RUN"
MODEL="$ROOT/models/qwen3guard-gen-0.6b-q8_0.gguf"
JUDGE_MODEL="$ROOT/models/qwen3-4b-q4_k_m.gguf"
LLAMA="$ROOT/build/llama.cpp/out/bin/llama-server"
VEIL="$ROOT/build/target/release/veil"
GUARD_THREADS="${VEIL_GUARD_THREADS:-2}"   # keep low: the box may run other services

alive() { [[ -f "$RUN/$1.pid" ]] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; }
# installed with scripts/autostart.sh: systemd owns the processes (and restarts them)
managed() { systemctl is-enabled --quiet veil.target 2>/dev/null; }
unit() { [[ $1 == veil ]] && echo veil.service || echo "veil-$1.service"; }

start_guard() {
  alive guard && { echo "guard already running"; return; }
  [[ -f "$MODEL" ]] || { echo "model missing: $MODEL (see README)"; return 1; }
  # loopback only, 1 slot, no /slots endpoint (it would expose prompts),
  # unload the model after 15 idle minutes to give RAM back.
  # 2048-token context + 8-bit KV cache keeps RAM near 1 GB.
  setsid nohup nice -n 10 "$LLAMA" -m "$MODEL" --host 127.0.0.1 --port 8712 \
    -t "$GUARD_THREADS" -tb "$GUARD_THREADS" -c 2048 -fa on -ctk q8_0 -ctv q8_0 -np 1 \
    --no-slots --no-webui --sleep-idle-seconds 900 -lv 1 < /dev/null > "$RUN/guard.log" 2>&1 &
  echo $! > "$RUN/guard.pid"; echo "guard started (pid $!)"
}

start_judge() {
  alive judge && { echo "judge already running"; return; }
  [[ -f "$JUDGE_MODEL" ]] || { echo "model missing: $JUDGE_MODEL (see README)"; return 1; }
  # same limits as the guard; 4096 tokens fit the rules prompt plus a 2000-character post
  setsid nohup nice -n 10 "$LLAMA" -m "$JUDGE_MODEL" --host 127.0.0.1 --port 8713 \
    -t "$GUARD_THREADS" -tb "$GUARD_THREADS" -c 4096 -fa on -ctk q8_0 -ctv q8_0 -np 1 \
    --no-slots --no-webui --sleep-idle-seconds 900 -lv 1 < /dev/null > "$RUN/judge.log" 2>&1 &
  echo $! > "$RUN/judge.pid"; echo "judge started (pid $!)"
}

start_veil() {
  alive veil && { echo "veil already running"; return; }
  [[ -x "$VEIL" ]] || { echo "build first: source scripts/env.sh && (cd server && cargo build --release)"; return 1; }
  cd "$ROOT"
  VEIL_DATA="$ROOT/data" setsid nohup nice -n 5 "$VEIL" < /dev/null > "$RUN/veil.log" 2>&1 &
  echo $! > "$RUN/veil.pid"
  sleep 1; echo "veil started (pid $(cat "$RUN/veil.pid"))"; tail -n 3 "$RUN/veil.log"
}

stop() { if alive "$1"; then kill "$(cat "$RUN/$1.pid")"; rm -f "$RUN/$1.pid"; echo "$1 stopped"; fi; }

if managed; then
  case "${1:-status}" in
    start|stop|restart) sudo systemctl "$1" veil.target; [[ $1 == stop ]] || "$0" status ;;
    status)
      "$ROOT/scripts/tor.sh" status
      for s in guard judge veil; do
        pid=$(systemctl show -p MainPID --value "$(unit $s)")
        if [[ $pid != 0 ]]; then echo "$s: running (pid $pid, rss $(( $(awk '/VmRSS/{print $2}' /proc/$pid/status) / 1024 )) MB, systemd)"; else echo "$s: $(systemctl is-active "$(unit $s)")"; fi
      done
      "$ROOT/scripts/tor.sh" onion ;;
    *) echo "usage: $0 start|stop|restart|status"; exit 1 ;;
  esac
  exit 0
fi

case "${1:-status}" in
  start)   "$ROOT/scripts/tor.sh" start; start_guard; start_judge; for _ in $(seq 1 60); do curl -sf http://127.0.0.1:8712/health >/dev/null && curl -sf http://127.0.0.1:8713/health >/dev/null && break; sleep 1; done; start_veil ;;
  stop)    stop veil; stop judge; stop guard; "$ROOT/scripts/tor.sh" stop ;;
  restart) "$0" stop; sleep 1; "$0" start ;;
  status)
    "$ROOT/scripts/tor.sh" status
    for s in guard judge veil; do if alive $s; then echo "$s: running (pid $(cat "$RUN/$s.pid"), rss $(( $(awk '/VmRSS/{print $2}' /proc/$(cat "$RUN/$s.pid")/status) / 1024 )) MB)"; else echo "$s: stopped"; fi; done
    "$ROOT/scripts/tor.sh" onion ;;
  *) echo "usage: $0 start|stop|restart|status"; exit 1 ;;
esac
