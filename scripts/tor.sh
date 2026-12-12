#!/usr/bin/env bash
# Start / stop / inspect the project-local Tor daemon.
#   scripts/tor.sh start|stop|reload|status|onion|prepare
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOR_DIR="$ROOT/tor/bundle/tor"
TORRC="$ROOT/tor/torrc"
PID="$ROOT/tor/data/tor.pid"

render() { sed "s#@ROOT@#$ROOT#g" "$ROOT/tor/torrc.template" > "$TORRC"; }
prepare() {
  mkdir -p "$ROOT/tor/data" "$ROOT/tor/log" "$ROOT/tor/hs/app" "$ROOT/tor/hs/admin/authorized_clients"
  chmod 700 "$ROOT/tor/data" "$ROOT/tor/hs" "$ROOT/tor/hs/app" "$ROOT/tor/hs/admin"
  render
}
running() { [[ -f "$PID" ]] && kill -0 "$(cat "$PID")" 2>/dev/null; }
# installed with scripts/autostart.sh: systemd owns the process
managed() { systemctl is-enabled --quiet veil-tor.service 2>/dev/null; }

case "${1:-status}" in
  prepare) prepare ;;
  start)
    if managed; then sudo systemctl start veil-tor.service
    else
      if running; then echo "tor already running (pid $(cat "$PID"))"; exit 0; fi
      prepare
      LD_LIBRARY_PATH="$TOR_DIR" "$TOR_DIR/tor" -f "$TORRC" < /dev/null > /dev/null
    fi
    echo "waiting for bootstrap..."
    for _ in $(seq 1 120); do
      if grep -q "Bootstrapped 100%" "$ROOT/tor/log/notices.log" 2>/dev/null; then echo "tor bootstrapped"; break; fi
      sleep 1
    done
    "$0" onion ;;
  stop)
    if managed; then sudo systemctl stop veil-tor.service; echo "tor stopped"
    elif running; then kill "$(cat "$PID")"; echo "tor stopped"; else echo "tor not running"; fi ;;
  reload)
    if managed; then sudo systemctl reload veil-tor.service; elif running; then kill -HUP "$(cat "$PID")"; fi ;;
  status)
    if running; then echo "running (pid $(cat "$PID"))"; grep "Bootstrapped" "$ROOT/tor/log/notices.log" | tail -1; else echo "stopped"; fi ;;
  onion)
    echo "app   : http://$(cat "$ROOT/tor/hs/app/hostname" 2>/dev/null || echo '?')"
    echo "admin : http://$(cat "$ROOT/tor/hs/admin/hostname" 2>/dev/null || echo '?')  (client-auth required)" ;;
  *) echo "usage: $0 start|stop|reload|status|onion|prepare"; exit 1 ;;
esac
