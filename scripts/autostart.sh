#!/usr/bin/env bash
# Start the whole stack on boot with systemd (needs sudo once).
#   scripts/autostart.sh install    copy units to /etc/systemd/system, enable, switch over
#   scripts/autostart.sh uninstall  stop + remove the units (back to scripts/run.sh)
#   scripts/autostart.sh status
# Units come from deploy/systemd/*; @ROOT@, @USER@ and @THREADS@ are filled in here.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
UNITS=(veil.target veil-tor.service veil-guard.service veil-judge.service veil.service)
DEST=/etc/systemd/system
THREADS="${VEIL_GUARD_THREADS:-2}"

case "${1:-status}" in
  install)
    mkdir -p "$ROOT/run"
    # hand the processes over from the pid-file launcher, if it is running them
    if ! systemctl is-enabled --quiet veil.target 2>/dev/null; then "$ROOT/scripts/run.sh" stop || true; fi
    for u in "${UNITS[@]}"; do
      sed -e "s#@ROOT@#$ROOT#g" -e "s#@USER@#$(id -un)#g" -e "s#@THREADS@#$THREADS#g" \
        "$ROOT/deploy/systemd/$u" | sudo tee "$DEST/$u" > /dev/null
    done
    sudo systemctl daemon-reload
    sudo systemctl enable veil.target veil-tor.service veil-guard.service veil-judge.service veil.service
    sudo systemctl start veil.target
    "$0" status ;;
  uninstall)
    sudo systemctl disable --now veil.target veil-tor.service veil-guard.service veil-judge.service veil.service || true
    for u in "${UNITS[@]}"; do sudo rm -f "$DEST/$u"; done
    sudo systemctl daemon-reload
    echo "autostart removed; use scripts/run.sh start to run by hand" ;;
  status)
    for u in "${UNITS[@]}"; do
      printf '%-20s %-9s %s\n' "$u" "$(systemctl is-enabled "$u" 2>/dev/null || echo -)" "$(systemctl is-active "$u" 2>/dev/null || true)"
    done ;;
  *) echo "usage: $0 install|uninstall|status"; exit 1 ;;
esac
