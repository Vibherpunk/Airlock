#!/bin/sh
# Start Airlock and its Mac tunnels on the Dell Umbrel (user umbrel).
# Everything binds loopback on the Dell: gate 127.0.0.1:8440, local-lane
# forward 127.0.0.1:18008 (Mac oMLX 8008), relay forward 127.0.0.1:18317
# (Mac CLIProxyAPI 8317). No tailnet bind is introduced; policy validation
# rejects non-loopback listen addresses.
set -eu

AIRLOCK_HOME="${AIRLOCK_HOME:-$HOME/airlock}"
BIN="$AIRLOCK_HOME/bin/airlock"
POLICY="$AIRLOCK_HOME/policy.json"
STATE="$AIRLOCK_HOME/state"
mkdir -p "$AIRLOCK_HOME/bin" "$STATE"

# Existing SSH route from this Dell to AI's Mac Studio: the key Murmur's
# Hermes already uses to reach the Mac over the tailnet.
MAC_KEY="${MAC_KEY:-$HOME/umbrel/app-data/murmur/data/hermes/profiles/muse/home/.ssh/id_ed25519_murmur}"
MAC_HOST="${MAC_HOST:-ai@100.75.91.86}"

start_detached() {
  name="$1"; pidfile="$STATE/$name.pid"; shift
  if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
    echo "$name already running (pid $(cat "$pidfile"))"
    return 0
  fi
  setsid nohup "$@" >> "$STATE/$name.log" 2>&1 &
  echo $! > "$pidfile"
  echo "$name started (pid $(cat "$pidfile"))"
}

if [ ! -f "$POLICY" ]; then
  "$BIN" init --config "$POLICY"
  python3 - "$POLICY" <<'PYEOF'
import json, sys
path = sys.argv[1]
p = json.load(open(path))
p["local"]["base_url"] = "http://127.0.0.1:18008"
p["local"]["default_model"] = "Qwen4-35B-A3B-oQ3e-mtp"
p["upstreams"]["local"] = "http://127.0.0.1:18008"
p["upstreams"]["cliproxy"] = "http://127.0.0.1:18317"
json.dump(p, open(path, "w"), indent=2)
open(path, "a").write("\n")
PYEOF
  chmod 600 "$POLICY"
  echo "wrote loopback policy $POLICY"
fi

start_detached tunnels ssh -N -i "$MAC_KEY" -o IdentitiesOnly=yes \
  -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
  -o StrictHostKeyChecking=accept-new \
  -L 127.0.0.1:18008:127.0.0.1:8008 -L 127.0.0.1:18317:127.0.0.1:8317 "$MAC_HOST"

start_detached gate "$BIN" serve --config "$POLICY"
sleep 2
curl -fsS "http://127.0.0.1:8440/health" && echo " gate health ok"
"$BIN" doctor --config "$POLICY" || true
