# Airlock beside Murmur's Hermes — Dell Umbrel

Deploys the Airlock gate on the Dell Umbrel next to Murmur's bundled Hermes,
loopback-only, with Murmur's lane gated before any egress.

## Topology (all binds loopback on the Dell)

- Gate: `127.0.0.1:8440` (`airlock serve`), policy validation rejects any
  non-loopback `listen_addr`; the loopback-only bind rule stays intact.
- Local lane first: workflow `health`/`finance`/`accounting`/`identity`
  (`local_only`) and the `local` upstream go to `127.0.0.1:18008`, an SSH
  forward over the tailnet to AI's Mac Studio oMLX on `127.0.0.1:8008`
  (Qwen4). The Dell has no local model server of its own, so the loopback
  forward is the local lane; if the tunnel is down, `local_only` fails
  closed with 503.
- Relay lane: the `cliproxy` upstream is `127.0.0.1:18317`, forwarded over
  the same SSH connection to the Mac's CLIProxyAPI on `127.0.0.1:8317`.
- The SSH route is the one Murmur's Hermes already uses to reach the Mac
  (`ai@100.75.91.86` with its `id_ed25519_murmur` key). No new named SSH
  step, no tailnet bind on the Dell.

## Deploy

```sh
# from AI's Mac Studio, on the committed Airlock branch:
GOOS=linux GOARCH=amd64 go build -o /tmp/airlock-linux-amd64 ./cmd/airlock
ssh umbrel 'mkdir -p ~/airlock/bin'
scp /tmp/airlock-linux-amd64 umbrel:~/airlock/bin/airlock
scp -r deploy/dell-umbrel umbrel:~/airlock/deploy
ssh umbrel '~/airlock/deploy/start-gate.sh'
```

`start-gate.sh` writes a 0600 policy via `airlock init` (loopback ports
patched as above), starts the tunnels and the gate detached, and prints
`airlock doctor`. Detached processes survive SSH logout; for boot-time
persistence under linger, install `airlock-gate.service` as a user unit
once `loginctl enable-linger umbrel` is set.

## Wiring Murmur's Hermes (not done by this deploy)

Hermes runs in the `murmur_hermes_1` container, which cannot reach the
host loopback gate, and restarting that container needs docker-admin
rights this deploy does not use. Until the Hermes provider base_url is
repointed at the gate from inside its network namespace, `airlock doctor`
warns loudly that the live Hermes config points straight at the relay
(`:8317`) / Meta API and bypasses Airlock.

## Contributor training

Unchanged and not claimed solved: anything that still reaches Meta
directly (the current Hermes relay route, unwrapped Muse runs) remains
training-eligible on Meta's side. The gate blocks live credentials before
egress and warns on bypass routes; it does not make Meta-side training
stop for traffic that never passes through it.
