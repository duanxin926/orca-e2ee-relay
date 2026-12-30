# orca-e2ee-relay

[English](./README.md) | [简体中文](./README.zh-CN.md)

A lightweight, zero-dependency, multi-tenant WebSocket blind relay for connecting Orca hosts behind NAT/firewalls with remote Orca clients (desktop or mobile) without ever terminating end-to-end encryption.

## Why This Exists

Orca officially disabled/banned **computer-to-computer** connections on its official relay service. If you want to connect one computer (such as a home Mac or laptop) to a remote Orca host on another computer (such as an office workstation behind NAT), the official relay no longer supports it.

Self-hosting `orca-e2ee-relay` on your own server restores reliable, end-to-end encrypted **computer-to-computer** (as well as mobile-to-computer) remote Orca pairing under your own control, with multi-tenant channel isolation and zero plaintext visibility on the relay.

## Architecture

```
+-------------------+       TLS + WS (outbound)       +------------------------+       TLS + WS       +-------------------+
|  Host Machine     | ------------------------------> |  Caddy / Reverse Proxy | <------------------- |  Remote Client    |
|  (behind NAT)     |   /orca-e2ee-relay/host         |  relay.example.com     |  /orca-e2ee-relay/c/ |  (Desktop/Mobile) |
|                   |   X-Relay-Auth: <HOST_SECRET>   +-----------+------------+      <CHANNEL_ID>    +-------------------+
|  connector.mjs    |                                             | HTTP/1.1 Upgrade (127.0.0.1:3399)
|       |           |                                             v
|  127.0.0.1:6768   |                                 +------------------------+
|  Local Orca WS    |                                 |  relay.mjs             |
+-------------------+                                 |  Per-channel idle pool |
                                                      |  Blind byte-stream pipe|
                                                      +------------------------+
```

1. **Pre-warmed host pool**: `client/connector.mjs` on each Orca host opens outbound TLS/WebSocket connections to `/orca-e2ee-relay/host` and keeps a small pool idle with 1-byte heartbeats (`0x00`).
2. **On-demand claim**: When a remote client upgrades `/orca-e2ee-relay/c/<CHANNEL_ID>`, `relay.mjs` pops an idle host socket from **that channel's isolated pool** and sends a 1-byte claim (`0x01`).
3. **Local Orca dial & splice**: `connector.mjs` dials the local Orca WebSocket listener (`127.0.0.1:6768`, with automatic port discovery across `6768-6780`), replies with `0x02` (ready), and splices the two raw sockets (`pipe`).
4. **Blind E2EE forwarding**: After `101 Switching Protocols`, the relay forwards opaque WebSocket frames untouched. Orca's own end-to-end encryption remains strictly between the host and paired client.

## Multi-Tenant Isolation

- Every tenant gets an independent `channelId` (256-bit random hex) and `hostSecret` (256-bit random hex).
- Idle host pools, pending client waiters, and bridge counters are partitioned strictly by `channelId`.
- `relay.mjs` hot-reloads `channels.json` every 2 seconds (by inode/mtime/size). Revoking a channel or rotating its `HOST_SECRET` immediately drops its idle host sockets and cancels pending waiters without restarting the relay or disrupting other tenants.
- Optional single-tenant fallback via `RELAY_ENV_FILE` (`CHANNEL_ID` + `HOST_SECRET`) is supported alongside `channels.json`.

## Quickstart (Server)

Requires **Node.js 18+** (uses only Node.js built-in modules; no `npm install` needed).

### 1. Install files

```bash
sudo mkdir -p /opt/orca-e2ee-relay /etc/orca-e2ee-relay
sudo chmod 700 /etc/orca-e2ee-relay
sudo cp relay.mjs manage-channels.mjs run-watchdog.sh /opt/orca-e2ee-relay/
sudo chmod 700 /opt/orca-e2ee-relay/manage-channels.mjs /opt/orca-e2ee-relay/run-watchdog.sh
sudo cp .env.example /etc/orca-e2ee-relay/relay.env
sudo chmod 600 /etc/orca-e2ee-relay/relay.env
```

### 2. Provision a tenant channel

```bash
sudo /opt/orca-e2ee-relay/manage-channels.mjs add alice-mac
```

Save the printed `CHANNEL_ID` and `HOST_SECRET` securely—`HOST_SECRET` is shown **once** and stored only as a SHA-256 hash in `/etc/orca-e2ee-relay/channels.json` (`0600`).

### 3. Start the relay

Run directly or via the included `flock`-guarded watchdog:

```bash
node /opt/orca-e2ee-relay/relay.mjs
# or in the background via watchdog:
nohup /opt/orca-e2ee-relay/run-watchdog.sh >/dev/null 2>&1 &
```

Verify loopback health (never exposed to the public internet):

```bash
curl -s http://127.0.0.1:3399/internal-health
```

### 4. Caddy Reverse Proxy Snippet

Terminate TLS in Caddy and forward `/orca-e2ee-relay/*` to `127.0.0.1:3399`:

```caddyfile
relay.example.com {
    handle /orca-e2ee-relay/* {
        reverse_proxy 127.0.0.1:3399 {
            flush_interval -1
            transport http {
                versions 1.1
            }
        }
    }
}
```

> Do **not** expose `/internal-health` through your reverse proxy. `relay.mjs` also rejects `/internal-health` whenever the source is non-loopback or proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`) are present.

## Managing Channels (`manage-channels.mjs`)

All subcommands support `--json` and override the registry path via `RELAY_CHANNELS_FILE`:

```bash
# List channels (never prints full channelId or secret hashes)
./manage-channels.mjs list [--json]

# Create a new isolated channel (prints CHANNEL_ID and HOST_SECRET once)
./manage-channels.mjs add <label> [--json]

# Rotate HOST_SECRET while keeping CHANNEL_ID unchanged (existing idle hosts drop on reload)
./manage-channels.mjs rotate <label-or-channelId> [--json]

# Revoke a channel immediately (drops idle hosts and rejects new host/client upgrades with 401)
./manage-channels.mjs revoke <label-or-channelId> [--json]
```

## Host Machine Setup (`client/`)

On the host machine running Orca:

1. Create `~/.config/orca-relay/relay.env` (`chmod 600`):

```env
RELAY_HOST=relay.example.com
RELAY_PORT=443
RELAY_HOST_PATH=/orca-e2ee-relay/host
CHANNEL_ID=<your-64-hex-channel-id>
HOST_SECRET=<your-64-hex-host-secret>
LOCAL_ORCA_HOST=127.0.0.1
LOCAL_ORCA_PORT=6768
POOL_SIZE=3
```

2. Run the outbound connector:

```bash
node client/connector.mjs
```

3. Generate or rotate an Orca pairing link/QR pointing at your relay channel:

```bash
./client/show-or-rotate-pairing.sh
```

This invokes `orca pair --address "wss://relay.example.com/orca-e2ee-relay/c/<CHANNEL_ID>"` (forwarding any extra CLI arguments).

## Security Model

- **End-to-end encryption preserved**: `relay.mjs` is a blind byte-stream bridge after the WebSocket upgrade handshake; it has no access to Orca pairing keys or decrypted application payloads.
- **Hashed host secrets at rest**: `channels.json` stores only `secretHashSha256` (file mode `0600`, atomic rename writes). Authentication compares secrets and channel IDs with `crypto.timingSafeEqual`.
- **Zero plaintext secret/payload logging**: Logs record only connection IDs, channel labels, 8-character channel ID prefixes, pool counts, and status codes—never full `CHANNEL_ID`, `HOST_SECRET`, headers, or forwarded bytes.
- **Defense-in-depth health endpoint**: `/internal-health` accepts only direct loopback requests without proxy headers.

## Repository Layout

| File | Purpose |
| --- | --- |
| `relay.mjs` | Multi-tenant WebSocket blind relay server |
| `manage-channels.mjs` | CLI for listing, adding, rotating, and revoking channels |
| `run-watchdog.sh` | Single-instance `flock` restart loop for `relay.mjs` |
| `client/connector.mjs` | Outbound pre-warmed host connector bridging to local Orca |
| `client/show-or-rotate-pairing.sh` | Helper to invoke `orca pair` with the channel's `wss://` URL |
| `.env.example` | Annotated configuration template |

## License

[MIT](./LICENSE)
