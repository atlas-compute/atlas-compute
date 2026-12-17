# Reverse-connection relay

The relay carries the existing node HTTP API over a node-initiated WebSocket.
A node connects to `wss://<relay>/v1/connect`; gateways and validators use a
separate private HTTP listener. The node sees the relay endpoint and signed
caller hotkeys, without receiving caller network addresses. Tenant SSH and VM
network traffic remain separate from this API transport.

## Running the components

Install the project as usual to get the `atlas-relay` entry point. Run the relay
behind an HTTPS reverse proxy:

```bash
atlas-relay --audience https://<relay> --miners-file ./approved-miners.json
```

The node-facing listener defaults to loopback port 8092, for the reverse proxy.
The caller listener defaults to loopback port 8093. Their bind addresses and
ports are separately configurable with `--node-host`, `--node-port`,
`--caller-host`, and `--caller-port`.

```bash
atlas-node run --wallet miner --validators <validator-hotkeys> \
    --gateways <gateway-hotkeys> --relay wss://<relay>/v1/connect
atlas-gateway nodes --wallet gateway --relay-url http://127.0.0.1:8093 \
    --miners-file ./approved-miners.json
atlas-validator run --wallet validator --netuid <netuid> \
    --relay-url http://127.0.0.1:8093 --miners-file ./approved-miners.json
```

The node's default audience is the HTTPS origin of its WebSocket URL. An
explicit `--relay-audience` must match the relay's configured audience byte for
byte. Audiences should uniquely identify a relay deployment. Plain `ws` is
accepted only for localhost development; public connections require `wss`
with normal certificate verification. Nodes reconnect with exponential backoff
and jitter, starting at 0.5–1 seconds and reaching 30–60 seconds. A connection
lasting at least 60 seconds resets the backoff.

With `--relay`, there is no public node API listener. A private ephemeral
loopback listener dispatches requests into the same aiohttp application as
direct mode, including its authentication and nonce store. Use `--direct-http`
to add an API listener on port 8091, bound to loopback by default; `--host` and
`--port` customize that explicit listener. Without `--relay`, the existing
all-interface port 8091 behavior is unchanged.

No axon announcement is needed for relay transport. Validators still obtain
the registered neuron set from their subnet snapshot and apply approval.
Registered, approved miners remain probe targets when disconnected, so failed
reachability is recorded instead of silently removing them from measurement.
Relay discovery supplies connected hotkeys to the gateway, which applies its
existing approval and placement checks. Static and chain discovery remain
available. Orders retain the relay address used at placement.

For one-off measurements, give `probe` or `fill` the full node-specific caller
URL, for example `--url http://127.0.0.1:8093/v1/nodes/<hotkey> --miner <hotkey>`.
These manual commands retain their existing approval checks.

## Trust model

The relay is transport only. It never signs requests for callers or answers for
nodes, and it has no wallet or chain connection. The caller's btauth/1 signature
binds method, exact node path including query, body, nonce, sender and receiving
hotkey. The host and relay routing prefix are not signed. The relay removes
only `/v1/nodes/<hotkey>` before forwarding. It does not forward caller IP,
`Host`, cookies, proxy headers, or arbitrary HTTP headers to the node.

Node answers retain their `X-Atlas-Signature` over the request nonce and body.
`NodeClient` verifies that signature against the intended node. Changing the
body or substituting another node's answer fails verification. Replaying a
request fails at the node's existing nonce store, shared by relay and direct
traffic and preserved across WebSocket reconnects. The existing 30-second
startup guard still protects process restarts. Relay delays do not extend the
node's btauth freshness window.

The relay can read request and response contents, observe traffic, drop,
delay, reorder or duplicate deliveries, disconnect nodes, and misrepresent
its discovery list. TLS protects transport to the relay, not confidentiality
from the relay or a TLS-terminating CDN. A relay cannot forge authenticated
request contents or signed response bodies. The existing response signature
does **not** bind HTTP status or Content-Type; those remain unsigned metadata.
This transport does not strengthen that existing signature scheme. Timeout,
unavailable, and relay-generated error responses are unsigned and fail
`NodeClient` verification as unreachable or untrustworthy answers.

Timeout or disconnect does not prove that an operation was not executed.
Existing order idempotency and reconciliation remain necessary. Timed-out
requests are removed from relay pending state; late responses are discarded.
Node dispatch has its own matching timeout and bounded concurrency. Dropping
a connection cancels dispatch tasks but cannot undo a VM operation already
accepted by the node.

An approved hotkey authenticates a node connection; this does not establish
subnet registration. The validator alone enforces registration from its chain
snapshot. The relay reloads `ApprovedMiners` every five seconds and at each
handshake. Removed hotkeys are disconnected. Invalid reloads retain the last
good list, as in the other services; invalid initial files prevent startup.
Without `--miners-file`, any hotkey may connect. A newly authenticated socket
replaces the previous socket for that hotkey and fails its pending calls with
502; late cleanup of the old socket cannot remove the replacement.

Third-party validators cannot reach relayed nodes unless they are given access
to a relay caller listener. That listener has no additional caller login: the
node continues to enforce signed caller authorization. Keep it private, or
protect remote access with a private network or authenticated tunnel. Approval
removal at the relay cuts off all API access, including management of existing
orders; the gateway's own admission policy is unchanged.

## Listener API

Only the node listener exposes `GET /v1/connect` (WebSocket upgrade). It has no
caller forwarding or discovery routes. Only the caller listener exposes:

- `GET /v1/nodes`: JSON array of `{hotkey, connected_since, last_seen}` records;
  timestamps are Unix seconds. This is connection state, not an inventory.
- `ANY /v1/nodes/{hotkey}/{path}`: forward the original HTTP method and exact
  node path/query. Only `X-Bittensor-*` and `Content-Type` headers are carried.
  Return the node status, `X-Atlas-Signature`, Content-Type and body.
- Optional `X-Atlas-Timeout`: positive finite seconds, default and maximum 300.
  `NodeClient` supplies its call timeout in this unsigned transport header.
  Client-side deadlines continue to apply independently.

A missing connection returns 502; expiry returns 504; saturation returns 503;
invalid forwarding metadata returns 400; oversized request bodies return 413.
A malformed or oversized reply disconnects the node and fails pending calls
with 502. No retry is performed by the relay.

## WebSocket frames, version 1

Each frame is a UTF-8 JSON text message. Bodies are strict base64 strings;
HTTP headers are string-to-string objects. Compression is disabled. Control
frames contain no request bodies.

1. Relay sends `{"type":"challenge","challenge":"<64 lowercase hex characters>","audience":"<configured audience>"}`.
2. Node sends `{"type":"auth","hotkey":"<ss58>","timestamp":<integer Unix seconds>,"signature":"<128 hex characters>"}`.
3. Relay verifies an sr25519 signature using the hotkey, then sends
   `{"type":"ready"}`. Failures close with WebSocket code 1008.

The signed payload is the concatenation of the UTF-8 bytes of
`atlas-relay/1\n`, the random 32-byte challenge rendered as hex, `\n`, the
base-10 timestamp, `\n`, the audience's UTF-8 byte length rendered in base 10,
`:` and the audience's UTF-8 bytes. The domain separator prevents use as a
btauth or response signature. Challenges are random and scoped to one
handshake; a signature captured on another connection does not authenticate.
Timestamps must be within 30 seconds in either direction. A signature for
another audience fails verification. Nodes check the audience against their
configuration before signing.

Request frame:

```json
{"type":"request","id":"<32 hex characters>","method":"POST","path":"/v1/instances?example=1","headers":{"Content-Type":"application/json","X-Bittensor-Nonce":"<nonce>"},"body":"<base64>","timeout":30.0}
```

The header object also contains all of the caller's other btauth headers.

Reply frame:

```json
{"type":"reply","id":"<same request id>","status":200,"headers":{"Content-Type":"application/json","X-Atlas-Signature":"0x<signature>"},"body":"<base64>"}
```

Request IDs correlate concurrent calls within a connection; they are not
cryptographic identities. Unknown reply IDs are ignored after full frame
validation, allowing late replies. Invalid frames close the connection.
Relay sends `{"type":"ping"}` and the node responds with `{"type":"pong"}`.
These update `last_seen` independently of HTTP traffic.

## Bounds and reverse-proxy configuration

- Request bodies: at most 1 MiB. The existing node HTTP parser may reject the
  exact 1 MiB boundary. Reply bodies: at most 4 MiB, matching `MAX_REPLY`.
- At most 320 in-flight requests per node, including caller body uploads, with
  no waiting queue. Node dispatch independently enforces the same bound.
- At most 64 pending handshakes, each with a 10-second deadline. Authentication
  JSON is limited to 4096 bytes. The WebSocket transport frame ceiling also
  applies before authentication, bounding buffering of rejected messages.
- Relay receive frame ceiling: base64 space for 4 MiB plus 16 KiB metadata
  (5,608,792 bytes). Node receive ceiling: base64 space for 1 MiB plus 16 KiB
  (1,414,488 bytes). Headers are limited to 32 entries and 8 KiB total;
  path/query to 8192 characters. The frame ceiling is an additional total bound.
- WebSocket heartbeats and application pings run every 20 seconds. Missing
  application activity for 60 seconds drops the node on the next maintenance
  cycle (five seconds). aiohttp also detects missing WebSocket pongs.

Configure the reverse proxy to preserve WebSocket `Upgrade` and `Connection`
handling and proxy only the node listener. Use TLS on the public endpoint.
Allow the documented frame sizes; leave compression disabled. Keep proxy/CDN
idle timeouts above the 20-second heartbeat interval, and allow long-lived
upgraded connections. Even with a CDN idle timeout below 100 seconds the
heartbeats keep idle connections active. Planned CDN connection rotation is
handled by reconnect.

Never publish the caller listener through the public virtual host or a
catch-all proxy route. Keep its default loopback binding when callers run on
the same machine. Disable access/body logging for sensitive API payloads at
proxies; the relay disables HTTP access logs and never logs bodies, signatures
or wallet material. Provision enough resources for the configured miner count;
per-node and handshake bounds are not a global miner admission quota.
