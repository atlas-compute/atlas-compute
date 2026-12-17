# Node API

Every request is signed with the caller's hotkey in the standard Bittensor signed-request format (`btauth/1`) and names the node's hotkey as receiver. Requests older than 30 seconds or with a reused nonce are refused. Nonces are remembered in memory, so a node refuses every request (`503`) for the first 30 seconds after it starts; a request captured before a restart has expired by the time the node listens again.

Every answer is signed by the node: the `X-Atlas-Signature` header holds the node hotkey's signature over

```
atlas-resp/1 \n <request nonce> \n <sha256 of the response body>
```

A caller must verify it and discard answers that fail. The node does not sign answers to callers it does not know. Callers should also bound the size of what they read and treat every field as untrusted input; the validator in this repository reads at most 4 MiB per answer.

## Callers

| Caller | Configured with | May |
| --- | --- | --- |
| Validator | `--validators` | Read the inventory, create and manage its own probes, take light measurements of any running instance, report how it scored the node |
| Gateway | `--gateways` | Read the inventory, create and manage its own tenant orders |

An instance can be shown, changed, used and destroyed only by the hotkey that created it. A validator cannot touch another validator's probes or any tenant order; a gateway cannot touch probes or another gateway's orders.

## Routes

| Route | Caller | Purpose |
| --- | --- | --- |
| `GET /v1/inventory` | both | Host facts, capacity in units, tiers, images, running instances |
| `POST /v1/instances` | both | Create an instance |
| `GET /v1/instances/{id}` | owner | State of an instance |
| `DELETE /v1/instances/{id}` | owner | Destroy it; returns the destruction record |
| `POST /v1/instances/{id}/exec` | owner | Run a command inside it |
| `POST /v1/instances/{id}/measure` | validator | Light measurement of any running instance |
| `POST /v1/instances/{id}/lease` | owning gateway | Raise the lease epoch |
| `POST /v1/instances/{id}/pause`, `/resume` | owning gateway | Stop and continue the virtual CPUs |
| `POST /v1/instances/{id}/start` | owning gateway | Start a `stopped` instance again from its disk |
| `POST /v1/report` | validator | How the validator scored this node; stored for `atlas-node status` |

### Inventory

The inventory may include `disk_available_gib`: the disk space in GiB the node can still promise to new instances, after existing commitments and its reserve. It is the runtime's storage headroom for all held instances minus the node's storage reserve, clamped to zero, using the same calculation as create admission. Held instances include starting, running, paused, stopped and destroying instances. Existing inventory fields are unchanged.

Callers must accept inventories without this field. A gateway using an older node places by free units alone and tries its next candidate on a signed `409 {"error": "full"}` response.

### Create

```json
{
  "instance_id": "8 to 32 characters, a-z and 0-9, chosen by the caller",
  "tier": "S",
  "image": "ubuntu-2404",
  "profile": "closed",
  "allow": ["203.0.113.7:443", "198.51.100.0/24"],
  "ssh_keys": ["ssh-ed25519 AAAA... name"],
  "lease_epoch": 1,
  "ttl_seconds": 0
}
```

- Creating the same `instance_id` again returns the existing instance, so a create can be retried safely. While the first create of an id is still being decided, a second one gets `409 {"error": "instance is being created"}`; an id is never launched twice.
- `allow` entries are IPv4 addresses or networks no wider than `/8`, with an optional TCP port. Host names are not accepted: a closed instance has no DNS.
- A validator's instance is always a probe: `closed`, no SSH keys, destroyed after at most 900 seconds.
- `409 {"error": "full"}` means there is no free capacity, in units or in disk space the node can still promise. For a gateway, probes are evicted first.
- `409 {"error": "no free SSH port"}` means an `open` instance could not be given a forwarded port.
- For tenant orders, `ttl_seconds: 0` means no expiry. A positive TTL sets the expiry relative to creation time; the lease route does not extend it.

States: `starting` → `running` ⇄ `paused` → `destroyed`, or `failed`.

- `stopped`: the machine of a tenant instance is not running (it crashed, was shut down from inside, or the host rebooted). The disk is kept and the instance still holds its units. The node starts it again by itself up to three times; after that it stays `stopped` until the gateway calls `/start` or destroys it. A probe whose machine stops is destroyed.
- `destroying`: a destroy was requested but the node could not yet verify that the process, disk and link are gone. The instance keeps its units, address and port, has no network, and cleanup is retried until it succeeds.

### Exec

```json
{"command": "uname -a", "stdin_b64": "", "timeout": 60}
```

Returns `exit_code`, `stdout_b64`, `stderr_b64` (each capped at 1 MiB) and `seconds`.

### Destroy

The answer carries what the node verified after the fact:

```json
{"state": "destroyed",
 "destruction": {"process_gone": true, "disk_removed": true, "link_removed": true, "rules_removed": true, "complete": true}}
```

While any of the first three facts is false the state is `destroying`, not `destroyed`, and `complete` is false. The record stays readable for 24 hours.

### Lease epochs

Each instance carries a lease epoch that only increases. It is written to `/etc/atlas/lease.json` inside the instance, atomically and one update at a time, always with the newest epoch the node holds. The answer says whether it was `delivered`; an epoch that could not be delivered (the instance was paused or starting) is delivered when the instance runs again, and the same epoch may be sent again until it has arrived. A tenant that loses contact with an instance raises the epoch before rescheduling the work, and makes its own services refuse requests that present an older epoch. An instance that was presumed dead and comes back then holds a stale epoch and cannot act twice.

## Network profiles

Every instance has its own point-to-point link to the host; instances never share a network segment.

| | closed | open |
| --- | --- | --- |
| Outbound | Allow list only | Everything except private, link-local and shared address space, and TCP port 25 |
| Inbound | None | SSH, on a host port given in `connection` |
| To the host or other instances | Never | Never |
| Source address | Must be the instance's own | Must be the instance's own |

The source address is checked before anything else. Connection state is tagged per instance lifetime: a packet is accepted as part of an existing connection only if that connection was opened under this instance's own rules, so state left by an earlier instance on the same address, or belonging to another instance, is never honoured. Forwarded SSH is accepted only for traffic addressed to the host itself that came through the forward.
