# Atlas Compute

A Bittensor subnet for CPU virtual machines. Miners bring physical hosts, validators measure what those hosts really deliver, and tenants get full Linux machines with root, a persistent disk and KVM inside.

This repository contains the miner node agent (`atlas-node`), validator (`atlas-validator`), tenant gateway (`atlas-gateway`) and reverse-connection relay (`atlas-relay`).

**What an instance is**

| | |
| --- | --- |
| Isolation | One QEMU/KVM virtual machine per instance, its own kernel |
| Sizes | S: 2 vCPU, 4 GiB, 20 GiB · M: 4 vCPU, 8 GiB, 40 GiB · L: 8 vCPU, 16 GiB, 50 GiB |
| Nested virtualization | `/dev/kvm` works inside the instance |
| Network, `closed` (default) | Reaches only the addresses on its allow list |
| Network, `open` | Public internet, SSH forwarded from the host |
| Lifecycle | Create, pause, resume, destroy; every destroy returns a verified record |
| Disk | Kept when the machine stops, crashes or the host reboots; deleted only by destroy |
| Memory and disk | Never oversold: an instance is admitted only if its memory fits in RAM and its full disk fits on the host |

Capacity is counted in units. One unit is one S instance; M is two units, L is four.

---

## Quick start for miners

Miners are companies that own their hardware and run it in a data centre they operate. Servers rented from a hosting provider, resold capacity, VPSs and cloud instances are not accepted. Each host is a **physical** x86-64 machine with at least 8 hardware threads, 24 GiB of memory and NVMe storage, running Ubuntu 22.04 or 24.04 with hardware virtualization and nested virtualization enabled. Apply at [atlasbox.cloud/providers/apply](https://atlasbox.cloud/providers/apply) with your company details, hotkey ss58 address and machine details, and wait for approval of the host. Once approved, register the hotkey (`btcli subnet register --netuid 130`), then connect the node to the relay as below. Registration alone does not grant admission: validators and gateways configured with the operator's approval list exclude unlisted hotkeys. Only the hotkey goes on the host; leave your coldkey on your own computer.

```bash
# 1. Packages
sudo apt-get update
sudo apt-get install -y qemu-system-x86 qemu-utils cloud-image-utils nftables openssh-client python3-venv git

# 2. Nested virtualization (Intel shown; use kvm_amd on AMD), then reboot or reload the module
echo "options kvm_intel nested=1" | sudo tee /etc/modprobe.d/kvm-nested.conf

# 3. atlas-node
git clone https://github.com/atlas-compute/atlas-compute.git && cd atlas-compute
python3 -m venv .venv && .venv/bin/pip install -e .

# 4. Base image, checked against the publisher's SHA-256
sudo .venv/bin/atlas-node image pull

# 5. Check the host
sudo .venv/bin/atlas-node selftest

# 6. Connect to the relay (no inbound API port or axon announcement needed)
sudo .venv/bin/atlas-node run --wallet miner --hotkey default \
    --public-host <this host's public IP>

# 7. See what the node is doing, and how validators score it
sudo .venv/bin/atlas-node status
```

Run step 6 as a systemd service so it comes back after a reboot. Instances keep running while the node restarts, and tenant instances are started again from their disks after a host reboot. For 30 seconds after it starts, the node answers `503` to everything; this keeps a request captured before the restart from being replayed.

The subnet's netuid, validator and gateway hotkeys and relay URL are defaults in `atlas_compute/network.py`; override them with `--netuid`, `--validators`, `--gateways` and `--relay`. The relay replaces opening inbound API port 8091 and running `announce`. Tenant SSH ports still need to be reachable. See [the relay guide](docs/relay.md) for running the relay, listener separation, limits and trust model.

For **direct mode**, pass `--relay ""`, open API port 8091 to authorized callers and publish the address:

```bash
.venv/bin/atlas-node announce --wallet miner --hotkey default --netuid <netuid> --ip <public IP> --port 8091
```

Direct mode keeps its existing all-interface API listener. With `--relay`, the API uses a private ephemeral loopback listener for dispatch; add `--direct-http` to opt into an additional listener, bound to loopback by default. Use `--host` and `--port` to configure that listener.

Each virtual machine runs as its own unprivileged numeric user (`--uid-base` plus the instance's slot, 200000 upward by default; no account needs to exist), in its own directory, under a seccomp sandbox and a memory ceiling. Make sure that range does not overlap users you already have.

By default the node offers every S unit that fits in memory after 8 GiB is set aside for the host and that has a hardware thread for each of its two vCPUs. Use `--units` to offer fewer; offering more is refused. Validators accept hosts of 4 units or more. Disks are thin, so the node also keeps count of the space it has promised and refuses a new instance when the host could not hold every disk at full size plus a 10 GiB reserve.

### atlas-node commands

| Command | What it does |
| --- | --- |
| `atlas-node selftest` | Checks the host: bare metal, KVM, nested virtualization, tools, firewall, images, capacity |
| `atlas-node image pull [name]` | Downloads a base image and verifies its checksum |
| `atlas-node image list` | Shows which images are installed |
| `atlas-node run` | Serves the node API |
| `atlas-node status [--json]` | Capacity, counters and running instances on this machine, and each validator's last report on this node: qualified or not, every requirement with the measured value, the last probe and the last capacity test |
| `atlas-node announce` | Publishes the node's address on chain |

### What the node changes on your host

- One nftables table, `inet atlas`, rebuilt whenever an instance starts or stops. Nothing outside it is touched.
- One tap device per instance, named `atlas<slot>`, with a `/30` from `10.210.0.0/16`.
- `net.ipv4.ip_forward` is set to 1.
- Files under `--state-dir` (default `/var/lib/atlas-node`): images, instance disks, the node's control key and its state.
- One control group per instance under `/sys/fs/cgroup/atlas`, holding the memory ceiling.

If another firewall on the host drops forwarded packets by default (Docker does), instance traffic also needs an accept rule there. `atlas-node selftest` warns about this.

---

## Quick start for validators

```bash
git clone https://github.com/atlas-compute/atlas-compute.git && cd atlas-compute
python3 -m venv .venv && .venv/bin/pip install -e .

.venv/bin/atlas-validator run --wallet validator --hotkey default --netuid <netuid> \
    --miners-file ./approved-miners.json --relay-url http://127.0.0.1:8093 \
    --canary-allowed <ip:port you control> --canary-blocked <another ip:port you control>
```

With `--relay-url`, targets must still be registered in the subnet snapshot and approved; disconnected targets fail reachability checks. Omit it to use axon addresses in direct mode. The URL must reach the private relay caller listener. Third-party validators need access to that listener to probe relayed nodes.

The two canary endpoints are how the validator tests network isolation: a probe is allowed to reach the first and must not be able to reach the second. Any TCP listener works. Without them the egress checks are skipped.

Results are kept in `~/.atlas-validator` (`--state-dir`). Measuring and setting weights run independently, so a slow or misbehaving node cannot hold back the weights.

Create `approved-miners.json` before starting, as described under [Operator approval](#operator-approval). Use the same approval list for every validator and gateway.

Useful one-off commands:

```bash
# Probe a single node and print every check and measurement
.venv/bin/atlas-validator probe --wallet validator --url http://127.0.0.1:8093/v1/nodes/<node-hotkey> --miner <node hotkey> --miners-file ./approved-miners.json

# Run the capacity test on a single node
.venv/bin/atlas-validator fill --wallet validator --url http://127.0.0.1:8093/v1/nodes/<node-hotkey> --miner <node hotkey> --miners-file ./approved-miners.json

# Scores from the results on disk, computed the way the running validator computes them
.venv/bin/atlas-validator scores --miners-file ./approved-miners.json [--usage-file <file>]
```

---

## Quick start for gateways

The gateway turns a storefront order into a tenant instance and manages it afterwards. It holds a gateway hotkey; each participating miner must include that hotkey in `atlas-node run --gateways`. It uses the same signed requests and verified node answers as the validator. A signature identifies the node; it does not prove that the node's reported machine, capacity or destruction facts are true. The trust limits below apply to the gateway too.

```bash
python3 -m venv .venv && .venv/bin/pip install -e .

# Discover connected relay nodes, then place an order
.venv/bin/atlas-gateway nodes --wallet gateway --relay-url http://127.0.0.1:8093 --miners-file ./approved-miners.json --json
.venv/bin/atlas-gateway create --wallet gateway --relay-url http://127.0.0.1:8093 \
    --miners-file ./approved-miners.json --order customer-123 --tier M --ssh-key @customer.pub --json

# Manage the order using its recorded node address
.venv/bin/atlas-gateway show customer-123 --wallet gateway --miners-file ./approved-miners.json --json
.venv/bin/atlas-gateway pause customer-123 --wallet gateway --miners-file ./approved-miners.json
.venv/bin/atlas-gateway resume customer-123 --wallet gateway --miners-file ./approved-miners.json

# Reconcile, finish pending lease deliveries and publish usage every 60 seconds
.venv/bin/atlas-gateway run --wallet gateway --miners-file ./approved-miners.json --out ./usage.json --interval 60
```

Relay discovery uses connected hotkeys and keeps the existing gateway approval checks. For direct chain discovery, replace `--relay-url` with `--netuid <netuid>`. For static discovery without a chain, write `nodes.json` as a JSON list of `{"hotkey": "<node hotkey>", "url": "http://<node>:8091"}` objects and use `--nodes-file nodes.json` instead of `--relay-url` or `--netuid`. Unreachable nodes and nodes that refuse this hotkey's inventory request are skipped. Lifecycle operations use the node address saved with the order and do not require chain access. Wallet arguments are `--wallet`, `--hotkey` (default `default`) and `--wallet-path`; chain arguments are `--network` and `--netuid`, as for the other CLIs.

Placement queries inventories and filters for the requested image, the `open` profile, enough free units and enough `disk_available_gib` when that optional field is present. Free units are `units_total - units_orders - units_probes`. Among nodes that fit, the gateway chooses the fewest free units, breaking ties by hotkey. Older nodes without the disk field are considered by units alone. A signed `409 full` advances to the next candidate. Optional `--scores-file` accepts a JSON `{hotkey: score}` mapping; `--score-threshold` excludes scores below the threshold (missing scores count as zero). Scores filter candidates without changing their placement order.

Orders use `open`, which forwards SSH from the node's public host, and return `hotkey`, `instance_id`, `ssh_host`, `ssh_port` and state. Create waits for a new instance to run. The same order ID and parameters return the recorded placement; changing its parameters is rejected. An instance ID is derived from the gateway hotkey and order ID. Before sending create, the gateway durably saves its chosen node and checks that ID on the node. If the gateway crashes after acceptance, a retry recovers that instance. An uncertain request stays pinned to its node: timeouts never cause placement on another node. An unresolved intent older than the node's 24-hour record retention is not recreated if the node no longer knows it. Destroyed, failed and gone orders are retained and never automatically replaced; use a new order ID for a new machine.

One SQLite database lives under `--state-dir` (default `~/.atlas-gateway`), with WAL and transactions for durability. A Linux process lock serializes operations across CLI invocations, including network operations; the lock is released on process exit. Keep all invocations for a gateway on the same local state directory, preserve it across restarts, and back it up. Separate state directories or loss of this database do not provide cross-node idempotency. Orders are scoped to the owning hotkey even when the database is shared. The database retains SSH endpoints, state, timestamps and destruction records after the node forgets them.

`reconcile` reads nodes and marks missing or stopped instances; it never destroys or reschedules them. Failed reads keep the last known state with `reachable: false`. `usage` reconciles before atomically replacing its output with `{hotkey: units}` for this gateway's confirmed running tenant instances only, using the sizes in `tiers.py`. Paused, stopped, missing and unreachable instances count as zero. Pass this file to `atlas-validator run --usage-file ./usage.json`; it is a current usage snapshot, not payment processing. Multiple gateways need an external aggregator and separate output files.

Orders start at lease epoch 1 with `ttl_seconds: 0` (no expiry). Renewal increases the epoch; an undelivered or uncertain update retries the same epoch. `run` reconciles, retries lease epochs whose delivery is still pending and exports usage on each interval; it never raises an epoch on its own, use `renew` for that. Lease renewal does not extend a TTL or prove tenant services enforce fencing; services must reject stale epochs as described in [the protocol](docs/protocol.md). Stopping the gateway does not destroy or expire its instances.

### atlas-gateway commands

All commands accept `--wallet`, `--hotkey`, `--wallet-path`, `--state-dir`, `--network`, `--netuid`, `--nodes-file`, `--relay-url`, `--miners-file` and `--json`. Commands returning data print JSON; `--json` selects compact JSON suitable for programs. `run` writes usage to its output file and logs failures to stderr.

| Command | What it does |
| --- | --- |
| `atlas-gateway nodes` | Lists approved reachable nodes with signed inventories and marks unapproved nodes as not placeable |
| `atlas-gateway create --order <id> --tier S\|M\|L --ssh-key <key or @file>` | Places an order; repeat `--ssh-key` for multiple keys, optionally set `--image` |
| `atlas-gateway show <order>` | Refreshes an order from its node |
| `atlas-gateway list [--json]` | Lists recorded orders for this hotkey |
| `atlas-gateway pause <order>` | Pauses a running instance |
| `atlas-gateway resume <order>` | Resumes a paused instance |
| `atlas-gateway start <order>` | Starts a stopped instance from its disk and waits for it |
| `atlas-gateway destroy <order>` | Requests destruction and retains the returned record |
| `atlas-gateway renew <order> [--epoch <n>]` | Advances a lease epoch or retries a pending delivery |
| `atlas-gateway reconcile` | Refreshes recorded states without destroying anything |
| `atlas-gateway usage --out <file>` | Atomically writes the settlement feed |
| `atlas-gateway run --out <file> [--interval <seconds>]` | Loops reconcile, retry of pending lease deliveries and usage export |

### Python gateway API

```python
import asyncio
import bittensor as bt
from atlas_compute.gateway import Gateway, StaticDiscovery

async def provision():
    wallet = bt.Wallet(name="gateway", hotkey="default")
    gateway = Gateway(wallet.hotkey, StaticDiscovery("nodes.json"), state_dir="./gateway-state",
                      miners_file="./approved-miners.json")
    order = await gateway.create("customer-123", "M", ["ssh-ed25519 <public-key-data> customer"])
    print(order["ssh_host"], order["ssh_port"])
    await gateway.usage("./usage.json")

asyncio.run(provision())
```

`Gateway` exposes async `nodes()`, `create(order_id, tier, ssh_keys, image="ubuntu-2404")`, `show(order_id)`, `list()`, `pause(order_id)`, `resume(order_id)`, `start(order_id)`, `destroy(order_id)`, `renew_lease(order_id, epoch=None)`, `renew_leases()`, `reconcile()`, `usage(out)` and `run(out, interval=60)`. Orders are dictionaries; node and order listings are lists of dictionaries. No persistent HTTP session needs closing. The constructor also accepts `miners_file`, `scores`, `score_threshold`, `request_timeout`, `ready_timeout` and `poll_interval`. Invalid parameters raise `ValueError`, unknown orders raise `KeyError`, node refusals raise `GatewayError`, and unverifiable or unreachable responses raise the existing `NodeError` from `atlas_compute.validator.client`.

For relay discovery, pass `RelayDiscovery("http://127.0.0.1:8093")`, exported from `atlas_compute.gateway`. For chain discovery, pass `ChainDiscovery(chain)` with the existing `atlas_compute.validator.chain.BittensorChain`. It reads the same subnet snapshot as the validator and never sets weights. Custom discovery sources implement `async nodes() -> list[NodeAddress]`; both types are exported from `atlas_compute.gateway`.

### Operator approval

Review each miner's company and machine before approving its hotkey. Approve only companies that own the hardware and run it in their own data centre; servers rented from a hosting provider, resold capacity and virtual servers must not be offered as nodes. Ask miners to apply and wait for approval before registering and connecting. Approval is an operator decision, separate from subnet registration and from the node's lists of trusted validators and gateways.

Create an approved miners file containing either a JSON list of hotkey ss58 strings or an object with a `miners` list:

```json
{"miners": []}
```

Add the reviewed miners' actual ss58 addresses to that list. An empty list admits nobody. Every entry must be a well-formed hotkey ss58 address with a valid checksum; a malformed entry or duplicate rejects the entire file. This file holds approvals only; `--nodes-file` remains a separate source of node addresses for gateways without chain discovery.

Pass `--miners-file ./approved-miners.json` to `atlas-validator run`, `scores`, `probe` and `fill`, to gateway commands, especially `nodes`, `create` and `run`, and to `atlas-relay`. Without the option, admission stays open to every registered hotkey and each program logs one warning at startup. There is no implicit default approval file: configure the option on every invocation and on every participating validator and gateway.

The validator reloads before measurement rounds and weight calculations. The gateway reloads each `run` cycle, when listing placement candidates and before creating a new instance. Replace the file atomically to publish edits without a restart. Missing, unreadable or invalid files prevent startup. If a running process cannot read a valid replacement, it logs an error each cycle and retains its last good list, including an empty list; it never switches to open admission. A new process must read a valid file and cannot inherit another process's cached list.

Only approved hotkeys are measurement targets and can earn miner scores or weight. Stored measurements and settlement usage for a removed hotkey no longer count. Weight follows the [scoring rules](docs/scoring.md): every qualified miner gets the same share; with no earners it goes to the owner UID, or no weights are submitted if the owner is unregistered. The owner remains the burn destination even if it is not an approved miner.

Gateway listings identify unapproved nodes with `approved: false`, `placeable: false` and `admission: "not approved"` in both normal and `--json` output, without requesting their inventories. Approved reachable nodes have `approved: true`; inventory, image, capacity and score checks still determine placement. Removal prevents new tenant instances. Existing orders remain visible and support show, pause, resume, start, destroy, renew and reconcile using their saved node addresses, and running orders still appear in the usage feed. A retry of an interrupted create may recover an existing instance on a removed node, but cannot create a missing instance there.

---

## How nodes are measured

A validator starts a short probe instance on the node, runs measurements inside it, destroys it, and checks the answers. See [docs/scoring.md](docs/scoring.md) for the formula and [docs/protocol.md](docs/protocol.md) for the API.

| Check | How |
| --- | --- |
| The instance starts, and how fast | Time from the request until the instance answers |
| CPU | A hash chain whose length the validator chooses and recomputes, timed on the validator's clock |
| Memory | Most of the instance's memory is written and read back |
| Disk | Sequential write and read, random reads that bypass the guest's cache; instance disks do not use the host's cache either |
| Nested virtualization | A small virtual machine is started inside the instance |
| Physical host | The cost of a virtual machine exit, which rises with every extra layer underneath |
| Network isolation | Connections to the validator's canary endpoints from inside the instance |
| Lifecycle | State is consistent; after destroy the instance cannot be used and the record is complete |
| Capacity | Every free unit fills its memory at the same moment and holds it, then all run CPU work at once and must keep at least 40% of the speed of one unit alone, on every node at once |
| Hardware floor | Fastest verified CPU rate at least 30% of the reference host's, median disk random reads at least 5,000 IOPS, at least 4 units confirmed |

Validators also take light measurements of running tenant instances. Those return numbers only (a validator never gets a shell in a tenant's instance) and are recorded for operators to look at; they do not enter the score, because a tenant is root in its instance and controls what such a measurement sees.

A tenant order always wins over a probe. When a node is full, probes are evicted and the validator records nothing against the node, as long as that stays the exception or tenants are known to be paying for the node's units.

---

## Limits

Read these before relying on the subnet.

- **The host operator can read an instance.** Whoever controls the host controls the virtual machine's memory and disk. Do not keep long-lived credentials in an instance; use short-lived ones bound to the lease epoch.
- **Measurements are evidence, not proof.** Only the CPU work is verified by recomputation. Memory, disk, nested virtualization, egress and destruction results are produced on the miner's side and signed by the miner; a node that fabricates them consistently is not caught by a probe alone. What keeps them honest is the cost of delivering the verified CPU work on demand, the usage term (tenants do not pay for machines that do not work) and repeated measurement over time. Treat scores as a strong signal, not an audit.
- **The capacity test bounds memory, it does not prove it.** All units must fill and hold their memory inside one time window on the validator's clock, which rules out taking turns, but the fill itself is reported by the instance. The CPU phase is timed on the validator's clock and a sample of its work is recomputed.
- **Destruction records are signed by the node.** The node verifies each fact before reporting it, and validators test that a destroyed instance is unusable. Nobody outside the host can prove a disk was wiped.
- **Signatures do not provide confidentiality.** Relay WebSockets use TLS, but the relay and a TLS-terminating CDN can read API traffic. Direct HTTP mode needs TLS or a private network for sensitive commands. The relay can drop or delay traffic but cannot forge signed request contents or response bodies; HTTP response status is not covered by the existing signature. See [the relay trust model](docs/relay.md#trust-model).
- **Relayed nodes require caller access.** Third-party validators need access to a relay caller listener; relayed nodes do not expose an inbound public API by default.
- **Starting an instance is a cold boot**, around ten seconds once the image is cached and tens of seconds otherwise. Pre-warmed instances are not implemented yet.
- **IPv4 only** inside instances; other traffic to or from an instance is dropped.
- **A machine process is confined, not trusted.** It runs unprivileged, sandboxed and under its own user, but there is no mandatory access control profile on top. Keep QEMU patched.
- **A tenant instance that keeps stopping** is restarted three times and then stays stopped, disk intact, until the gateway starts or destroys it.

---

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

The tests run the real agent and the real probe against a node whose "instances" are processes on the test machine. `atlas-node run --runtime none` serves the API without starting virtual machines.
