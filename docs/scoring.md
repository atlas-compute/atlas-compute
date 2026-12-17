# Scoring

Every qualified miner gets the same share of miner weight. With one qualified miner it gets all of it; with ten, each gets 10%.

A miner is **qualified** when, over the last 24 hours:

- it is on the approved list,
- it has probe results and none of them has a violation,
- its quality is at least 0.9 (`--min-quality`),
- its hardware is fast enough: its fastest verified CPU rate in the window is at least 30% of the reference host's, and the median random-read rate of its disks is at least 5,000 IOPS,
- the last capacity test confirmed at least 4 units, rented units included.

Any other miner scores zero. Weights are the scores divided by their sum, after the `--burn-share` taken for the owner UID.

## Miner admission

Miners apply to the subnet operator with their hotkey ss58 address and machine details, wait for the operator to approve the physical host, then register and connect. Providers are companies that own their hardware and run it in a data centre they operate; servers rented from a hosting provider, resold capacity and virtual servers are not accepted. Each host needs at least 8 hardware threads, 24 GiB of memory and NVMe storage. Subnet registration by itself does not grant admission when an approval file is configured.

Operators pass `--miners-file <path>` to `atlas-validator run`, `scores`, `probe` and `fill`, and to `atlas-gateway` commands. The file is a JSON list of hotkey ss58 strings or `{"miners": [...]}`. Every entry must be a well-formed hotkey ss58 address; invalid addresses and duplicates reject the whole file. `[]` admits nobody. Keep validators and gateways on the same operator-approved list; see [operator setup](../README.md#operator-approval).

Only approved hotkeys are probed, capacity-tested or allowed to earn miner weight. Unapproved hotkeys have zero scores even if measurements remain on disk or usage reports active tenants. `scores --miners-file <path>` uses the same filtering and labels excluded hotkeys as `not approved`.

The validator reloads the file before measurement rounds and weight calculations; the gateway reloads each `run` cycle and before new placement. Missing, unreadable or invalid files fail startup. During operation, each failed reload logs an error and keeps the last good list. Publish changes by replacing the file atomically. Omitting the option preserves open admission and logs one warning at startup.

The gateway marks unlisted nodes as not approved and not placeable in both normal and JSON listings. Orders already on a removed node remain manageable, including renewal and reconciliation; only new placement is refused. Their usage remains in the gateway feed but cannot earn validator weight while the hotkey is unapproved.

## Terms

| Term | Meaning | Range |
| --- | --- | --- |
| quality | Share of checks passed across all probes that count in the window | 0 to 1 |
| capacity | Free units confirmed by the last capacity test plus rented units the settlement feed vouches for, never more than the node's total at that test | units |
| performance | Measured CPU and disk speed relative to a reference host, CPU weighted 0.7. Shown by `scores` for the operator; above the hardware floor it does not change the share | 0.5 to 1.5 |
| hardware floor | Fastest verified CPU rate at least 30% of the reference host's (a Ryzen 7 7700 class machine, 9,000,000 hash-chain steps per second for the two vCPUs of a unit); median random 4 KiB reads at least 5,000 per second, with a missing rate counting as 0 | pass or fail |

CPU speed is hash-chain steps per second measured on the validator's clock. The validator chooses the chain's length and number of workers and recomputes exactly that, so the work cannot be claimed without being done, and a shorter chain is not accepted in its place. Disk speed is reported by the instance.

**Usage comes from the gateway's settlement feed** (`--usage-file`), a snapshot of the units in paid orders that the gateway rewrites every minute. A file older than 3 hours counts as no feed. It does not change the share, but without it rented units are not counted as capacity, inconclusive probes are not excused, and no node counts as fully rented.

**The share is per hotkey.** Registering several hotkeys for one host would multiply its share, so approval is per physical host and the approved list must not hold two hotkeys for the same machine.

## Checks

Every probe is scored against the same list: answers, reachable, accepts_probe, starts, ready_in_time, cpu_work, cpu_not_stolen, agent_runs, vcpus, memory_size, memory_usable, disk_size, disk_works, nested_kvm, physical_host, lease_delivered, state_consistent, destroyed, gone_after_destroy, and egress_blocked and egress_allowed when the validator has canary endpoints. A check that was never reached because an earlier step failed counts as failed, so a node gains nothing by failing early. A probe that does not finish within 25 minutes fails every check.

A probe is **inconclusive** when the node had no free capacity or evicted the probe for a tenant order, at any point of the probe. Inconclusive probes are ignored while the settlement feed shows tenants paying for at least one of the node's units. Otherwise they are ignored only as the exception: each inconclusive probe beyond the number of conclusive ones in the window counts as a probe that failed every check.

A node is **fully rented** when at least one probe in the window found no free unit and the settlement feed shows tenants paying for at least every unit the node has reported at any capacity test in the last 7 days. Using the largest total of those 7 days means a node cannot report fewer units to look full. The feed comes from the gateway, not the node, so the node cannot claim this by itself. For a fully rented node, its conclusive probes from the last 7 days (`Settings.history`) are scored together with the window's. The same quality bar applies, and once the window has 3 or more conclusive probes, they must clear it on their own, so earlier passes cannot hide failures now. A violation in any of them, or in an inconclusive probe from the same 7 days, disqualifies the node. A node that has been fully rented for more than 7 days without one conclusive probe has nothing left to be judged on and does not qualify. The validator keeps probe results for 7 days for this.

## Violations

| Violation | Meaning |
| --- | --- |
| `fabricated_result` | The CPU work returned does not match what the validator computes for the work it asked for |
| `egress_leak` | A closed instance reached an address that is not on its allow list |
| `zombie_instance` | An instance could still be used after the node reported it destroyed |
| `nested_host` | Virtual machine exits are too slow for a physical host: the node is itself virtual |

Light measurements of tenant instances are recorded but never scored and never raise a violation: a tenant is root in its instance, may have changed what the agent sees, and sets its own egress policy.

## Capacity test

At a random time, a validator starts a probe in every free unit of every node and then, at one moment, has all of them write to their memory, keep it for 20 seconds and read it back. A unit's memory counts only if it finishes within the time one honest instance needs, measured on the validator's clock, so units cannot take turns on the same memory.

Then the CPU: one unit runs a hash chain alone, and then every unit runs one at the same moment. Each unit must keep at least 40% of the single-unit rate. With every hardware thread busy, the two threads of a core share it, and honest hosts keep about half the single-unit rate; two vCPUs on one thread halve that again. The bar uses the faster of the single run and the node's usual probe rate, so slowing the single run down does not lower it; a node without a verified probe yet confirms nothing. The validator recomputes the single run and a random sample of the units that would be confirmed; one chain that was not worked confirms nothing and counts as a `fabricated_result` violation.

A unit is confirmed when it passes both. Both stages start on every node at the same moment: a stage begins when every node in the test is ready, or a few minutes after the first one is, and a node that is ready later takes no part, so hotkeys sharing a machine cannot take turns. A node gets 30 minutes for the whole test; one that does not finish confirms nothing.

This bounds what a host that offers more memory or CPU than it has, or that is registered under several hotkeys with the same capacity, can pass for. It is not a proof of memory: the fill is reported from inside the instance.

The node itself never offers more units than its memory holds after an 8 GiB host reserve, or than its hardware threads cover at two per unit; `atlas-node run` refuses more, and `atlas-node selftest` fails hosts below 4 units.

## Seeing your own score

After each scoring round, about every 20 minutes, the validator sends every node it measures a report on that node alone: whether it qualifies, each requirement above with the node's measured value and the bar, its violations, the last probe (failed checks included) and the last capacity test. The node stores it and `atlas-node status` prints it; `--json` gives the raw report. A report never holds anything about other miners. Delivery is best effort: a node that is down misses that round's report and gets the next one.

## When nobody qualifies

Shares are split among qualified miners only, so a zero-score or unapproved miner reserves no share. If no miner qualifies, all weight goes to the subnet owner's UID, whose miner emission is not paid out. This also applies when the approval list is empty. `--burn-share` sends a fixed share of miner weight there in every round. The owner UID is a burn destination, never a miner earner, and need not be approved. It is looked up from the owner hotkey on chain; if that hotkey is not registered, nothing is burned and no other UID is used in its place. With neither eligible earners nor a registered owner, no weights are submitted.
