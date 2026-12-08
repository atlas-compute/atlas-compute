"""Network defaults of atlas-node and atlas-validator. Every value can be
overridden on the command line."""

NETWORK = "finney"
NETUID = 130
# Hotkeys allowed to probe nodes, comma-separated.
VALIDATORS = "5GvNpzMt4J2MLbNveocrwvj3KLM6zNf6R2DxAVwXhMkjqjE1"
# Hotkeys allowed to place and manage tenant orders, comma-separated.
GATEWAYS = "5G8oM2T2q5Phx7hoVa8mZpSZUHawqYeJuEiZtmqrNVeEcA6L"
# Relay nodes connect out to; pass --relay "" to serve the API directly instead.
RELAY = "wss://relay.atlasbox.cloud/v1/connect"
# Base images a node can serve: image id = download URL.
IMAGES = {
    "ubuntu-2404": "https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-amd64.img",
}
