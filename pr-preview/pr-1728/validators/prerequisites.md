# Prerequisites

*[Documentation index](/hashi/design/llms.txt) · [Full index](/hashi/design/llms-full.txt)*

> Hardware sizing, the Bitcoin and Sui dependencies, and how to build the Hashi binary before you run a Hashi node.

A Hashi node needs 3 CPU cores, 2GB of memory, 10GB of persistent storage, and a 1 Gbps link. It also depends on 2 external services that you provide: an archival Bitcoin Core v29 or newer node with `txindex`, `blockfilterindex`, and `peerblockfilters`, and a Sui fullnode that serves the gRPC v2 API with indexing enabled. Build the binary with the deterministic Docker build and check its sha256 against the published value in [Releases](../reference/releases.mdx). For configuration details, see [Sui RPC](#sui-rpc), [Configure Bitcoin Core for Hashi](#bitcoin-node), and [Validator config](configuration.mdx#validator-config).

## What hardware does a Hashi node need? {#resources}

The requirements for running a Hashi node are **low** compared with those of a Sui node. To reduce blast radius, avoid **colocating** the Hashi process with a Sui validator. There should be no performance concerns with containerizing the process or running it in Kubernetes.

> **Where the dependencies run.** On **Mainnet**, Mysten asks validators to self-host the Sui fullnode and strongly encourages them to self-host the Bitcoin node (both from [External service dependencies](#external-service-dependencies)), and run them on hosts separate from the Hashi node, which itself stays apart from your Sui validator. On **Testnet**, colocating these on one host is generally acceptable, because the blast radius is a test deployment rather than custodied funds, and the public Sui fullnode or a Bitcoin RPC provider is fine. This is an operational policy rather than something the software enforces.

| Resource | Recommendation |
|----------|---------------|
| **CPU** | 3 cores |
| **Memory** | 2 GB |
| **Storage** | 10 GB persistent |
| **Network** | 1 Gbps NIC / link |

> **Sizing notes** (preliminary, derived from June test runs and pending revalidation after recent fixes):
>
> - **CPU**: 3 cores for headroom, mainly the parallel-signing burst on the leader.
> - **Memory**: 2 GB is comfortable headroom; steady-state is well under this (a one-off ~3.7 GB spike came from a since-identified bug, not normal load).
> - **Network**: ~66 Mbps ingress / ~40 Mbps egress with the default MPC `(t, f)` parameters; a higher-throughput (hybrid) configuration likely needs considerably more, so provision a **1 Gbps** link for headroom. Bandwidth tracks MPC protocol rounds (DKG, key rotation, presigning, signing), not individual deposit or withdrawal transactions; egress can be a meaningful cost, and the team is actively reducing this.
> - **Storage**: peaks around 1 GB; 10 GB is generous but fine.
>
> These figures reflect Testnet observations and might change for Mainnet.

## What external services does a Hashi node depend on? {#external-service-dependencies}

A Hashi node depends on two external services that you provide:

- **Bitcoin node** for your target network, reachable on **both** P2P and JSON-RPC (default ports per the [Networks](../reference/networks.mdx) table: 8333 / 8332 on Mainnet, 38333 / 38332 on Signet), running as a **full archival node** with:
  - `txindex=1` (Hashi calls `getrawtransaction` on arbitrary deposit txids)
  - `blockfilterindex=1` + `peerblockfilters=1` (BIP-157/158 compact block filter serving for the embedded light client)
  - `server=1` plus RPC auth
  - transaction relay left on (no `blocksonly=1`, which disables `estimatesmartfee`); without a fee estimate the node won't build or sign withdrawals
- **Sui 1.84 or newer fullnode serving the gRPC v2 API** (`sui.rpc.v2` services, including the `SubscribeCheckpoints` and `SubscribeTransactions` streams and `ListTransactions`). On Mainnet, self-host it; on Testnet the public fullnode also works out of the box. See [Sui RPC](#sui-rpc).

> On **Mainnet**, Mysten asks validators to self-host the Sui fullnode rather than use the public one, and strongly encourages them to self-host the Bitcoin node rather than rely on a third-party RPC provider. Run what you host on separate infrastructure from the Hashi node, not colocated on the same host, so a fault or compromise in one does not cascade to the others. In the configurations shown here the links from the Hashi node to both are unencrypted (plaintext gRPC and HTTP basic auth), so keep them on a private network.

See [Sui RPC](#sui-rpc) and [Bitcoin node](#bitcoin-node) for details.

## Software dependencies

**Hashi binary.** Build the Linux x86-64 binary with the deterministic Docker build. It compiles in a pinned, reproducible environment, extracts the binary to `out/hashi`, and prints its sha256.

> **Which source ref to build.** Check out your network's release tag **before** running the build; the script builds whatever is in your working tree. Release tags follow `<network>-<major>.<minor>` (for example `testnet-1.0` and `mainnet-1.0`), and each release's notes give its source commit and binary sha256 (see [Releases](../reference/releases.mdx)). The binary embeds `GIT_REVISION`: releases set it to the full 40-character source commit, while the script's default is a short hash, which changes the checksum.

```bash
# Reproducible build (requires Docker); writes out/hashi and prints its sha256
GIT_REVISION=$(git rev-parse HEAD) bash docker/hashi/build.sh --no-cache
```

The build pins its base images, sets `SOURCE_DATE_EPOCH=0`, links statically, and compiles `--frozen` with networking disabled, so it is bit-for-bit reproducible. CI confirms the same binary hash across runners. Each release publishes the sha256 of these deterministic binaries, so you can reproduce the build yourself and confirm your binary matches the published checksum. Compute the sha256 of your build and compare it against the published value:

```bash
sha256sum out/hashi
```

**CA certificates.** HTTPS Sui RPC endpoints require a readable system CA
certificate store, even when remote backups are disabled. For direct binary
deployments or custom images, install your platform's CA bundle (for example,
`ca-certificates` on Debian/Ubuntu). The published Hashi image includes it.
If you set `SSL_CERT_FILE` or `SSL_CERT_DIR`, point them at readable certificates.

**Backup tooling.** Node backups are **OpenPGP** (Sequoia). To generate a backup key and decrypt backups you need an OpenPGP toolchain:

- `gpg` + `gpg-agent`, for decrypting backups, including with a YubiKey (works over a forwarded `gpg-agent` socket so you can restore on a server using a YubiKey plugged into your laptop)
- Optionally [Sequoia `sq`](https://sequoia-pgp.org/) (local keys) or [`oct` / openpgp-card-tools](https://gitlab.com/openpgp-card/openpgp-card) (YubiKey key generation)

See the [Hashi Node Backups](../node-backup.mdx) guide for the full key-generation procedure.

## Sui RPC

Hashi connects to Sui over the **gRPC v2 API (gRPC over HTTP/2)**, **not** JSON-RPC. The fullnode must run Sui 1.84 or newer and expose the `sui.rpc.v2` services, including the **streaming `SubscriptionService`** (`SubscribeCheckpoints` and `SubscribeTransactions`) and `ListTransactions`, which the node uses to follow the chain, to replay what it missed while disconnected, and to wait for its own transactions to be checkpointed. A fullnode that serves only JSON-RPC does not work. An older fullnode does not report the `cursor_position` that Hashi's Sui client requires, so waiting for a submitted transaction fails with a `DataLoss` error about a missing `cursor_position`.

In the transport tables for each network, h2c means HTTP/2 cleartext: gRPC over HTTP/2 without TLS encryption.

<Tabs groupId="network" queryString>
<TabItem value="mainnet" label="Mainnet" default>

On Mainnet, self-host the fullnode, on a host separate from the Hashi node:

| Setup | `sui-rpc` value | Transport |
|-------|----------------|-----------|
| Self-hosted fullnode (separate host) | `http://<sui-fullnode-host>:9000` | plaintext gRPC/h2c (default 9000) |

</TabItem>
<TabItem value="testnet" label="Testnet">

On Testnet, use the public fullnode or self-host one:

| Setup | `sui-rpc` value | Transport |
|-------|----------------|-----------|
| Public Sui Foundation fullnode | `https://fullnode.testnet.sui.io:443` | gRPC over TLS (443) |
| Self-hosted fullnode (separate host) | `http://<sui-fullnode-host>:9000` | plaintext gRPC/h2c (default 9000) |

The public fullnode serves everything Hashi requires and works out of the box; self-host a fullnode if you want isolation from shared infrastructure.

</TabItem>
</Tabs>

**Self-hosted fullnode requirements.** Follow [Run a Sui Full Node](https://docs.sui.io/operators/full-node/sui-full-node) for hardware and setup, and turn on the gRPC index in the fullnode's own config (`fullnode.yaml`). It is off by default:

```yaml
rpc:
  enable-indexing: true
```

Hashi reads onchain state through index-backed calls (`ListDynamicFields`, `ListOwnedObjects`, `GetBalance`, `ListPackageVersions`). A fullnode without the index answers them with `NotFound`, which Hashi can report as a missing package or object (see [Configuration and CLI errors](troubleshooting.mdx#configuration-and-cli-errors)).

Point `sui-rpc` at a Sui 1.84 or newer fullnode serving `sui.rpc.v2`, including the `SubscribeCheckpoints` and `SubscribeTransactions` streams and `ListTransactions`. The node verifies the endpoint's reported chain ID matches `sui-chain-id` at startup and refuses to start on mismatch.

Set `sui-chain-id` and `sui-rpc` to match your target network, as shown in the [Networks](../reference/networks.mdx) table.

## How to configure Bitcoin Core for Hashi {#bitcoin-node}

Hashi talks to Bitcoin over **two independent channels**, both of which must be reachable:

1. **P2P**: an embedded [Kyoto](https://github.com/rustaceanrob/kyoto) BIP-157 light client connects over P2P to fetch headers, **compact block filters (BIP-158)**, and full blocks. This requires the serving node to advertise filters (`peerblockfilters=1`) and build the index (`blockfilterindex=1`).
2. **JSON-RPC**: used for transaction lookup (`getrawtransaction`), fee estimation (`estimatesmartfee`), UTXO checks (`gettxout`), chain info (`getblockchaininfo`, `getblockhash`, `getbestblockhash`), and **broadcasting withdrawals (`sendrawtransaction`, `submitpackage`)**.

Whichever endpoint serves the **JSON-RPC** channel must be **archival** (Hashi calls `getrawtransaction` on arbitrary deposit txids) and must permit `sendrawtransaction`, `submitpackage` and `testmempoolaccept`. The **P2P / BIP-157** channel (the embedded light client's compact-filter sync) needs a full, unpruned peer that serves filters (`peerblockfilters=1`): the light client drops any peer that does not advertise both `NODE_NETWORK` and `NODE_COMPACT_FILTERS`, and a pruned node never advertises the first. The simplest setup that satisfies both channels is a single self-hosted archival node.

**RPC methods Hashi calls** (so you can scope RPC permissions): `getrawtransaction` (verbose), `sendrawtransaction`, `submitpackage`, `testmempoolaccept`, `estimatesmartfee`, `gettxout`, `getblockchaininfo`, `getnetworkinfo`, `getblockhash`, `getblockheader`, `getbestblockhash`. Off Mainnet the light client resolves its startup anchor with `getblockhash`, so the node can't start without it. The 1.0 releases never call `testmempoolaccept`. The next release adds a check in which `testmempoolaccept` sees each signed withdrawal before finalize, so prefer a bitcoind you run; allow the method now so that release needs no RPC permission change. Hashi requires **Bitcoin Core v32.1 or newer**.

**Installing Bitcoin Core.** Download the release binaries for **v32.1 or newer** from [bitcoincore.org](https://bitcoincore.org/en/download/), verify them against the published checksums and signatures, then extract and install:

```bash
tar -xzf bitcoin-<version>-x86_64-linux-gnu.tar.gz
sudo install -m 0755 bitcoin-<version>/bin/* /usr/local/bin/
bitcoind --version
```

<Tabs groupId="network" queryString>
<TabItem value="mainnet" label="Mainnet" default>

**Run your own node if you can.** On Mainnet, validators are strongly encouraged to self-host the Bitcoin node, on a host separate from the Hashi node. A node that depends on a provider trusts it for transaction lookups, UTXO checks, fee estimates and withdrawal broadcast, and validators that share a provider share its outages. One self-hosted archival node serves both channels.

If you use a provider instead, it has to cover both channels. The JSON-RPC endpoint must be archival, look up any confirmed transaction by txid (`getrawtransaction`), and permit `sendrawtransaction`, `submitpackage` and `testmempoolaccept`. The P2P side must be a peer you can list in `bitcoin-trusted-peers` that meets the requirement above, so an RPC-only endpoint is not enough. Confirm with the provider that it offers such a peer before you rely on it. The rest of this tab covers the self-hosted node.

**Sizing the Mainnet node.** This is separate from, and far larger than, the Hashi process sizing in [Resources](#resources). A self-hosted node must be **archival** (no `prune=`) and additionally builds `txindex` and `blockfilterindex`. A pruned node is not an option: Hashi only reads chain data from `bitcoin-start-height` onward, but it finds each deposit's block with `getrawtransaction` by txid, which needs `txindex`, and Bitcoin Core refuses to start with `txindex` on a pruned node (`Prune mode is incompatible with -txindex`). In October 2026 the Mainnet block data alone is about 775 GB, and undo data, the two indexes and the chainstate add to that, so provision 2 TB of SSD storage to leave room for growth. The initial block download is CPU- and I/O-bound and takes from several hours to a few days depending on hardware, so start it early: the Hashi node cannot follow Bitcoin until this node has fully synced and built both indexes.

**`bitcoin.conf`, run as an archival, non-pruned node:**

```ini
# Hashi Mainnet: Bitcoin MAINNET serving node
# ARCHIVAL: do NOT set prune=

server=1
txindex=1               # getrawtransaction on arbitrary deposit txids
blockfilterindex=1      # build BIP-158 compact block filter index
peerblockfilters=1      # serve BIP-157 filters to the embedded light client
listen=1                # accept P2P (Mainnet default port 8333)

# JSON-RPC auth: use rpcauth (hashed) in production, or rpcuser/rpcpassword
rpcuser=YOUR_RPC_USER
rpcpassword=YOUR_STRONG_RPC_PASSWORD
# rpcauth=YOUR_RPC_USER:SALT$HASH      # generate with Bitcoin Core's rpcauth.py

[main]
bind=0.0.0.0:8333                      # P2P
rpcbind=<bitcoin-node-private-ip>:8332 # JSON-RPC, on the private interface the Hashi node reaches
rpcallowip=<hashi-node-ip>             # restrict to where Hashi runs
```

The corresponding Hashi config pointers (full template in [Validator config](configuration.mdx#validator-config)):

```toml
bitcoin-chain-id = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"  # mainnet genesis
bitcoin-rpc = "http://<bitcoin-node-host>:8332"            # Hashi's default is http://localhost:8332, so set the host
bitcoin-trusted-peers = ["<bitcoin-node-host>:8333"]       # host:port (port is mandatory)
# leave bitcoin-start-height unset on Mainnet (see the notes below)

[bitcoin-rpc-auth]
UserPass = ["YOUR_RPC_USER", "YOUR_STRONG_RPC_PASSWORD"]
```

> Notes: ports `8332` (RPC) / `8333` (P2P) are Bitcoin Core **Mainnet** defaults and match Hashi's default `bitcoin-rpc` port, but that default points at `localhost`, so set the host when the Bitcoin node runs elsewhere. The light client runs in whitelist-only mode: it connects **only** to `bitcoin-trusted-peers` and does not contact any other peer, even a reachable one, so that list must be correct and reachable. Leave `bitcoin-start-height` unset on Mainnet: for the default (`800000`) and any other height above Taproot activation, the light client anchors at a built-in checkpoint just below Taproot activation (block `709631`) and syncs headers and filters from there each time it starts. `CookieFile` auth works only when Hashi can read the Bitcoin node's cookie file, so across hosts use `UserPass`.

**Verify your node:**

```bash
bitcoin-cli getblockchaininfo | grep '"chain"'                           # must be "main"
bitcoin-cli getblockchaininfo | grep -E '"blocks"|"initialblockdownload"'  # at the network tip; false once synced
bitcoin-cli getindexinfo                                                 # txindex and block filter index synced
bitcoin-cli getnetworkinfo                                               # NODE_COMPACT_FILTERS advertised
```

</TabItem>
<TabItem value="testnet" label="Testnet">

For the **JSON-RPC** channel you can run your own archival Signet node or use a verified RPC provider such as [QuickNode](https://www.quicknode.com/) (or another provider that serves Bitcoin Signet). For the **P2P / BIP-157** channel, run your own Signet node or use a provider that exposes Signet P2P with compact-filter serving.

**Sizing the Signet node.** This is separate from, and larger than, the Hashi process sizing in [Resources](#resources). Because the node must be **archival** (no `prune=`) and additionally builds `txindex` and `blockfilterindex`, budget disk for the full Signet chain plus both indexes, and provision headroom for chain growth and for the initial block download, which is CPU- and I/O-bound. Signet is far smaller than Mainnet, so a modest server is sufficient, but treat the disk figure as something to measure for your own deployment rather than a fixed number. **Confirm current sizing guidance with the Hashi team**; these pages do not publish a specific figure for the Bitcoin node because it depends on chain growth at the time you deploy.

**`bitcoin.conf`, run as an archival, non-pruned node:**

```ini
# Hashi Testnet — Bitcoin SIGNET serving node
# ARCHIVAL: do NOT set prune=

signet=1
server=1
txindex=1               # getrawtransaction on arbitrary deposit txids
blockfilterindex=1      # build BIP-158 compact block filter index
peerblockfilters=1      # serve BIP-157 filters to the embedded light client
listen=1                # accept P2P (Signet default port 38333)

# JSON-RPC auth — use rpcauth (hashed) in production, or rpcuser/rpcpassword
rpcuser=YOUR_RPC_USER
rpcpassword=YOUR_STRONG_RPC_PASSWORD
# rpcauth=YOUR_RPC_USER:SALT$HASH      # generate with Bitcoin Core's rpcauth.py

[signet]
bind=0.0.0.0:38333                     # P2P
rpcbind=127.0.0.1:38332                # JSON-RPC (Signet default port)
rpcallowip=127.0.0.1                   # restrict to where Hashi runs
```

The corresponding Hashi config pointers (full template in [Validator config](configuration.mdx#validator-config)):

```toml
bitcoin-chain-id = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"  # signet genesis
bitcoin-rpc = "http://127.0.0.1:38332"            # Hashi's own default is 8332 — you MUST override it
bitcoin-trusted-peers = ["127.0.0.1:38333"]       # host:port (port is mandatory)
# bitcoin-start-height defaults to 300000 on Signet (below the Testnet deployment); override only to change the anchor

[bitcoin-rpc-auth]
UserPass = ["YOUR_RPC_USER", "YOUR_STRONG_RPC_PASSWORD"]
```

> Notes: ports `38332` (RPC) / `38333` (P2P) are Bitcoin Core **Signet** defaults. Hashi does not default to them (its default `bitcoin-rpc` is `http://localhost:8332`), so set them explicitly. The light client runs in whitelist-only mode: it connects **only** to `bitcoin-trusted-peers` and does not contact any other peer, even a reachable one, so that list must be correct and reachable. `bitcoin-start-height` defaults to `300000` on Signet (below the Testnet deployment, so the light client anchors under the first bridge deposit); override it only if you need a different anchor.

**Verify your node:**

```bash
bitcoin-cli -signet getblockchaininfo | grep '"chain"'    # must be "signet"
bitcoin-cli -signet getindexinfo                          # block filter index present
bitcoin-cli -signet getnetworkinfo                        # NODE_COMPACT_FILTERS advertised
```

</TabItem>
</Tabs>
