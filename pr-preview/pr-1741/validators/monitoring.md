# Monitoring and Alerts

*[Documentation index](/hashi/design/llms.txt) · [Full index](/hashi/design/llms-full.txt)*

> The Hashi node Prometheus endpoint, the required metrics push to Mysten, the key metrics to watch, and suggested alerts.

## Prometheus endpoint

The node serves metrics at `http://127.0.0.1:9180/metrics` (configurable through `metrics-http-address`).

```bash
curl -s http://localhost:9180/metrics | grep hashi_
```

## Metrics push

Configure the node to push its metrics to the Mysten-operated collection endpoint for your network. The Hashi team relies on this for fleet-wide visibility on both networks, so every operator must include this section in the validator config:

<Tabs groupId="network" queryString>
<TabItem value="mainnet" label="Mainnet" default>

```toml
[metrics-push]
push-url = "https://metrics-proxy.mainnet.sui.io:8443/publish/metrics"
# How often to push (default: 60)
# push-interval-seconds = 60
```

</TabItem>
<TabItem value="testnet" label="Testnet">

```toml
[metrics-push]
push-url = "https://metrics-proxy.testnet.sui.io:8443/publish/metrics"
# How often to push (default: 60)
# push-interval-seconds = 60
```

</TabItem>
</Tabs>

Notes:

- `[metrics-push]` is a TOML table: keep it at the **end** of the config file with the other sections, per the field-order note in [Validator config](configuration.mdx#validator-config).
- **You need no extra credentials.** The push authenticates with your existing `tls-private-key` as a TLS client identity, verified against the TLS public key you registered onchain. The endpoint accepts pushes only from committee members, so until your node is seated (at launch, or at a later committee formation if you register afterwards) the endpoint refuses each push and the node logs `unable to push metrics`. That is expected.
- The node does not fail without this section; it silently starts without the push task. Check your config if the team reports not seeing your metrics.

## Key metrics

| Metric | Type | What to Watch |
|--------|------|---------------|
| `uptime` | counter | Node uptime (s). Labels: `version`, `sui_chain_id`, `bitcoin_chain_id`, `package_id`, `hashi_object_id`. The nonce batch alert needs it with exactly these labels. |
| `hashi_epoch` | gauge | Current Hashi epoch. Should advance with Sui epochs. |
| `hashi_sui_epoch` | gauge | Current Sui epoch. |
| `hashi_sui_rpc_info` | gauge | Configured Sui RPC endpoint. The `endpoint` label identifies the fullnode used by this validator. |
| `hashi_sui_rpc_public_endpoint` | gauge | 1 when this node runs on Sui Mainnet with `sui-rpc` at `fullnode.mainnet.sui.io` or `mysten-rpc.mainnet.sui.io`, both shared Sui endpoints. It reads `0` on every other endpoint, including other shared providers and proxies. |
| `hashi_sui_checkpoint_verification` | gauge | How the node checks signatures on the Sui checkpoints its clock reads: `-1` failed (the error log `Not verifying Sui checkpoint signatures` says why), `0` off, `1` shadow (checked while the clock follows the endpoint), `2` enforce (the clock moves only on verified checkpoints; test networks only). |
| `hashi_sui_checkpoint_checks_total` | counter | Checks of the Sui checkpoints the clock received, by `result`: `verified`, `stale` (verified but not newer), `skipped` (checker behind), `mismatch` (endpoint fields disagree with the checkpoint), `invalid` (not signed by its epoch's committee, or an impossible epoch), `undecodable`, `unsigned` (the endpoint sent it without its signed summary), `unverifiable` (no committee for its epoch). Healthy: only `verified` and `stale` rise. |
| `hashi_sui_verified_checkpoint_height` | gauge | The newest verified Sui checkpoint. |
| `hashi_sui_verified_checkpoint_timestamp_ms` | gauge | That checkpoint's timestamp in ms. Healthy: close to `hashi_latest_checkpoint_timestamp_ms`. |
| `hashi_sui_verified_committee_epoch` | gauge | The newest Sui epoch whose committee the node holds. Healthy: the Sui epoch, or one more. |
| `hashi_sui_verified_epoch_disagreements_total` | counter | Epochs the Sui endpoint supplied that verified checkpoints don't support, by `read`: `window_start` (a transaction's expiry window starts after `hashi_sui_verified_committee_epoch`), and `next_reconfig_epoch` and `validator_tx` (an epoch the node read from the endpoint, ahead of the verified committees or behind the verified checkpoints). A difference of one epoch counts only if it outlasts an epoch change by 2 minutes. Shadow mode only counts them. Healthy: `0`. |
| `hashi_sui_next_epoch_fetches_total` | counter | Fetches of the next Sui epoch's committee on demand, when a window or an epoch read is one epoch past `hashi_sui_verified_committee_epoch`, by `result`: `verified` or `failed`. |
| `hashi_sui_late_window_starts_total` | counter | Sui transactions the node was about to sign whose window started after `hashi_sui_verified_committee_epoch`, after at most one on-demand fetch of the next committee: what enforcement refuses. They count before the 2 minutes an epoch change gets. Healthy: rare, and only at epoch changes. |
| `hashi_reconfig_in_progress` | gauge | 1 during reconfiguration. Extended periods = problem. |
| `hashi_reconfig_aborted_total` | counter | Reconfigurations torn down by `abort_reconfig`, whoever submitted it. Each one means a reconfiguration stalled for a whole Sui epoch. |
| `hashi_paused` | gauge | 1 when the onchain `paused` config flag is set (governance emergency pause). Healthy: `0`. This tracks the governance flag only. `hashi_reconfig_in_progress`, not this gauge, reflects the separate pause that occurs during reconfiguration. |
| `hashi_reconfig_hold` | gauge | 1 when the onchain `reconfig_hold` config flag is set: the chain refuses `start_reconfig`, so Hashi stays behind Sui's epoch on its current committee until governance clears it (see [Stuck reconfigurations](epoch-changes.mdx#stuck-reconfigurations)). Healthy: `0`. |
| `hashi_presig_pool_remaining` | gauge | Presignatures available. Should not reach 0. |
| `hashi_is_leader` | gauge | 1 when this node is the current leader. |
| `hashi_leader_checkpoints_total` | counter | Checkpoint updates this node observed while acting as leader. Measures leadership activity, not exact checkpoint coverage: updates can coalesce, and `always` nodes can count the same checkpoints as other leaders. A fleet-wide shortfall does not prove skipped turns, and overlapping leaders can mask them. |
| `hashi_force_run_as_leader` | gauge | 1 for the configured `force-run-as-leader` mode, in the `mode` label (`default`, `always` or `never`). A `never` node gives up its leader turns, which go unused unless another node runs with `always`. |
| `hashi_kyoto_synced` | gauge | 1 when the Bitcoin light client is synced. Healthy: `1` in steady state. |
| `hashi_kyoto_best_height` | gauge | Bitcoin tip block height. Healthy: tracks your Bitcoin node's `getblockchaininfo` height. |
| `hashi_kyoto_connected_peers` | gauge | Bitcoin P2P peer count. See the note below on what value is healthy. |
| `hashi_kyoto_sync_percent` | gauge | Compact block filter sync progress (0 to 100). Healthy: reaches `100`; should climb during initial sync. |
| `hashi_kyoto_restarts_total` | counter | Light client restarts after connectivity loss. Healthy: flat. |
| `hashi_kyoto_consecutive_failures` | gauge | Consecutive peer connection failures. Healthy: `0`. |
| `hashi_deposit_queue_size` | gauge | Pending deposit requests. |
| `hashi_withdrawal_queue_size` | gauge | Pending withdrawals (by status). |
| `hashi_utxo_pool_size` | gauge | Managed UTXOs (available / unconfirmed_change / locked); `unconfirmed_change` is a subset of `available`. |
| `hashi_mpc_sign_failures_total` | counter | MPC signing failures. Investigate if increasing. |
| `hashi_mpc_reconfig_total_duration_seconds` | histogram | DKG or rotation duration. |
| `hashi_sui_tx_submissions_total` | counter | Sui tx submissions (by operation, status). |
| `hashi_sui_tx_refused_total` | counter | Sui transactions this node refused to sign because the endpoint's simulation changed the transaction the node built, or chose gas or expiry outside the node's limits, counted per attempt. A node call whose only fault is a coin payment counts in `hashi_sui_tx_coin_payment_refusals_total` instead. Healthy: `0`. |
| `hashi_sui_tx_coin_payment_refusals_total` | counter | Node calls this node refused to sign because the endpoint's simulation paid them with coins instead of the address balance, counted per attempt. Each wakes the sweeper. A brief rise that stops after a sweep is normal. |
| `hashi_sui_coin_balance` | gauge | The part of `hashi_sui_balance` held in coins rather than the address balance, in MIST, labeled `address` like it. `-1` until the first successful sample. Healthy: `0` most of the time, since the node sweeps its coins into its address balance. |
| `hashi_sui_balance` | gauge | Operator gas wallet SUI balance in MIST (owned coins + address balance), labeled `address` with the operator address paying gas. `-1` until the first successful sample. |
| `hashi_leader_retries_total` | counter | Leader operation retries (by operation, error kind). |
| `hashi_withdrawal_bitcoin_check_script_failures_total` | counter | Script failures your bitcoind reported. Healthy: stays at 0. |
| `hashi_withdrawal_bitcoin_check_blind` | gauge | 1 when your bitcoind cannot check withdrawals. Healthy: `0`. It reads `-1` until the pool holds a UTXO to probe; that is expected, not a fault. |
| `hashi_peer_requests_shed_total`, `hashi_peer_requests_over_byte_budget_total`, `hashi_peer_requests_too_large_total`, `hashi_peer_mpc_work_shed_total`, `hashi_peer_responses_shed_total`, `hashi_peer_requests_over_connection_limit_total`, `hashi_peer_store_reads_shed_total` | counter | Traffic a per-peer limit shed or refused, by `peer`. Healthy: flat. |
| `hashi_mpc_unguarded_spawn_blocking_total` | counter | MPC work started outside the per-peer budget. Healthy: `0`. |
| `hashi_peer_first_seen_timestamp_seconds` | gauge | When this node first saw each peer since start. The peer alerts need it. |
| `hashi_withdrawal_signing_refused_total` | counter | Withdrawal signing and construction calls this node refused as `committee`, `cap`, `busy` or `shape`, by `peer`, and deposit confirmation, withdrawal approval, withdrawal confirmation and guardian request calls refused as `committee`. While Hashi is paused, each of these calls and each partial-signature request counts as `paused`. Construction calls also count as `unsigned` while a withdrawal awaits signatures, `not_oldest` when the transaction lacks the earliest-approved request at or above the minimum, `catching_up` until this node has replayed the chain past the state it loaded at its last restart or reload, and `over_capacity` when the transaction spends more than this node's copy of the rate limiter allows a minute from now. Healthy: `shape` flat, and `busy` usually flat too. `committee` moves at epoch changes, `cap` is noisy, and `paused` rises briefly when a pause starts and ends. `unsigned` and `not_oldest` rise while this node lags the leader, and `not_oldest` also around a change of the minimum or while this node's maximum bucket capacity exceeds the leader's. `catching_up` rises for a short while after this node starts or reloads its chain state; if it keeps rising, this node's mirror has stopped replaying. `over_capacity` rises near capacity while this node's view of the chain trails the leader's, or while its copy of the limiter has less room than the leader's, for example after a double count until its reconcile; if every node counts it for one leader, that leader's copy has too much room. Leaders on the older release add to `unsigned` and `not_oldest` during an upgrade. |
| `hashi_peer_bitcoind_places_in_use`, `hashi_peer_bitcoind_calls_in_use`, `hashi_peer_bitcoind_discoveries_in_use` | gauge | Places in this node's Bitcoin monitor held by each peer's deposit confirmation, construction and withdrawal confirmation requests (at most 192; a deposit discovery keeps its starter's place until it ends), the Bitcoin Core RPCs running for them (at most 16), and their deposit discoveries (at most 64). A flat 16 calls means the peer keeps every call busy: a member doing it on purpose, or the leader at a node whose bitcoind is slow; compare across nodes. |
| `hashi_peer_bitcoind_requests_shed_total` | counter | Requests refused because they got no place in this node's Bitcoin monitor within 45 s of their arrival, by `peer`. Healthy: flat; an honest leader gives up after 40 s. |
| `hashi_peer_bitcoind_discoveries_refused_total` | counter | Deposit confirmations refused because the peer already had 64 deposit discoveries running here. An honest leader reaches this in a burst of new deposits when this node's discoveries are slow, so it is not alerted. |
| `hashi_kyoto_block_fetch_seconds` | histogram | Time from asking Kyoto for a block to its answer, queue wait included, for block scans and deposit discoveries. A discovery's fetch is recorded when Kyoto answers or drops it, even after the discovery has timed out; a block scan's fetch abandoned at a timeout, reorg or restart is recorded when it is abandoned. |
| `hashi_peer_bridge_work_seconds_total` | counter | Seconds this node spent validating and signing each peer's withdrawal signing and construction requests, with up to 4 withdrawal signing tasks per calling peer by default. A rate near that limit over an hour means the peer keeps them all busy, which an honest leader rarely does unless your node is much slower than its peers, or another member's bad partial signatures are slowing aggregation (`hashi_mpc_partial_sig_mismatch_total` names that member when the blame is certain). |
| `hashi_peer_mpc_lock_seconds_total` | counter | Seconds each peer's `SendMessages` and `Complain` requests held this node's MPC write lock. Those requests take it one at a time across all peers, so a rate near 1 means the peer keeps it busy, which slows this node's own presigning and key rotation; compare across nodes. |
| `hashi_peer_store_reads_max` | gauge | Each requester's peak store-reading `RetrieveMessages` since start, against the limit of 4. An honest requester rarely holds more than two. |
| `hashi_mpc_peer_refusals_total` | counter | MPC requests (`side="request"`) and responses (`side="response"`) this node refused from each `peer`. Healthy: flat. `hashi_mpc_peer_refusals_first_timestamp_seconds` dates each series' first refusal, for the alerts. |
| `hashi_mpc_refusals_total` | counter | The same refusals by `side`, `handler`, `protocol` and `reason`, for finding which check refused. |
| `hashi_mpc_complaint_callers_flagged_total` | counter | Peers that sent a nonce complaint this node judged provably bad, by `peer` and the check it failed (`reason`: `certificate_mismatch`, `certificate_invalid`, `not_pending_recipient`, `reveal_invalid` or `blame_invalid`). This node refuses that peer's nonce complaints until the epoch ends or it restarts. Healthy: `0`. One peer usually means it is faulty or runs a broken build. |
| `hashi_mpc_complaints_refused_total` | counter | Nonce complaint requests this node refused without verifying them, each retry counted, by `peer` and `reason`: `flagged` (the peer was flagged this epoch), `own_dealing` (about the peer's own dealing), `certificate_epoch` (a certificate from another epoch), or one this node can't judge against what it signed (`no_held_vote`, `vote_not_certified`, `common_not_held`). |
| `hashi_mpc_stored_rows_refused_total` | counter | This node's own stored MPC rows refused as unusable, by `protocol` and `phase` (`load`, `read` or `serve`). Healthy: `0`. `hashi_mpc_stored_rows_refused_first_timestamp_seconds` dates each series' first refusal. |
| `hashi_mpc_committee_members` | gauge | Members of the committee of the installed MPC manager. The at-once refusal alert compares against it. |
| `hashi_mpc_nonce_local_skip_batches_total` | counter | Attempts to build a nonce batch in which this node skipped a dealer, so it could not build the batch its peers built. Retries of a batch whose place it holds count too. Healthy: flat. |
| `hashi_mpc_presig_skipped_batches` | gauge | Presig batches of the current epoch whose place this node holds without having built them, because peers withheld the answer to its complaint about a dealer. It signs nothing from them and retries one of them about every five minutes. Healthy: `0`. |
| `hashi_mpc_presig_seal_digest_mismatch_total` | counter | Times this node's dealer set for a presig batch it skipped, or rebuilt on a retry, differed from the one the batch is sealed or held over. Healthy: `0`. |

> **Not in the 1.0 releases.** `hashi_withdrawal_bitcoin_check_script_failures_total` and `hashi_withdrawal_bitcoin_check_blind` come with the `testmempoolaccept` withdrawal check, which `testnet-1.0` and `mainnet-1.0` do not have. On 1.0 both metrics are absent and their alerts in [Suggested alerts](#suggested-alerts) never fire.

> **Also not in the 1.0 releases.** Of the `hashi_peer_*` and `hashi_mpc_unguarded_*` metrics, 1.0 has only `hashi_peer_requests_shed_total`, so there the alerts miss a shed in a series' first sample. On 1.0, `hashi_withdrawal_signing_refused_total` counts only `committee` and `cap`, so the pause alert never fires there, and `hashi_kyoto_block_fetch_seconds` is absent. The MPC refusal metrics and `hashi_mpc_committee_members` are absent on 1.0, so their alerts never fire there. The `hashi_watcher_tob_*` metrics are also absent on 1.0, so the TOB alerts never fire there either.

> **`hashi_sui_tx_refused_total` and `hashi_sui_rpc_public_endpoint` are newer than 1.1.** The 1.0 and 1.1 releases do not export them, so their alerts never fire there. Check that your node's metrics include them before relying on those alerts.

> **`hashi_mpc_presig_skipped_batches` and `hashi_mpc_presig_seal_digest_mismatch_total` are newer than 1.1.** The 1.0 and 1.1 releases do not export them. On those releases a node that skips a nonce batch throws it away and builds no later batch until it can build that one.

> **`hashi_sui_tx_coin_payment_refusals_total` and `hashi_sui_coin_balance` are newer than 1.1 too.** The 1.0 releases and `testnet-1.1` do not export them, and without `hashi_sui_coin_balance`, `HashiSuiCoinsNotSwept` never fires there. Check that your node's metrics include them before relying on it.

> **The `hashi_sui_checkpoint_*`, `hashi_sui_verified_*`, `hashi_sui_next_epoch_*` and `hashi_sui_late_window_starts_total` metrics are newer than 1.1 too.** On Mainnet and Testnet, releases later than 1.1 check Sui checkpoint signatures by default, against a committee pinned in the release; other networks check them only with an anchor committee in the config.

> **Is `hashi_kyoto_connected_peers = 1` healthy? Yes.** The embedded light client runs in whitelist-only mode and connects **only** to the peers listed in `bitcoin-trusted-peers` (see [Bitcoin node](prerequisites.mdx#bitcoin-node)), so it never discovers peers through DNS seeds or address gossip. It keeps a single peer connection, so `1` is the healthy value however many trusted peers you list; extra entries are failover candidates, not extra connections. What matters is that the value is **non-zero and stable**: the alert in [Suggested alerts](#suggested-alerts) fires on `== 0`, not on a low count.

**Checking committee membership and status.** Query committee state through the CLI (note the flag placement from [Global options](../reference/cli.mdx#global-options)):

```bash
hashi committee -c hashi-cli.toml list            # all members for the current epoch
hashi committee -c hashi-cli.toml view 0x<addr>   # one validator's details
hashi committee -c hashi-cli.toml epoch           # current epoch info
```

See [Committee](../committee.mdx) for what membership means and how Hashi derives the member set from the Sui validator set.

> The **CLI is the status of record** for committee membership. These pages do not link a public explorer view for Hashi committee state, because the team has confirmed none; do not rely on a third-party dashboard to determine whether your node is in the committee.

## Suggested alerts

| Condition | Severity | Action |
|-----------|----------|--------|
| `hashi_reconfig_in_progress == 1` for > 10 min | Critical | Check logs for DKG or rotation errors. Nodes abort and restart it themselves once it overruns its Sui epoch; `hashi committee abort-reconfig` is the manual fallback (see [Stuck reconfigurations](epoch-changes.mdx#stuck-reconfigurations)). |
| `increase(hashi_reconfig_aborted_total[1h]) > 0` | Warning | A reconfiguration stalled for a full Sui epoch and the nodes aborted it; the replacement starts on its own. Find out why the first one stalled (offline stake, bad endpoints or keys, partitions). |
| `hashi_presig_pool_remaining == 0` for > 10 min on a committee member | Critical | Node cannot sign. Check reconfig status and MPC logs. The gauge also reads 0 right after a restart and on a node that hasn't been in the committee since it started; a node that has left keeps its last value. |
| `hashi_kyoto_synced == 0` for > 5 min | Warning | Light client lost sync. Check Bitcoin RPC and P2P connectivity. |
| `hashi_kyoto_connected_peers == 0` for > 5 min | Warning | No Bitcoin P2P peers. Check `bitcoin-trusted-peers` and reachability. Each light-client restart briefly resets it to 0. |
| `hashi_mpc_sign_failures_total` increasing | Warning | Investigate MPC protocol errors in logs. |
| `hashi_sui_balance < 1e9 and hashi_sui_balance >= 0` (below 1 SUI) | Warning | Gas wallet running low; the node stops landing Sui transactions when it empties. Top up the `address` named in the alert's labels. (`-1` means not yet sampled, not empty.) |
| `hashi_sui_tx_refused_total > 0` | Critical | Your node refused to sign a Sui transaction because its endpoint's simulation changed the transaction the node built, or chose gas or expiry outside the node's limits, and it cannot write to Sui while this continues. The error log names the check that failed. If only your node fires, switch to another Sui endpoint and restart. If many nodes fire at once, the cause is shared: a hashi or Sui release, a reference gas price above 10,000 MIST, or a shared endpoint provider; tell the operator channel. Only a restart clears this alert, and it fires again at the next refusal if the cause remains. |
| `hashi_sui_rpc_public_endpoint == 1` | Warning | Your Mainnet node reads from `fullnode.mainnet.sui.io` or `mysten-rpc.mainnet.sui.io`, both shared Sui endpoints. It trusts what it reads there, and every member on the same endpoint trusts the same operator and stalls with it. Run your own fullnode ([Sui RPC](prerequisites.mdx#sui-rpc)), point `sui-rpc` at it and restart. |
| `hashi_sui_balance >= 1e9 and hashi_sui_balance - hashi_sui_coin_balance < 1e9` for 30m | Critical | For 30 minutes your node's account has held at least 1 SUI, but less than 1 SUI of it in the address balance, so its sweeps are not moving the rest in from coins, and it refuses any node call the address balance cannot cover rather than pay with coins. Check the node's log for `Failed to sweep SUI coin objects into address balance` or `SUI sweep bootstrap failed` and fix what it reports; if it reports too little SUI, send SUI to the operator address. |
| `hashi_sui_checkpoint_checks_total{result=~"invalid\|mismatch\|undecodable"} > 0`, or `{result="unsigned"} > 0` on a node whose `{result="verified"} > 0` | Critical | The Sui endpoint sent a checkpoint that failed verification: not signed by its epoch's committee or in an impossible epoch (`invalid`), undecodable (`undecodable`), with fields that disagree with its bytes (`mismatch`), or without its signed summary while others arrive with theirs (`unsigned`). The node's log names it. Point `sui-rpc` at another fullnode, restart, and tell the operator channel; if many nodes fire at once, suspect a release instead. Only a restart clears this alert. |
| `hashi_sui_checkpoint_verification == 1 and hashi_latest_checkpoint_timestamp_ms - hashi_sui_verified_checkpoint_timestamp_ms > 600000` for 10m | Warning | The newest Sui checkpoint your node could verify has been over 10 minutes behind its clock for 10 minutes. The warning log `Sui checkpoint not verified` usually names why: an end-of-epoch checkpoint it could not fetch from `sui-rpc` or `sui-archive-rpc`, an endpoint that sends checkpoints without their signed summaries (`unsigned`), or a format change that needs a hashi release. If many nodes fire at once, tell the operator channel. |
| `hashi_sui_checkpoint_verification == -1` | Warning | Your node has an anchor committee for its Sui chain but is not checking checkpoint signatures, and the error log `Not verifying Sui checkpoint signatures` names why. Fix an unparseable `sui-archive-rpc` or missing CA certificates for the HTTPS archive, or point `sui-rpc` at another fullnode if it refuses the signed summary fields, then restart. If the log says the checker stopped, or many nodes fire at once, tell the operator channel. |
| `hashi_sui_verified_epoch_disagreements_total > 0` | Warning | The Sui endpoint supplied an epoch that verified checkpoints don't support; the warning log `Sui epoch not supported by verified checkpoints` names it. Point `sui-rpc` at another fullnode and restart, or tell the operator channel if many nodes fire. Only a restart clears this alert. |
| `hashi_withdrawal_bitcoin_check_script_failures_total` increasing | Critical | Your bitcoind rejected a signed withdrawal. Tell the operator channel; if only you see it, check your bitcoind. |
| `hashi_withdrawal_bitcoin_check_blind == 1` for > 10 min | Warning | Your node cannot check withdrawals. Allow `testmempoolaccept`; see the error log. |
| A per-peer shed counter from [Key metrics](#key-metrics), or a `busy` or `shape` withdrawal signing or construction refusal, counted in the last hour (see `monitoring/validator-alerts.example.yml`) | Warning | For a shed counter, the `peer` might be misbehaving, or your node might be slow or have its limits set too low: rule your node out first (`hashi_request_latency`). A `shape` refusal points at the peer, however slow your node is: an honest leader does not cause it. A `busy` refusal usually points at the peer too, though an honest leader can also cause it. Then look the peer up with `hashi committee -c hashi-cli.toml view <peer>`. |
| 3 or more peers hit the request count or MPC work limits within 10 min | Critical | Usually your node is slow, not the peers, though colluding members can also cause it. Check `hashi_request_latency` and tell the operator channel. |
| A peer asked your node to sign more than about 3 min into a pause (see `monitoring/validator-alerts.example.yml`) | Warning | Unless a Sui view lags or a 1.0 node polls during a rollout, the `peer` is ignoring the pause. Look it up with `hashi committee -c hashi-cli.toml view <peer>` and tell the operator channel. |
| `hashi_mpc_unguarded_spawn_blocking_total` increasing | Warning | A node bug. Report it to the hashi team with your version. |
| A peer's MPC requests or responses refused in the last hour (see `monitoring/validator-alerts.example.yml`) | Warning | One peer usually means it is faulty or runs a broken build. A response refused for a certificate hash mismatch (`reason="hash"` in `hashi_mpc_refusals_total`) can also come from an honest signer that lost its stored copy. Look the peer up with `hashi committee -c hashi-cli.toml view <peer>`. |
| MPC messages from 3 or more peers, and more than half of the committee, refused within 10 min | Critical | Usually your node's checks and its peers' messages disagree. Compare your build with the refused peers' first, from each node's `GetServiceInfo` reply: in a staged rollout, nodes on different builds can refuse each other's messages. Tell the operator channel. |
| Your node refused one of its own stored MPC rows in the last hour | Warning | Its store is damaged or, when several nodes see this right after an upgrade, the new build refuses what an earlier one accepted. A rotation that needs the row can fail. Tell the operator channel with your version and the alert's `phase`. |
| `hashi_mpc_nonce_local_skip_batches_total` rose in the last hour (see `monitoring/validator-alerts.example.yml`) | Warning | Your node skipped a dealer, so it could not build the nonce batch its peers built and threw the attempt away. This can delay signing. If the alert keeps firing, fix `HashiSuiMirrorStale` first if that is firing too, otherwise tell the operator channel. On a release later than 1.1, a node that skips a batch because peers withheld the answer to its complaint keeps the batch's place, carries on with later batches and retries one skipped batch about every five minutes. The alert keeps firing while it retries, and `hashi_mpc_presig_skipped_batches` counts the batches it still holds that way. |
| `up == 0` (Prometheus target down) | Critical | Node is down. Restart and check logs. |

## Prometheus alert rules file

A ready-to-use Prometheus rules file with the full alert expressions is at `monitoring/validator-alerts.example.yml` in the source repository. The `monitoring/validator-alerts.test.yml` file next to it holds `promtool` tests for the peer, pause, MPC work, MPC refusal, and nonce batch alerts.

## What is the Guardian?

The Guardian is a second, independent signer that co-signs every withdrawal from inside a cloud enclave. Spending from any deposit address requires both the committee and the Guardian, so a compromised committee cannot move funds on its own. For details, see [Guardian](../guardian.mdx).

## Prometheus alert rules file

The hashi repository includes a ready-to-use Prometheus rules file at `monitoring/validator-alerts.example.yml`. It holds the full expressions for the alerts that the alerts table summarizes and refers to the rules file. `monitoring/validator-alerts.test.yml` contains `promtool` tests for the peer, pause, MPC work, MPC refusal, nonce batch, Sui transaction refusal, Sui coin sweep, and Sui checkpoint alerts.

You can safely load the rules on `mainnet-1.0` and `testnet-1.0`. However, those releases do not export the metrics behind several rules, so those alerts never fire on 1.0.
