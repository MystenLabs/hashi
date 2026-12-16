# Validator alerting guide

Recommended Prometheus alerts for hashi validator operators. A ready-to-use
rules file lives at [`monitoring/validator-alerts.example.yml`](../monitoring/validator-alerts.example.yml).
[`monitoring/validator-alerts.test.yml`](../monitoring/validator-alerts.test.yml) has `promtool`
tests for the peer, pause, MPC work, MPC refusal, nonce batch, Sui transaction refusal,
Sui coin sweep and Sui checkpoint alerts.

> **On the 1.0 releases.** `mainnet-1.0` and `testnet-1.0` do not export the
> metrics behind these rules, so on 1.0 they never fire:
> `HashiWithdrawalFailsBitcoinScripts`, `HashiWithdrawalCheckBlind`,
> `HashiSigningRequestedWhilePaused`, `HashiMpcPeerRefused`,
> `HashiMpcPeersRefusedAtOnce`, `HashiMpcStoredRowsRefused`,
> `HashiMpcWorkUnguarded`, `HashiSuiTxRefused`, `HashiPublicSuiRpc`,
> `HashiSuiCoinsNotSwept`, `HashiTobWritesUntracked` and
> `HashiTobBucketIdMismatch`. `HashiPeerShed` and `HashiPeersShedAtOnce` see
> only `hashi_peer_requests_shed_total` on 1.0.
> Loading the rules is safe, but don't count on these alerts until you run a
> later release. See [Monitoring](../design/docs/validators/monitoring.mdx)
> for the matching metric notes.

> **`HashiSuiTxRefused`, `HashiPublicSuiRpc` and `HashiSuiCoinsNotSwept` need a
> release later than 1.1.** The 1.1 releases do not export
> `hashi_sui_tx_refused_total`, `hashi_sui_rpc_public_endpoint` or
> `hashi_sui_coin_balance` either. Check that your node's metrics include them
> before relying on these alerts.

> **`HashiSuiCheckpointInvalid`, `HashiSuiCheckpointsUnverified`,
> `HashiSuiCheckpointVerificationFailed` and `HashiSuiEpochDisagreement` need a
> release later than 1.1 too.**
> On Mainnet and Testnet those releases check Sui checkpoint signatures by
> default, against a committee pinned in the release; other networks check
> them only with an anchor committee in the config.

Two principles shape this list:

1. **Node-local vs bridge-wide.** Some `hashi_*` metrics describe *your node*
   (BTC view, mirror freshness, task liveness, gas); others mirror *shared
   bridge state* (presig pool, queue sizes, pause flag). Alerting a node
   operator on shared state produces alerts nobody at the node can act on.
2. **Never alert on activity-gated values.** A gauge that only updates when
   some activity happens cannot distinguish "quiet bridge" from "broken node".
   Every alert below is driven by a value that updates unconditionally.

## Per-node alerts

| Alert                   | Expression                                                            | Why this threshold                                                                                                                                                                                                        |
|-------------------------|-----------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| BTC view frozen         | `changes(hashi_kyoto_best_height[3h]) == 0`                           | Bitcoin Mainnet and Signet both average a block every 10 minutes, but Mainnet gaps over 90 minutes happen several times a year. 3 hours of silence is a stuck BTC view, not a quiet chain. |
| BTC not synced          | `hashi_kyoto_synced == 0` for 15m                                     | Brief resyncs are normal after restarts; sustained unsync is not.                                                                                                                                                         |
| No BTC peers            | `hashi_kyoto_connected_peers < 1` for 10m                             | No peers means no blocks, ahead of the tip going stale.                                                                                                                                                                   |
| Sui mirror stale        | `time() - (hashi_latest_checkpoint_timestamp_ms / 1000) > 120` for 5m | The state watcher applies checkpoints continuously. Two minutes without an applied checkpoint means the watcher, mirror, or fullnode RPC is wedged — the node acts on stale bridge state while looking healthy elsewhere. |
| Task wedged             | `time() - hashi_task_last_iteration_timestamp_seconds > 600`          | Each labeled task loop (`state_watcher`, `leader_loop`, `mpc_service`) records a heartbeat at least every 15s when idle, and `mpc_service` also records them while it waits for presignature certificates. A stale heartbeat catches a task that is deadlocked, blocked on a call that never returns, or stuck retrying a failed DKG or key rotation, inside an otherwise-alive process. |
| Reconfig not tracking   | `hashi_epoch < hashi_sui_epoch` for 30m | Hashi reconfigures at every Sui epoch change and a reconfiguration normally finishes within minutes, so the threshold holds whatever the network's epoch length. The rule also fires, as intended, before genesis and while governance holds reconfiguration (`hashi_reconfig_hold` at 1). With nothing pending (`hashi_reconfig_in_progress` at 0), for example after a hold is cleared, Hashi waits for the next Sui epoch unless someone runs `hashi committee start-reconfig` (see [Stuck reconfigurations](../design/docs/validators/epoch-changes.mdx#stuck-reconfigurations)). Otherwise check the operator channel before assuming local fault. |
| Low gas                 | `hashi_sui_balance < 1e9`                                             | Below 1 SUI the operator wallet is close to unable to submit. Refill.                                                                                                                                                     |
| Sui transaction refused | `hashi_sui_tx_refused_total > 0` | Your node refused to sign a Sui transaction because its endpoint's simulation changed the transaction the node built, or chose gas or expiry outside the node's limits, and it cannot write to Sui while this continues. The error log names the check that failed. If only your node fires, switch to another Sui endpoint and restart. If many nodes fire at once, the cause is shared: a hashi or Sui release, a reference gas price above 10,000 MIST, or a shared endpoint provider; tell the operator channel. Only a restart clears this alert, and it fires again at the next refusal if the cause remains. |
| Public Sui endpoint | `hashi_sui_rpc_public_endpoint == 1` | Your Mainnet node reads from `fullnode.mainnet.sui.io` or `mysten-rpc.mainnet.sui.io`, both shared Sui endpoints. It trusts what it reads there, and every member on the same endpoint trusts the same operator and stalls with it. Run your own fullnode ([Sui RPC](../design/docs/validators/prerequisites.mdx#sui-rpc)), point `sui-rpc` at it and restart. |
| Sui coins not swept | `hashi_sui_balance >= 1e9 and hashi_sui_balance - hashi_sui_coin_balance < 1e9` for 30m | For 30 minutes your node's account has held at least 1 SUI, but less than 1 SUI of it in the address balance, so its sweeps are not moving the rest in from coins, and it refuses any node call the address balance cannot cover rather than pay with coins. Check the node's log for `Failed to sweep SUI coin objects into address balance` or `SUI sweep bootstrap failed` and fix what it reports; if it reports too little SUI, send SUI to the operator address. |
| Sui checkpoint invalid | `hashi_sui_checkpoint_checks_total{result=~"invalid\|mismatch\|undecodable"} > 0`, or `{result="unsigned"} > 0` on a node whose `{result="verified"} > 0` | The Sui endpoint sent a checkpoint that failed verification: not signed by its epoch's committee or in an impossible epoch (`invalid`), undecodable (`undecodable`), with fields that disagree with its bytes (`mismatch`), or without its signed summary while others arrive with theirs (`unsigned`). The node's log names it. Point `sui-rpc` at another fullnode, restart, and tell the operator channel; if many nodes fire at once, suspect a release instead. Only a restart clears this alert. |
| Sui checkpoints unverified | `hashi_latest_checkpoint_timestamp_ms - hashi_sui_verified_checkpoint_timestamp_ms > 600000` for 10m, while `hashi_sui_checkpoint_verification == 1` | The newest Sui checkpoint your node could verify has been over 10 minutes behind its clock for 10 minutes. The warning log `Sui checkpoint not verified` usually names why: an end-of-epoch checkpoint it could not fetch from `sui-rpc` or `sui-archive-rpc`, an endpoint that sends checkpoints without their signed summaries (`unsigned`), or a format change that needs a hashi release. If many nodes fire at once, tell the operator channel. |
| Sui checkpoint verification failed | `hashi_sui_checkpoint_verification == -1` | Your node has an anchor committee for its Sui chain but is not checking checkpoint signatures, and the error log `Not verifying Sui checkpoint signatures` names why. Fix an unparseable `sui-archive-rpc` or missing CA certificates for the HTTPS archive, or point `sui-rpc` at another fullnode if it refuses the signed summary fields, then restart. If the log says the checker stopped, or many nodes fire at once, tell the operator channel. |
| Sui epoch disagreement | `hashi_sui_verified_epoch_disagreements_total > 0` | The Sui endpoint supplied an epoch that verified checkpoints don't support; the warning log `Sui epoch not supported by verified checkpoints` names it. Point `sui-rpc` at another fullnode and restart, or tell the operator channel if many nodes fire. Only a restart clears this alert. |
| Binary behind chain     | `hashi_package_version_unsupported == 1`                              | The chain moved to a package version this binary does not implement; autonomous writes are halted. Upgrade the binary immediately.                                                                                        |
| Database poisoned       | `hashi_db_poisoned == 1`                                              | fjall refuses every write after a failed flush or fsync (usually a full disk) until the process restarts, while reads and signing carry on looking healthy. Free the disk, then restart.                                  |
| Crash looping           | `changes(process_start_time_seconds{job="<your-node>"}[1h]) > 3`      | Uses the standard process exporter if you run one; any restart-count source works.                                                                                                                                        |
| Previous shares missing | `increase(hashi_mpc_rotation_previous_shares_missing_total[1h]) > 0`  | The node owed shares to a rotation and had none, so its weight did not reach the new key.                                                                                                                                 |
| Complaint withheld      | `increase(hashi_mpc_complaints_withheld_total[1h]) > 0` | A peer's complaint verified, so some dealer sent it a corrupt share, and the dealer is not in `complaint-response-policy`, so the peer cannot recover its share until operators coordinate a fix. Honest nodes never trigger this. A peer on a release later than 1.1 that keeps a skipped batch's place sends its complaint again about every five minutes, so the alert keeps firing until operators fix it, the batch is used up or the epoch ends. Never add a `complaint-response-policy` entry on your own: one wrong entry can leak your shares. |
| Nonce batch skipped     | `hashi_mpc_nonce_local_skip_batches_total` rose in 1h (see the rules file) | Your node skipped a dealer, so it could not build the nonce batch its peers built and threw the attempt away, which a healthy node almost never does. This can delay signing. If the alert keeps firing, fix Sui mirror stale first if that is firing too, otherwise tell the operator channel. Clearing does not mean your node recovered. On a release later than 1.1, a node that skips a batch because peers withheld the answer to its complaint keeps the batch's place, carries on with later batches and retries one skipped batch about every five minutes. The alert keeps firing while it retries, and `hashi_mpc_presig_skipped_batches` counts the batches it still holds that way. |
| Withdrawal fails bitcoind | `increase(hashi_withdrawal_bitcoin_check_script_failures_total[1h]) > 0` | Your bitcoind says a signed withdrawal is invalid. If other operators see it too, withdrawals are broken: raise it in the operator channel. If only you see it, check your bitcoind. |
| Withdrawal check blind  | `hashi_withdrawal_bitcoin_check_blind == 1` for 10m | An hourly probe found that your bitcoind cannot check withdrawals, so your node signs them unchecked. Usually `testmempoolaccept` is not allowed on your RPC endpoint; see the error log. `-1` means no pool UTXO has been probed yet. |
| Peer shed               | A per-peer shed counter or a `busy` or `shape` withdrawal signing or construction refusal rose in 1h (see the rules file) | For most shed counters, the peer may be misbehaving, or your node may be slow or have its limits set too low: rule your node out first. A `bitcoind` shed or a `busy` or `shape` refusal points at the peer, however slow your node is: an honest leader causes none of them unless it runs without a guardian (`busy`). |
| Peers shed at once      | 3 or more peers hit the request count or MPC work limits in 10m (see the rules file) | Several at once usually means your node is slow, not the peers. |
| Signing requested while paused | A peer's `paused` refusal in the last 15m, with `hashi_paused` at 1 throughout, held 3m (see the rules file) | Your node counts the refusals; the pause flag only gates the rule. Requests in flight when a pause starts finish within about a minute, and an unpause closes the gate. Might not fire for about 18 minutes after a restart. |
| MPC work unguarded      | `increase(hashi_mpc_unguarded_spawn_blocking_total[1h]) > 0` | A node bug. Report it to the hashi team. |
| TOB writes untracked    | `increase(hashi_watcher_tob_untracked_writes_total[1h]) > 0` | Honest dealers write only nonce buckets near the latest sealed batch, so your mirror skipped writes far past it: a member is filling the TOB with junk, or seals have stopped landing while dealing goes on. Raise it in the operator channel. |
| TOB bucket id check failed | `hashi_watcher_tob_bucket_id_mismatch > 0` | Your node found a nonce bucket away from the object id it derives from the bucket's key, or found no key-generation bucket at the current epoch's derived ids though the committee has a key. The error log says which. The first is a node bug: report it to the hashi team. The second can also follow a key recovery that left the current epoch without a key-generation bucket. Only a restart clears it, and only once the cause is gone. |
| MPC peer refused        | A peer's MPC requests or responses were refused in 1h (see the rules file) | One peer usually means it is faulty or runs a broken build. A response refused for a certificate hash mismatch can also come from an honest signer that lost its stored copy. |
| MPC peers refused at once | 3 or more peers, and more than half of `hashi_mpc_committee_members`, were refused in 10m (see the rules file) | That many at once usually means your node's checks and its peers' messages disagree, which a build mismatch causes: compare builds first. A fixed count alone would page whenever 3 members are broken. |
| Stored rows refused     | `hashi_mpc_stored_rows_refused_total` rose in 1h (see the rules file) | Your node refused a row it stored itself: a damaged store, or a new build refusing what an earlier one accepted. Requesters see only `NotFound`, so no other alert fires. |

Dashboard-worthy but **not** alerts:

- `hashi_package_version_active` / `hashi_package_version_supported_max` —
  which version the node operates at, and the highest version the build
  implements. During a rollout, `supported_max` is how the fleet's binary
  upgrade progress is counted before the on-chain upgrade flips `active`.
- `hashi_mpc_presig_batch_repair_total` — a nonce batch the allocation cursor
  outran, and what this node did about it, by `outcome`.
- `hashi_watcher_tob_fetch_recoveries_total` — TOB bucket fetches whose merge
  added objects your mirror lacked.
- `hashi_is_leader` — leadership rotates; useful context when reading other
  metrics, meaningless to alert on.
- `hashi_db_keyspace_disk_bytes` — live table bytes per keyspace. Each one but
  the small `sui_committees` and `maintenance` should fall at every epoch
  boundary; one that climbs across epochs is leaking. Alert on the volume
  itself, not on this.
- `hashi_deposit_outpoint_confirmations{status="not_found"}` — expected for
  unbroadcast transactions. It is suspicious only when your node reports it
  while peers report confirmations for the same deposits.
- `hashi_withdrawal_bitcoin_check_total{result="unavailable"}` and
  `hashi_withdrawal_bitcoin_check_latency_seconds` — finalize checks that got
  no answer in time, and how long answers take. A steady share of
  `unavailable` means the check is not running; `rejected_other` is normal.
- `hashi_peer_inflight_max`, `hashi_peer_inflight_max_bytes`,
  `hashi_peer_connections_max` — each peer's peak since start, against limits
  such as `hashi_peer_inflight_limit_bytes`.
- `hashi_peer_store_reads_max` — each requester's peak store-reading
  `RetrieveMessages` since start, against the limit of 4. An honest requester
  rarely holds more than two.
- `hashi_peer_bitcoind_places_in_use`, `hashi_peer_bitcoind_calls_in_use`,
  `hashi_peer_bitcoind_discoveries_in_use` — each peer's work in your node's
  Bitcoin monitor now, against limits of 192 requests, 16 Bitcoin Core RPCs
  and 64 deposit discoveries. A flat 16 calls means the peer keeps every call
  busy: a member doing it on purpose, or the leader at a node whose bitcoind
  is slow; compare across nodes.
- `hashi_kyoto_block_fetch_seconds` — how long Kyoto takes to answer a block
  request, queue wait included. A deposit discovery's fetch is recorded when
  Kyoto answers or drops it, even after the discovery has timed out; a block
  scan's fetch abandoned at a timeout, reorg or restart is recorded when it is
  abandoned.
- `hashi_mpc_refusals_total` — the MPC refusals behind the refusal alerts, by
  `side`, `handler`, `protocol` and `reason`. A complaint that names no
  protocol counts as `unspecified`, and so does a `SendMessages` request with
  no message kind your node's build knows.
- `hashi_peer_bridge_work_seconds_total` — seconds your node spent validating
  and signing each peer's withdrawal signing and construction requests, at most
  two at a time per peer. A rate near 2 over an hour means the peer keeps both
  busy, which an honest leader with a guardian does not unless your node is much
  slower than its peers, or another member's bad partial signatures are slowing
  aggregation (`hashi_mpc_partial_sig_mismatch_total` names that member when the
  blame is certain).
- `hashi_peer_mpc_lock_seconds_total` — seconds each peer's `SendMessages` and
  `Complain` requests held your node's MPC write lock. Those requests take it
  one at a time across all peers, so a rate near 1 means that peer keeps it
  busy, which slows your node's own presigning and key rotation; compare across
  nodes.
- `hashi_mpc_complaint_callers_flagged_total` — peers that sent a nonce
  complaint your node judged provably bad, by the check it failed. Your
  node already refuses their nonce complaints until the epoch ends or it
  restarts, counted in `hashi_mpc_complaints_refused_total`. One peer usually
  means it is faulty or runs a broken build, and needs nothing from you.

## What NOT to alert on

- **`hashi_presig_pool_remaining == 0`.** This mirrors the *shared* presig
  pool, not your node's health. Mysten monitors pool exhaustion fleet-side.
  (Before the periodic sampler landed, this gauge also read 0 after any
  restart until the next withdrawal — the archetypal activity-gated trap.)
- **Failure ratios of `hashi_sui_tx_submissions_total{operation="confirm_deposit"}`.**
  Deposit confirmation is a leader-submitted, aggressively-retried race with
  several benign abort paths (already confirmed, reconfig window in progress,
  approval from a previous committee awaiting re-approval). Per-node failure
  ratios between 30% and 100% are all normal.
- **Ratios of raw counters.** `a_total / b_total` spans the whole process
  lifetime and drifts with history, not health. Always window both sides:
  `increase(a_total[1h]) / increase(b_total[1h])`.
- **`hashi_withdrawal_signing_refused_total{reason="cap"}`.** Noisy on testnet
  until the signing cap is tuned.
- **`hashi_withdrawal_signing_refused_total{reason="committee"}`.** Moves at
  epoch changes, while the leader and your node briefly disagree about the
  committee.
- **`hashi_withdrawal_signing_refused_total{reason=~"unsigned|not_oldest|catching_up|over_capacity"}`.**
  Honest leaders hit these at times: `unsigned` and `not_oldest` while your
  node lags the leader, `not_oldest` also around a change of the minimum or
  while your node's maximum bucket capacity exceeds the leader's,
  `catching_up` for a short while after your node starts or reloads its chain
  state (if it keeps rising, your node's mirror has stopped replaying), and
  `over_capacity` near capacity while your node's view of the chain trails the
  leader's or its copy of the limiter has less room than the leader's (if every
  node counts it for one leader, that leader's copy has too much room). Leaders
  on the older release add to `unsigned` and `not_oldest` during an upgrade.
  Counted, not alerted.
- **`hashi_peer_bitcoind_discoveries_refused_total`.** An honest leader reaches
  the limit in a burst of new deposits when your node's discoveries are slow.
- **`increase()` alone on a per-peer counter.** It misses a shed in a series'
  first sample, so the rules file also fires on any count from a peer first
  seen within the window (`hashi_peer_first_seen_timestamp_seconds`).

## Scope reference

| Metric | Scope |
| --- | --- |
| `hashi_kyoto_*` | node |
| `hashi_deposit_outpoint_confirmations` | node |
| `hashi_latest_checkpoint_*`, `hashi_task_last_iteration_timestamp_seconds` | node |
| `hashi_sui_balance`, `hashi_sui_tx_refused_total`, `hashi_sui_tx_coin_payment_refusals_total`, `hashi_sui_coin_balance`, `hashi_sui_rpc_public_endpoint`, `hashi_package_version_*`, `hashi_is_leader`, `hashi_leader_checkpoints_total`, `hashi_force_run_as_leader` | node |
| `hashi_sui_checkpoint_*`, `hashi_sui_verified_*`, `hashi_sui_next_epoch_*`, `hashi_sui_late_window_starts_total` | node |
| `hashi_withdrawal_commitment_left_out_total` | node (counts only while leading) |
| `hashi_db_*` | node |
| `hashi_withdrawal_bitcoin_check_*` | node |
| `hashi_peer_*`, `hashi_mpc_unguarded_spawn_blocking_total` | node |
| `hashi_mpc_peer_refusals_*`, `hashi_mpc_refusals_total`, `hashi_mpc_stored_rows_refused_*`, `hashi_mpc_committee_members` | node |
| `hashi_mpc_complaint_callers_flagged_total`, `hashi_mpc_complaints_refused_total` | node |
| `hashi_mpc_nonce_local_skip_batches_total`, `hashi_mpc_presig_skipped_batches`, `hashi_mpc_presig_seal_digest_mismatch_total` | node |
| `hashi_presig_pool_remaining`, `hashi_num_consumed_presigs` | bridge |
| `hashi_deposit_queue_size`, `hashi_withdrawal_queue_*`, `hashi_withdrawal_oldest_unsigned_age_seconds`, `hashi_utxo_pool_*` | bridge |
| `hashi_paused`, `hashi_reconfig_in_progress`, `hashi_epoch`, `hashi_sui_epoch` | bridge (visible per node) |
