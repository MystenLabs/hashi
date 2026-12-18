# hashi-monitor

A continuous auditor for the Hashi bridge. It reads Sui, the guardian's S3
logs, and Bitcoin, and reports a finding when they disagree or when a flow
breaks its timing bounds. It trusts Move, not the committee: it checks what
Move cannot see.

## What it checks

- **Withdrawals (Sui → Bitcoin).** Each withdrawal has three events: E1, the
  Hashi approval on Sui; E2, the guardian's signature in its S3 log; E3, the
  Bitcoin transaction with six confirmations. The monitor joins them by
  withdrawal id. It checks the timing bounds, that Sui and the guardian
  state the same transaction, and that the txid matches the transaction.
- **Deposits (Bitcoin → Sui).** Each `DepositRequested` is looked up on
  Bitcoin. Each `DepositApproved` must match a Bitcoin output with the same
  amount and bridge script, confirmed in time. Move delays the mint after
  the approval, so a finding can come before the mint.
- **The UTXO pool.** The monitor keeps its own pool of the UTXOs the bridge
  holds, changed only by Bitcoin facts. It checks each UTXO on Bitcoin, once a
  day by default, and it checks that the pool backs the hBTC supply on Sui. A
  deposit with no Sui approval stays in the pool, but only the UTXOs in Move's
  pool count in the pool value.
- **The guardian.** Each withdrawal log has a `seq` that the guardian's
  limiter takes once, in order. A repeat, a gap, or a jump is a finding.
- **Itself.** A source that falls behind, a snapshot that cannot be saved, or
  a pause key that cannot pay is a finding.

The module headers in `src/` give the details of each check.

## Findings

Each kind of finding has a tier: essential, warning or notice. A finding that
alerts is an ERROR log line `monitor finding`, and it sets the metric
`hashi_monitor_last_finding_timestamp_seconds{kind="<kind>"}`. The config
key `alert_mode` picks the tiers that alert:

- `strict`, the default: every finding but a notice.
- `essential`: only essential findings.

A finding that does not alert is a WARN log line `monitor finding`, and it
does not set the metric.

Every operator must act on an essential finding. It shows a loss of Bitcoin
backing, a broken protocol rule, a check or a pause that cannot run, or package
code or version policy the operator has not checked. An event that
comes before the event it depends on breaks a rule. A warning shows a delay or
a fault that moves no Bitcoin. A notice tells of a change and needs no action.

| Kind | Tier | Meaning |
|---|---|---|
| `WithdrawalUnapproved` | Essential | A guardian signature came without its Hashi approval, or more than 5 minutes before it. Or a Bitcoin spend came without its guardian signature, or more than 2 hours before it. The monitor looks the transaction up on Bitcoin from the Hashi approval, so it sees a spend that the guardian never logged. |
| `WithdrawalStuck` | Warning | The guardian signature is missing 1 hour after the Hashi approval, or the Bitcoin confirmation is missing 1 day after the signature. The monitor reports a missing event at each tick until it comes, and a late event once, when it comes. A user waits for Bitcoin. A spend that the guardian never logged is a `WithdrawalUnapproved`, and an input that another transaction spent is a `UtxoUnexpectedSpend`. |
| `WithdrawalInvalid` | Essential | The withdrawal's transaction or events contradict each other. The approved inputs and outputs do not build a transaction, or do not give the approved txid. Or two events state another txid, other inputs, payouts, or change. Or one event came again with other contents. Or two pending withdrawals list one input. |
| `DepositUnbacked` | Essential | An approved deposit's outpoint holds no Bitcoin output that pays the approval. `Spent`: the monitor's node or the reference source shows it spent before the mint. `Unverified`: neither source shows an output that pays the approval within 3 minutes after the monitor first checks it. `NotFound`: the monitor's node alone does not find it. |
| `DepositMismatch` | Essential | Two events of one deposit request disagree: the approval and the Bitcoin payment, the approval and its request, or two requests. |
| `DepositLate` | Essential | An approved deposit's Bitcoin block is more than 2 hours after the approval. A miner can date a block at most 2 hours ahead, so Hashi approved before Bitcoin confirmed the payment. |
| `DepositApprovalStalled` | Warning | At least 2 deposits that look valid have no approval 3 hours after the later of their latest request and their Bitcoin block, and no deposit was approved since. A sanction leaves one valid-looking deposit unapproved, so 1 alone is not a finding. Unapproved deposits are logged as `deposit not approved` at each pool check, with the causes the monitor can infer: a wrong amount, a block more than 1 day after the request, or a sanction or withheld approval. |
| `UtxoUnexpectedSpend` | Essential | A pool UTXO was spent outside a Hashi withdrawal. This includes an input of a pending withdrawal that another transaction spent. The monitor asks Bitcoin if the withdrawal's own transaction is in a block. It re-reads that input first, and one back in the UTXO set, as after a reorg, waits for a later tick. |
| `UtxoOutsideMovePoolSpent` | Essential | A withdrawal spent a UTXO that is not in Move's pool: the pool never held it, or held it as a deposit with no approval. The monitor missed an event, or Move has a fault. |
| `UtxoOriginConflict` | Essential | A deposit and a withdrawal's change claim one outpoint. Move refuses a request for held change, so an insider or a Move fault is the cause. |
| `UtxoTooOld` | Essential | A UTXO in Move's pool is older than 40 days. The committee can spend it alone at 60. |
| `HbtcSupplyExceedsPool` | Essential | The hBTC supply has exceeded the pool value for 3 hours. |
| `GuardianInconsistency` | Essential | Two logs for one `seq`, a missing `seq`, a skip of more than 10 seqs, or a log with an output address that the monitor cannot read. |
| `GuardianClockSkew` | Warning | A guardian log's signed time differs from S3's time by more than 30 s. The cause is the guardian's clock or a slow S3 write. |
| `BtcRpcInconsistency` | Essential | A Bitcoin answer contradicts an earlier one: a lying node or a reorg. |
| `SourceStale` | Essential | Sui, the guardian, or Bitcoin is checked more than 3 hours behind, no pool check succeeded for `pool_check_interval_secs` plus 3 hours, no hBTC supply or settings read succeeded for 3 hours, no version read was judged for 3 hours, or no pause key check succeeded for 3 hours. |
| `SnapshotStale` | Essential | No snapshot save has succeeded for 12 hours. |
| `PauseKeyUnusable` | Essential | A pause key can't be read, or its address balance can't cover every pause step it may sign. See [Pause key balances](#pause-key-balances). |
| `AcknowledgementFileUnreadable` | Warning | The acknowledgement file can't be read or parsed. The last list read since startup stays in use. |
| `UnknownType` | Essential | A later Hashi package version added a type this release does not know: an event type, a proposal type, or another event's type parameter. It repeats every 5 minutes until a release knows it or, unless it comes from an event of the `proposal` module, the acknowledgement file ignores it. |
| `UpgradeProposed` | Notice | A package upgrade was proposed, with its digest and `exclusive` flag, or `unread`. |
| `VersionChangeProposed` | Notice | Enabling or disabling a package version was proposed. |
| `VersionDisabled` | Notice | A proposal disabled a package version. |
| `UpgradeUnlisted` | Essential | An executed upgrade whose version, digest and `exclusive` flag aren't under `upgrades`. |
| `UpgradeWithoutProposal` | Essential | A package upgrade without its upgrade proposal. |
| `VersionEnabled` | Essential | A proposal enabled a retired or unpublished package version. |
| `VersionNotRebuilt` | Essential | An enabled package version not yet acknowledged as rebuilt. |
| `VersionChangeUnexplained` | Essential | The `UpgradeCap`'s version or package, or the enabled versions, don't follow from the version events. |

### Acknowledging a finding

A `UtxoUnexpectedSpend`, or a `BtcRpcInconsistency` of reason `UtxoVanished`,
repeats at each pool check. Once another source confirms it, list it in the
YAML file that `acknowledgement_file` names. Its log line's `acknowledgement`
field has the entry:

```yaml
acknowledgements:
  - {kind: UtxoUnexpectedSpend, subject: "<txid>:<vout>"}
  - {kind: BtcRpcInconsistency, reason: UtxoVanished, subject: "<txid>:<vout>"}
```

The monitor reads the file at startup, every 5 minutes, and when a Sui poll
finds a new unknown type. A listed finding then repeats only as an INFO line
`acknowledged finding`: no metric, no autopause. Its first report always shows, and so does the first spend or
vanishing seen after a pool check, or the re-read of a pending withdrawal's
input, reads the outpoint unspent. A restart can show it once more. An
acknowledged outpoint still counts in the pool value.

List an `UnknownType` under `ignored_types` only once our release notes mark
it as carrying nothing the monitor tracks. It then raises no finding, from its
first sighting on, only an INFO line `ignored unknown type` at each tick, and
its events stay skipped. A type from an event of the `proposal` module stays
reported until a release knows it.

```yaml
ignored_types:
  - "<address>::<module>::<Name>"
```

The essential version findings repeat every 5 minutes. Acknowledge
`UpgradeWithoutProposal` and `VersionNotRebuilt` by version once you have
rebuilt it, and `VersionEnabled` by `<proposal id>:<version>` once you know
why. Acknowledge `VersionChangeUnexplained` by the `hashi_version` it prints
only once the Hashi team has explained it. An `UpgradeUnlisted` clears only when `upgrades`
lists the release you rebuilt: its `PACKAGE_VERSION`, unquoted, its digest, and
the `exclusive` flag our release notes give. That entry also clears the
version's `VersionNotRebuilt`, unless the `UpgradeCap` named another package.
Quote each subject, in one `acknowledgements` list:

```yaml
acknowledgements:
  - {kind: VersionNotRebuilt, subject: "1"}
  - {kind: VersionEnabled, subject: "<proposal id>:<version>"}
  - {kind: VersionChangeUnexplained, subject: "<hashi_version>"}
upgrades:
  - {version: 2, digest: "0x<64 hex digits>", exclusive: false}
```

## Running the monitor

You need:

- a config file. Start from `audit.sample.yaml`;
- AWS credentials that can read the guardian bucket, from the default chain or
  the `s3_credentials` block;
- a Bitcoin JSON-RPC endpoint that serves `getrawtransaction`, so a node
  with `txindex` or a hosted provider, in `BITCOIN_RPC_URL`;
- a Sui node that keeps the history from the bridge's genesis for the first
  run, for example `archive.<network>.sui.io`. The public testnet fullnode
  keeps only about ten days;
- a GCS bucket for the snapshot, with read and write access through
  `GOOGLE_APPLICATION_CREDENTIALS` or, on GKE, the workload identity.

From `crates/hashi-monitor`:

```bash
cargo run -p hashi-monitor -- \
  --config audit.sample.yaml \
  --snapshot-bucket my-hashi-monitor-snapshot
```

### The snapshot

- About once an hour, and after the initial catch-up, the monitor saves
  `snapshot.json` in the bucket:
  the position of each source, every open flow, the deposit approvals still
  being checked, when the last full Bitcoin pass ran, which findings that can
  be acknowledged have shown, the Hashi package versions, unknown types and
  version changes learned, the last judged version read, the version changes
  judged unexplained, and the UTXO pool.
- A restart continues from the snapshot. It reads no event twice and skips
  none.
- The first run has no snapshot. It starts at the bridge's genesis with an
  empty pool, so it sees every UTXO enter. It reads Sui in ranges of 10,000
  checkpoints; on a busy network this takes hours.
- A monitor that reported or ignored an `UnknownType` did not process that
  type's events. A release that knows the type clears the finding, but a
  restart resumes at the last save, and only a run from genesis reads the
  events before that save. If those events matter, our release notes say so
  and how to rebuild.
- The monitor does not start on a Sui node that has pruned its start
  checkpoint, because the pool would then be incomplete.
- The monitor must be the bucket's only writer. A snapshot of another
  deployment or one that does not parse stops the monitor. Check the config,
  or delete `snapshot.json` to start again from genesis.
- The snapshot is durable state, not a cache. Without it, the next start is a
  first run from genesis, which can't judge past version reads, so it loses
  what they showed, each `VersionChangeUnexplained` included.
- A snapshot from a monitor before unapproved deposits were tracked loads
  every held deposit as approved. That monitor did not record approvals.
  Deposits paid after the upgrade are exact. To make the old ones exact too,
  delete `snapshot.json` and start again from genesis.
- A snapshot from a monitor before upgrades were recorded lacks the upgrades
  and enables it had already read, so they raise no `UpgradeUnlisted`,
  `UpgradeWithoutProposal` or `VersionEnabled`. If any happened, our release
  notes say how to check them.

## Config

The config file holds the identity of one deployment. `audit.sample.yaml` is a
complete example.

- `deployment` gives the expected Bitcoin network, the guardian's S3 bucket and
  region, the retention environment, and the PCR allowlist. Every guardian
  session that writes a log must match it. Keep a replaced build in
  `prev_builds` until the guardian cursor, logged at each guardian poll, passes
  its last log. A first run from genesis needs every build.
- `sui.rpc_url`: archive endpoint for auditing Sui events from the Hashi
  package's publication.
- `sui.package_id` names the original Hashi package and defaults to
  `HASHI_MAINNET_PACKAGE_ID`. Set it for other deployments.
- `btc.rpc_url` names the Bitcoin node. `btc.http_headers` is optional, for
  hosted providers.
- `btc.reference_api_url`: Esplora API of an independent Bitcoin source on the
  same network, such as `https://mempool.space/api`. See
  [Autopause](#autopause) for how the deposit checks use it.
- `alert_mode` is optional. It picks the findings that alert: `strict`, the
  default, or `essential`. See [Findings](#findings).
- `pool_check_interval_secs` is optional: the seconds after a successful
  pool check before the next is due, from 3600 to 86400, the default. A check
  holds up the deposit checks, which must judge each approval well before its
  mint, 10 minutes after the approval by default, so time one on a pool sized
  for growth before going below a day. Standing findings then repeat sooner;
  see [Alerting](#alerting).
- `acknowledgement_file` is optional. See
  [Acknowledging a finding](#acknowledging-a-finding).
- Any string value may be `env:NAME`. The monitor replaces it with the
  environment variable `NAME` at startup.
- An unknown key is an error.

The timing bounds of the flows are protocol constants in `src/timing.rs`, not
configuration.

The monitor reads Hashi's Bitcoin confirmation threshold and deposit time
delay at startup and before each Bitcoin tick. A lowering applies at once,
but on mainnet the monitor never judges below 6 confirmations and does not
start below 6. A raise applies only at a restart. Restart after one, but no
sooner than k blocks after raising the threshold by k, or the new delay
after raising the delay: an earlier restart can report recent approvals as
unbacked, which autopauses where armed.

## Pausing the bridge

Configure `pause` to allow the monitor to pause the bridge.

- `pause.transaction_rpc_url`: fullnode endpoint for reading governance state
  and the pause keys' balances, and for submitting pause transactions.
- `pause.object_id`: Hashi object used for pause transactions.
  Defaults to `HASHI_MAINNET_OBJECT_ID`; set it for other deployments.
- `pause.operators`: the validators the monitor votes for, each with
  `validator_address` and `key_path`, its operator key file. The monitor
  votes for that validator directly, so another validator that delegates to
  the same key cannot block it. Each operator votes once; one that fails is
  skipped.
- `pause.autopause`: set to `true` to enable autopause. Defaults to `false`.

`hashi_monitor::pause::initiate_pause` proposes, approves, and executes a pause,
then confirms the on-chain paused flag. The creator executes it, or if it
can't, the first other operator that can. An already-paused bridge is a no-op.
Calling it without `pause` configured returns a configuration error.

### Pause key balances

Each pause step bids 100,000 MIST per gas unit with a 0.5 SUI budget, and pays
only from its key's address balance. Keep 0.5 SUI there for each step a key may
pay for: 1 SUI for a key one configured validator uses, and 0.5 SUI more for
each other configured validator that shares it. The monitor checks every 5
minutes from startup and reports a key below that, or one it can't read, as
`PauseKeyUnusable`.

Coins count only once they are in the address balance. A node moves its key's
coins there every 10 minutes, so keep a margin for its own calls. For any other
key, deposit with `0x2::coin::send_funds`.

### Autopause

With autopause enabled, the monitor pauses the bridge on a security violation:
`DepositUnbacked` with `Spent` or `Unverified`, `DepositMismatch` with
`PaymentDiffers`, `WithdrawalUnapproved`, or `UtxoUnexpectedSpend`. See
`MonitorFinding::autopauses`.

Whoever controls the peers of the monitor's node can withhold blocks from it,
so an honest deposit looks missing there. So the monitor looks each approved
deposit up once on both its node and `btc.reference_api_url`, until one shows
an output that pays the approval. Until 2 minutes before the mint, either
showing it spent is `Spent`. A later spend does not count: the 2 minutes cover
lookup time and clock skew, and after the mint a withdrawal may spend it. So
once the node shows the payment and the mint is 2 minutes away or less, the
monitor skips `btc.reference_api_url`. Neither showing the payment within 3
minutes after the monitor first checks the approval is `Unverified`.
One stalled source can then neither pause the bridge nor hide a fake deposit.
`NotFound`, from the node alone, does not autopause.

- The pause starts as soon as the finding is reported, and only one runs at
  a time. It is tried once. On failure, pause the bridge by hand.
- Findings replayed at startup autopause too. A pause of an already paused
  bridge does nothing.

Some findings repeat until their cause is fixed. Before unpausing the bridge,
fix the cause, acknowledge the finding if its kind can be acknowledged, or turn
autopause off. Otherwise the monitor pauses it again.

## Alerting

The monitor decides what is wrong. An alerting system needs only these rules:

1. `time() - hashi_monitor_last_finding_timestamp_seconds < 3600`: a finding
   in the last hour. Each `kind` fires on its own. The details are in the
   `monitor finding` ERROR lines. With `alert_mode: essential`, only the
   essential findings set this metric.
2. `up < 1`: the monitor cannot be scraped.
3. `absent(up)`: no monitor runs.
4. `time() - hashi_monitor_autopause_last_timestamp_seconds < 3600`: an
   autopause succeeded or failed in the last hour. Each `result` fires on its
   own.

Each pool check repeats its standing findings, and a failing autopause with
them. With an hourly pool check, use 7200 in rules 1 and 4, or those alerts
resolve and fire again at each check.

A restart clears the finding metric. The restart reads the events after the
last save again, so their findings come again.

## Metrics

- `hashi_monitor_last_finding_timestamp_seconds{kind}`: the time of the last
  finding of each kind that alerts. See `alert_mode`.
- `hashi_monitor_checked_through_timestamp_seconds{source}`: how far each
  source is checked, for `sui`, `guardian`, `btc`, `utxo`, and `snapshot`.
- `hashi_monitor_pool_utxo_count` and
  `hashi_monitor_oldest_utxo_timestamp_seconds`: the UTXOs in Move's pool,
  and the earliest block time among them. With no such UTXO, both are 0.
- `hashi_monitor_pool_value_sats`: the total amount of the UTXOs in Move's
  pool.
  - A deposit counts when the monitor has seen both its Bitcoin confirmation
    and its Sui `DepositApproved`.
  - A change output counts from the Bitcoin confirmation of its withdrawal.
  - A UTXO stops counting at the Bitcoin confirmation of the withdrawal that
    spends it.
  - A deposit with no approval does not count.
- `hashi_monitor_hbtc_supply_sats`: the hBTC supply.
- `hashi_monitor_open_flows{kind}`: the open `withdrawal` and `deposit` flows,
  set at each maintenance tick and after the initial catch-up.
- `hashi_monitor_autopause_last_timestamp_seconds{result}`: the time of the
  last autopause that `succeeded` or `failed`.
- `hashi_monitor_confirmation_threshold{view}` and
  `hashi_monitor_deposit_delay_seconds{view}`: the values the monitor judges
  at (`applied`) and last read from Sui (`onchain`). They differ after a
  raise until a restart, and while Hashi's threshold is 0, or below 6 on
  mainnet.

The hBTC supply less the pool value is zero or below in an honest bridge:

```promql
hashi_monitor_hbtc_supply_sats - hashi_monitor_pool_value_sats
```

The age of the oldest UTXO in Move's pool, in days:

```promql
((time() - hashi_monitor_oldest_utxo_timestamp_seconds) / 86400)
and (hashi_monitor_pool_utxo_count > 0)
```
