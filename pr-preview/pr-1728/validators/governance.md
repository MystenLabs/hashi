# Governance Participation

*[Documentation index](/hashi/design/llms.txt) · [Full index](/hashi/design/llms-full.txt)*

> How Hashi committee members create, vote on, and execute governance proposals, the proposal types and thresholds, and the configurable protocol parameters.

Hashi committee members govern the protocol through onchain proposals. Any committee member can create a proposal, members vote with stake weight, and anyone can execute the proposal once it reaches quorum. Most proposal types need 2/3 of committee weight. By default, an emergency pause needs 5% to pause and 2/3 to unpause. Package upgrades also follow the rules in [Move Package Upgrades](../move-upgrades.mdx).

## How do Hashi proposals work? {#how-proposals-work}

- Any committee member can create a proposal, and creating one also casts your vote. Quorum is stake-weighted: most proposals require **2/3 of committee weight**, while an emergency pause uses a lower threshold (5% by default) so the committee can halt the protocol quickly (resuming again requires 2/3 by default). See the threshold column in [Proposal types](#proposal-types).
- You can add or remove votes before execution. Once the proposal reaches quorum, anyone can execute it; the sender only pays gas.
- A proposal stays open for 7 days. After that, nobody can vote on it or execute it: the CLI refuses before signing, and the chain aborts with `EProposalExpired`. Until someone deletes it, `hashi proposal view <id>` shows it as `Expired on <date> (no longer votable; awaiting deletion)`. After deletion, the view shows `Not found`. The leader node deletes expired proposals as part of its garbage collection, and anyone can also delete one with the permissionless `delete_expired` function. Executed proposals are never deleted.
- The `--execute` flag on `vote` auto-executes if your vote reaches quorum (except for Upgrade proposals).
- Proposals carry optional `-m key=value` metadata for human context.

> A committee [member](keys.mdx#operator-key-day-to-day-signing) authorizes governance actions: the signer must be the committee member's validator key **or** its delegated operator key, and the system records the vote under the validator for stake-weight purposes. So your operator key can vote on the validator's behalf.

## Proposal types

Config parameters live in 2 stores: **instant config**, where a change applies as soon as the proposal executes, and **epoch config**, where a change lands in the next committee.

Config values are type-prefixed: write the type, a colon, and the value, as in `u64:50000`.

| Type | Threshold | Purpose | Parameters |
|------|-----------|---------|-----------|
| **UpdateConfig** | 2/3 | Change an existing instant config parameter (applies on execute) | `key` and type-prefixed `value` |
| **UpdateEpochConfig** | 2/3 | Change an existing epoch config parameter (lands in the next committee) | `key` and type-prefixed `value` |
| **AddConfig** | 2/3 | Add a new config key to either store (insert-only) | `key`, type-prefixed `value`, `--epoch` for the epoch store |
| **UpdateMpcConfig** | 2/3 | Change the MPC faulty bound and delta through an `UpdateEpochConfig` proposal (a shortcut, not a separate proposal type) | `--max-faulty-bps`, `--weight-reduction-allowed-delta` |
| **Upgrade** | 2/3 | Publish a new package version with an explicit version-retirement policy | `--package-path` or `--digest`; required boolean `--exclusive` value; `--digest` with `--exclusive true` additionally requires `--allow-unverified-exclusive` |
| **EnableVersion** | 2/3 | Re-enable a disabled package version | `version` number |
| **DisableVersion** | 2/3 | Disable a package version | `version` number (a version cannot disable itself; execute through an older enabled version) |
| **IgnoreMember** | 2/3 | Leave a registered member out of the next committee formed, or re-admit it | `--validator`, `--unignore` to re-admit |
| **EmergencyPause** | 5% to pause, 2/3 to unpause | Quickly pause or resume the protocol in an emergency | n/a |

> EmergencyPause uses a deliberately low threshold so a small fraction of committee weight can halt the protocol fast; resuming requires the normal 2/3. Both are defaults, stored in the `governance_emergency_pause_threshold_bps` and `governance_emergency_unpause_threshold_bps` config keys (`hashi config on-chain` shows the live values). Create it with `hashi proposal create emergency-pause` (add `--unpause` to propose resuming).

> A committee change that completes during a pause leaves the guardian on the previous committee until shortly after the unpause: only the leader updates the guardian, and no node leads while Hashi is paused.

> The guardian endpoints have no proposal type of their own: they are the `guardian_node_url` and `guardian_url` keys (both `string`), changed with an UpdateConfig proposal (2/3 threshold). A running node keeps the endpoint it already resolved, so restart each node after a `guardian_node_url` change. Launch pins the guardian's BTC public key, and no proposal can change it.

**Configurable protocol parameters.** The deposit and withdrawal flows read these settings directly: the confirmation threshold gates the [deposit approve step](../deposit.mdx#approve) (and a withdrawal's confirmation), the time delay gates the [deposit confirm step](../deposit.mdx#confirm), and the cancellation cooldown gates a user's ability to cancel a [withdrawal request](../withdraw.mdx#request). `hashi launch` can override the threshold and delay defaults:

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `bitcoin_deposit_minimum` | u64 | 30,000 sats | Minimum deposit amount (floor: 546 sats) |
| `bitcoin_withdrawal_minimum` | u64 | 30,000 sats | Minimum withdrawal amount (floor: 547 sats) |
| `bitcoin_confirmation_threshold` | u64 | 6 blocks | Confirmations nodes require before approving a deposit or confirming a withdrawal |
| `bitcoin_deposit_time_delay_ms` | u64 | **600,000 ms (10 min)** | Delay between deposit approval and confirmation (fraud window) |
| `withdrawal_cancellation_cooldown_ms` | u64 | 3,600,000 ms (1 hr) | Cooldown before a user can cancel a withdrawal |
| `paused` | bool | false | Pause deposit and withdrawal processing and signing; see [Configuration](../config.mdx#paused) |

> The CLI `update-config --help` lists a subset of keys (`bitcoin_deposit_minimum`, `bitcoin_withdrawal_minimum`, `bitcoin_confirmation_threshold`, `withdrawal_cancellation_cooldown_ms`, `paused`, `reconfig_hold`, `guardian_url`, `guardian_node_url`); `bitcoin_deposit_time_delay_ms` is still settable.

## How to create, vote on, and execute a proposal {#lifecycle-example-updateconfig}

Executed proposals stay on chain for inspection. The CLI refuses to vote on, remove a vote from, or execute one before signing anything, with a message that names the proposal and its type; `hashi proposal view <id>` shows `Status: Executed`, `Active (expires <date>)`, or `Expired` for a proposal past its seven-day window.

```bash
# 1. Create the proposal
hashi proposal create update-config bitcoin_deposit_minimum u64:50000 \
  -m reason="Increase minimum to reduce small-value UTXO accumulation"
# note the proposal ID: 0x<proposal-id>

# 2. Share the proposal ID with other committee members

# 3. Other members vote (creating it cast yours; --execute auto-executes if quorum is reached)
hashi proposal vote 0x<proposal-id> --execute

# 4. Check status
hashi proposal view 0x<proposal-id>

# 5. Execute manually if needed
hashi proposal execute 0x<proposal-id>

# 6. Verify
hashi config on-chain
```

## How to propose a package upgrade {#package-upgrade-flow}

You must first classify every package upgrade as exclusive or non-exclusive.
See [Move Package Upgrades](../move-upgrades.mdx) for the safety criteria, binary
rollout contract, and the special Testnet v1-to-v2 sequence.

```bash
# Build and propose (CLI verifies PACKAGE_VERSION is incremented)
hashi proposal create upgrade --exclusive true --package-path /path/to/packages/hashi

# Vote (--execute is NOT supported for Upgrade proposals)
hashi proposal vote 0x<proposal-id>

# After quorum: one programmable transaction executes the proposal, publishes
# the package, and finalizes the upgrade. Build from the same commit, with the
# same `sui`, that produced the proposal's digest. The generic
# `proposal execute` command rejects upgrade types.
hashi proposal execute-upgrade 0x<proposal-id> --package-path /path/to/packages/hashi
```
