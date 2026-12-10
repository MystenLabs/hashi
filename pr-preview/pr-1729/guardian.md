# Guardian

*[Documentation index](/hashi/design/llms.txt) · [Full index](/hashi/design/llms-full.txt)*

> The withdrawal Guardian is a second signatory on managed Bitcoin deposits, providing defense in depth against committee compromise.

To protect against vulnerabilities and against malicious past committees,
Hashi uses a withdrawal guardian: a second signatory on the managed Bitcoin
deposits. Spending a deposit requires a 2-of-2 multisig where the guardian is one
party and the Hashi MPC committee is the other. A recovery script also lets the
MPC committee alone spend a UTXO 60 days after it confirms (see
[Bitcoin Address Scheme](address-scheme.mdx)).

## Components

The guardian integration has five distinct flows:

- **Ceremony mode** is the key-generation control-plane flow. The operator
  initializes a ceremony guardian, supplies the key provisioner (KP) roster,
  and receives the guardian BTC public key plus encrypted KP shares.
- **Withdraw-mode provisioning** arms a standby withdrawal guardian while the
  current active guardian is still alive. The operator installs a stable
  `InitConfig`; each KP independently recomputes `config_hash` from its locally
  configured limiter config and deployment config (S3 bucket and region,
  retention environment, network, and PCR allowlist), requires it to match the
  enclave's, and submits threshold encrypted shares through the public relay.
  Because the hash covers both the limiter config and the deployment config, a
  KP releases its share only to an enclave running the configuration that KP
  expects.
- **Activation** is the operator-triggered takeover step. The standby enclave
  confirms a quiet window, derives live state from S3, checks the operator's
  expected state hash, records activation, and only then serves withdrawals.
- **Normal operation** is a data-plane flow. MPC nodes call the guardian proxy's
  node endpoint for guardian info, withdrawal signatures, and committee handoff
  updates.
- **KP rotation** re-deals the guardian key to a new KP set on a fresh ceremony
  guardian (`RotateKpSet`, then every new KP confirms), or replaces one KP's
  certificate (`ProvisionerRotateCert`).

The main components are:

- **MPC nodes**: the Hashi validator committee. Nodes collect committee
  certificates, run the MPC signer, and call the guardian for the second
  Bitcoin signature.
- **Guardian proxy**: the guardian's gRPC endpoints. The public one
  (`guardian_url`) serves `/info`, `GetGuardianInfo`, the attested info
  queries, and the key-provisioner RPCs (the share relay, `ConfirmCeremony`,
  and `ProvisionerRotateCert`); it never serves operator RPCs, which reach the
  enclave directly. Nodes call a separate one (`guardian_node_url`), which serves only
  `GetGuardianInfo` and node RPCs: the proxy terminates TLS itself and forwards
  node RPCs only for current or pending committee members, who present their
  registered TLS key as a client certificate. It forwards a committee handoff
  only once the chain stores it, which happens when its reconfiguration
  completes, so no node can move the guardian to a committee whose
  reconfiguration is later aborted. Both checks trust the proxy's Sui fullnode
  for chain state, and assume nodes cannot reach the enclave directly.
- **Guardian enclave**: the private signer and policy engine. A standby
  guardian stores static config and the reconstructed BTC key; an active
  guardian additionally verifies committee certificates, enforces the limiter,
  and signs Bitcoin inputs. A standby does not serve withdrawals: the operator arms it
  while the current active guardian is still alive and takes over from it only
  after operator-triggered activation. Every session signs the records it
  writes to S3.
- **Key provisioners (KPs)**: independent holders of guardian key shares. Each
  share has one configured YubiKey-backed OpenPGP certificate and one encrypted
  ciphertext.
- **Operator**: the off-enclave actor that drives guardian ceremony and
  withdraw-mode provisioning and activation.
- **S3**: signed log storage under Object Lock for init (attestation and
  session lifecycle), heartbeat, ceremony proposal, ceremony, KP-share,
  genesis, withdrawal, and committee-update records. Heartbeats, ceremony
  proposals, and KP shares get only a short lock. Activation records are
  session lifecycle records in the activating session's init log.
- **Onchain Hashi state**: the source of committee, config, withdrawal, and MPC
  key state used by nodes and initialization tooling.

## RPC summary

The guardian proxy serves gRPC endpoints, plus the public HTTP `/info` view.
Operator RPCs reach the enclave directly. The following table maps each guardian
RPC to its caller, the endpoint that serves it, and the inputs that the flows
show:

| **RPC** | **Caller** | **Served by** | **Inputs shown in the flows** |
|---|---|---|---|
| `OperatorInit` | Operator | Guardian enclave, directly | Ceremony mode: deployment config and S3 credentials. Withdraw mode: S3 credentials, `InitConfig`, and optional `GenesisState` |
| `SetupNewKey` | Operator | Guardian enclave, directly | KP attested bundles, n, and t |
| `OperatorActivate` | Operator | Guardian enclave, directly | `expected_state_hash` |
| `ConfirmCeremony` | KPs | Public proxy (`guardian_url`) | Proposed ceremony digest |
| `GetGuardianInfo` | MPC nodes and public clients | Public proxy (`guardian_url`) and node proxy (`guardian_node_url`) | None shown |
| `GetAttestedGuardianInfo` | KPs and operators | Public proxy (`guardian_url`) | None shown |
| `GetProvisioningTargetInfo` | KPs | Public proxy (`guardian_url`), forwarded to the provisioning guardian | None shown |
| `SingleProvisionerInit` | KPs | Public proxy (`guardian_url`) share relay | Signed submission |
| `ProvisionerInit` | Guardian proxy | Standby guardian enclave | T signed submissions |
| `RotateKpSet` | Operator | Ceremony guardian enclave, directly | Threshold-many signed current-KP submissions |
| `ProvisionerRotateCert` | KPs | Public proxy (`guardian_url`) | Not shown |
| `StandardWithdrawal` | MPC nodes | Node proxy (`guardian_node_url`) | `cert`, `wid`, `utxos`, `seq`, and `timestamp` |
| `UpdateCommitteeChain` | MPC nodes | Node proxy (`guardian_node_url`) | Signed handoffs |

## Ceremony mode flow

Before the ceremony, each KP provides its public OpenPGP certificate, fingerprint
text file, and three matching PEM sidecars. See the
[KP provisioning guide](https://github.com/MystenLabs/hashi/blob/main/key-provisioner/provision.md#setting-up-your-yubikey)
for device requirements, output filenames, and attestation policy.

Configuration still contains only `.asc` paths. All matching sidecars must be
colocated on every certificate-loading host, including for signers and replacement
certificates. The CLI verifies and sends bundles; the guardian independently
rejects missing or invalid proofs on every certificate-bearing RPC.
The sole usable signing key must be the SIG-attested primary key, so the KP's
primary-key fingerprint identifies its attested signing key. The guardian rejects certificates with
a separate signing subkey under an unattested primary.
Signature verification pins that signing key; encryption and recipient checks
pin the attested DEC key. Each share ciphertext must contain exactly one
OpenPGP recipient matching that DEC key.
YubiKey provenance checks are separate from the guardian's Nitro attestation
in its S3 init log.

```mermaid
sequenceDiagram
    autonumber

    participant Operator
    participant S3
    participant Guardian as Guardian enclave
    participant KPs as Key provisioners

    Operator->>Guardian: OperatorInit(deployment config, S3 credentials)
    Guardian->>S3: log(init attestation + GuardianInfo)
    Operator->>Guardian: SetupNewKey(KP attested bundles, n, t)
    Guardian->>Guardian: Verify all YubiKey proofs, bind SIG/DEC keys, and assign share ids in fingerprint order
    Guardian->>S3: log(kp-shares/proposed/{session})
    Guardian-->>Operator: encrypted KP share state + guardian BTC pubkey

    KPs->>S3: Read init and the session's proposed ceremony
    S3-->>KPs: One PGP-encrypted share targeting this KP's attested DEC key
    KPs->>KPs: Decrypt share and verify Nitro attestation, recipients, commitment
    KPs->>Guardian: Confirm proposed ceremony digest
    Guardian->>S3: Once all n KPs confirm, publish kp-shares state, then ceremony commit
```

## Guardian info queries

`GetGuardianInfo` returns the guardian's self-reported state, with no
signature or attestation. The proxy caches these responses for 30 seconds and
drops the cache after each signed withdrawal; the public HTTP `/info` view
keeps its own cache (`INFO_CACHE_TTL_MS`, 30 seconds by default).

KPs and operators use `GetAttestedGuardianInfo` to receive signed guardian state
alongside a fresh Nitro attestation. Attested responses are never cached.
`GetProvisioningTargetInfo` forwards to that RPC on the provisioning guardian
(the standby when configured, otherwise the active guardian), also without caching.

The distinct RPC paths allow deployments to restrict attestation queries while
leaving ordinary info public. The proxy does not itself add authentication for
these queries: an access policy must cover both `GetAttestedGuardianInfo` and
`GetProvisioningTargetInfo`.

Clients that previously set `include_attestation` on `GetGuardianInfo` must switch
to `GetAttestedGuardianInfo`. Ordinary info no longer returns an attestation or a signature. Upgrade the guardian and proxy before
switching KP and operator clients to the new RPC.

## Withdraw-mode provisioning flow

```mermaid
sequenceDiagram
    autonumber

    participant Operator
    participant S3
    participant Guardian as Standby guardian enclave
    participant Proxy as Guardian proxy
    participant KPs as Key provisioners

    Note over Operator,Guardian: Operator initialization
    Operator->>Operator: Gather limiter config plus deployment config (bucket, region, retention environment, network, PCR allowlist)
    Operator->>Operator: Build InitConfig
    Operator->>Operator: Require S3 state to match --do-genesis intent
    Operator->>Operator: With flag, build GenesisState from committee plus Hashi object id plus master G
    Operator->>Guardian: OperatorInit(S3 credentials, InitConfig, optional GenesisState)
    Guardian->>S3: Read latest ceremony and KP-share state, plus genesis record on later deploys
    Guardian->>Guardian: Snapshot CeremonyState for this arming
    Guardian->>S3: log(init GuardianInfo(config_hash, optional genesis_state_hash, sharing instance))
    Guardian->>S3: start heartbeat stream from OI onward

    Note over KPs,Guardian: Threshold share provisioning
    KPs->>Proxy: GetProvisioningTargetInfo
    Proxy->>Guardian: GetAttestedGuardianInfo
    Proxy-->>KPs: config_hash plus optional genesis_state_hash plus session_id plus n/t plus attestation
    KPs->>KPs: Require S3 state to match --do-genesis intent
    KPs->>KPs: Verify PCRs and derive config hash plus optional genesis-state hash
    KPs->>S3: Read latest ceremony and kp-shares state
    KPs->>KPs: Decrypt own share and check its commitment
    KPs->>KPs: HPKE-encrypt the share to guardian session key (no AAD)
    KPs->>KPs: Sign(session_id, config_hash, optional genesis_state_hash, encrypted share)
    KPs->>Proxy: SingleProvisionerInit(signed submission)
    Proxy->>Proxy: Pre-verify KP signature and relay roster
    Proxy->>Guardian: Fetch live session, config/genesis hashes, and provisioning status
    Guardian-->>Proxy: session_id, config_hash, optional genesis_state_hash, n/t, provisioned flag
    alt fewer than threshold shares collected
        Proxy-->>KPs: signed submission accepted, waiting for threshold
    else threshold reached
        Proxy->>Guardian: ProvisionerInit(T signed submissions)
        Guardian->>Guardian: Verify signatures, session/config/genesis pins, and KP assignments
        Guardian->>Guardian: Decrypt without AAD and verify commitments
        Guardian->>Guardian: Reconstruct BTC key and mark armed standby
        opt first deploy
            Guardian->>S3: log(genesis committee, Hashi object id, and master G)
        end
        Guardian->>S3: log(init fully-initialized)
        Proxy-->>KPs: standby armed
    end
```

On first deploy, the operator and every KP pass `--do-genesis`. This is purely an
explicit intent marker: callers fail if it disagrees with the observed S3
committee state. The operator pins the current onchain committee, configured
Hashi object id, and MPC master `G` as an optional `GenesisState` during
`OperatorInit`, and each KP independently derives its hash and includes it in
the normal signed PI submission. Once PI reaches threshold, the enclave writes
the committee, Hashi object id, and master `G` to `genesis/record.json`. Later
deploys use `None` and do not pass the flag; their enclave loads the Hashi
object id and master `G` from `genesis/record.json` instead.

## Standby activation flow

```mermaid
sequenceDiagram
    autonumber

    participant Operator
    participant S3
    participant Guardian as Guardian enclave

    Operator->>Guardian: Read pinned ceremony instance from GuardianInfo
    Operator->>S3: Download committee/genesis plus limiter post-state
    Operator->>Operator: Compute expected_state_hash
    Operator->>Guardian: OperatorActivate(expected_state_hash)

    Guardian->>S3: Confirm all other sessions heartbeat-quiet for QUIET_PERIOD
    Guardian->>S3: Read latest committee-update or genesis record
    Guardian->>S3: Recover limiter state from max-seq success or genesis
    Guardian->>Guardian: Derive ActivationState and state_hash
    Guardian->>Guardian: Refuse if derived hash differs from operator pin
    Guardian->>S3: log(init operator-activation record)
    Guardian->>Guardian: Install derived state and mark active
```

## Normal operation flow

```mermaid
sequenceDiagram
    autonumber

    participant Onchain as Onchain Hashi state
    participant MPC as MPC nodes
    participant Proxy as Guardian proxy
    participant Guardian as Active guardian enclave
    participant S3
    participant Bitcoin

    Note over MPC,Guardian: Guardian info
    MPC->>Guardian: GetGuardianInfo via proxy
    Guardian-->>MPC: GuardianInfo

    Note over Onchain,Guardian: Withdrawal signing
    MPC->>Onchain: Read pending withdrawal transaction
    MPC->>MPC: Produce MPC signatures for each Bitcoin input
    MPC->>Onchain: Store MPC signatures
    MPC->>Proxy: StandardWithdrawal(cert, wid, utxos, seq, timestamp)
    Proxy->>Proxy: Replay stored signatures for an already-signed wid (memory or S3 withdraw log)
    Proxy->>Guardian: Forward a wid with no withdraw record
    Guardian->>Guardian: Require active session then verify cert then consume limiter tokens then sign BTC inputs
    Guardian->>S3: log(withdraw success)
    Guardian-->>MPC: Guardian BTC signatures via proxy
    MPC->>Onchain: Finalize withdrawal with Guardian signatures
    MPC->>Bitcoin: Broadcast fully signed transaction

    Note over Onchain,Guardian: Committee handoff catch-up
    MPC->>Onchain: Read stored committee handoffs
    MPC->>MPC: Chain the stored handoffs from the guardian's epoch to the current one
    MPC->>Proxy: UpdateCommitteeChain(signed handoffs)
    Proxy->>Onchain: Check that each handoff is stored
    Proxy->>Guardian: Forward the stored handoffs
    Guardian->>S3: log(committee-update)
    Guardian-->>MPC: current_committee_epoch via proxy
```

## Sharing instance

The sharing instance is the secret-sharing instance that a ceremony produces: its commitments, the share count `n`, the threshold `t`, and its `sharing_seq`. The `sharing_seq` keys the completed record at `ceremony/{sharing_seq:020}.json`, and a rotation advances it to a greater value. A `session_id` is a different identifier: the first 16 hex characters of the enclave's ephemeral signing public key, which tags one enclave session. During provisioning, each KP reads the latest `ceremony/` log and requires its secret-sharing instance to match the one the enclave booted with.

## Genesis state on later deploys

On later deploys, operator provisioning runs without `--do-genesis`, and no party re-derives genesis state from the chain. The enclave reads and verifies the signed record at `genesis/record.json`, rejects the arming when that record is missing, and takes the immutable Hashi object ID and MPC master `G` from it. The enclave also rejects a supplied `GenesisState` once a `committee-update/` or `genesis` record exists. Trust in the record comes from the KP threshold that authorized its write on first deploy, not from a fresh onchain check.

## KP rotation steps

To rotate the KP set with `RotateKpSet`, using the `hashi-guardian-init` CLI:

1. The operator brings up a fresh ceremony-mode guardian against the same S3
   bucket and runs `operator rotate-kp-set init`. The command calls
   `OperatorInit`, pins the session, verifies the latest `ceremony/` and
   `kp-shares/` logs, and prints the proposal.
2. At least `t` current KPs each run `key-provisioner rotate-kp-set` and send
   the operator the submission file it writes.
3. The operator runs `operator rotate-kp-set submit` with those files, which
   relays them in one `RotateKpSet` call. The enclave reconstructs the BTC key
   and re-splits it for the new set. Keep the ceremony guardian running until
   every new KP confirms. If the wait stops early,
   `operator rotate-kp-set wait` resumes it.
4. Each new KP runs `key-provisioner ceremony`, which verifies its share from
   `kp-shares/proposed/` and confirms it.
5. After every new KP confirms, the guardian publishes the finalized
   `kp-shares/` and `ceremony/` records for the new `sharing_seq`. Until then,
   the previous KP set remains authoritative.
6. The operator provisions a replacement withdraw-mode guardian without
   `--do-genesis`, and the new KPs run `key-provisioner provision` for it. The
   operator switches traffic to it, stops the old guardian, and runs
   `operator activate`.

For `ProvisionerRotateCert`, the enclave decrypts the current share, verifies it, re-encrypts it to the new certificate, and logs the share state at the next `cert_seq`.
