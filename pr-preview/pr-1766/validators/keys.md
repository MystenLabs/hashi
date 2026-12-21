# Keys and Security

*[Documentation index](/hashi/design/llms.txt) · [Full index](/hashi/design/llms-full.txt)*

> The keys a Hashi node uses, which ones you generate, why the validator account key must sign registration, and how to delegate to and revoke an operator key.

## Keys overview

| Key | Algorithm | Provisioning | Purpose |
|-----|-----------|-------------|---------|
| **Sui validator account key** | Any Sui scheme (Ed25519, multisig, secp256k1, zkLogin) | Existing (Sui validator) | Authorizes initial Hashi **registration**. See [Registration must be signed by the account key](#registration-must-be-signed-by-the-account-key). |
| **TLS private key** | Ed25519 | Generate fresh (dedicated) | Peer-to-peer authentication through a self-signed cert. The node registers the public key onchain. |
| **Operator private key** | Ed25519, secp256k1, or secp256r1 | Generate fresh | Signs the node's day-to-day Sui transactions (cert submission, metadata) and, through the CLI, governance votes. See [Operator key (day-to-day signing)](#operator-key-day-to-day-signing). |
| **BLS12-381 key** | BLS12-381 | Auto-generated at startup | MPC protocol participation. Stored in local DB. |
| **Encryption key** | ECIES | Auto-generated at startup | Encrypts MPC share exchange between validators. Stored in local DB. |
| **Backup key** | OpenPGP (Sequoia) | Operator-generated (file or YubiKey) | Encrypts automatic epoch backups. Required. |

You do not generate or manage the BLS12-381 and ECIES keys: the node creates them at startup, stores them in its local database, and writes their public keys onchain when it starts ([Step 3: start the server](genesis.mdx#step-3-start-the-server)). Because they live in the database, the database is the part of a backup you cannot recreate ([What a backup holds](backup-restore.mdx#what-a-backup-holds)).

## TLS key (dedicated)

Generate a fresh Ed25519 TLS key dedicated to your Hashi node, separate from your Sui validator's TLS key, for clean separation of concerns. This key authenticates your Hashi node to other committee members, and the node registers the corresponding public key onchain during registration. Set `tls-private-key` to a PKCS#8 PEM/DER file path or an inline PEM string:

```bash
openssl genpkey -algorithm ed25519 -out tls-private-key.pem
```

```toml
tls-private-key = "/path/to/tls-private-key.pem"
```

Make sure the file is readable by the user running `hashi` (for example, `chmod 600` owned by that user). `hashi register` needs it to include your TLS public key in the registration transaction.

> A planned enhancement is for the node to generate its TLS key on startup, removing this manual step.

## Registration must be signed by the account key

Your **Sui validator account key must sign and broadcast the initial registration transaction.** Onchain, `validator::register` sets the member's `validator_address = ctx.sender()` and asserts the sender is in the Sui active validator set, so no operator key can substitute for this first transaction. Registration places no constraint on the account's key scheme (Ed25519, multisig, secp256k1, or zkLogin all work); it requires only that the sender is an active Sui validator.

Because that key is typically in cold storage or a hardware wallet, use the **offline signing flow**: `hashi register --serialize-unsigned-transaction` (`--print-only` is a deprecated alias) builds the unsigned transaction and prints it as base64 **without the validator account key or the operator key**. It does read `tls-private-key`, to sign the TLS key's proof of possession. Sign it externally with the account key and broadcast. (`hashi register --dry-run` builds and simulates the same transaction without executing it, reporting the gas estimate.) Both forms resolve the network's highest enabled package version onchain before building, so the transaction targets the live package even after an upgrade; a build against a retired package fails in simulation instead of being emitted.

```bash
# Emit the unsigned registration tx (no account or operator key required)
hashi register --config /path/to/validator.toml \
  --operator-address 0x<operator-address> \
  --serialize-unsigned-transaction

# Sign the printed base64 with the validator account key, then broadcast.
# If the account key lives in your local sui keystore:
sui keytool sign --address 0x<validator-address> --data <TX_BYTES_BASE64>
sui client execute-signed-tx --tx-bytes <TX_BYTES_BASE64> --signatures <SIGNATURE_BASE64>
```

For hardware wallets or multisig accounts, produce the signature with your own signing tooling instead of `sui keytool sign`; the broadcast step is the same.

**Handling the long base64 transaction.** The printed transaction is long enough to be awkward to paste directly on a command line. `hashi register --serialize-unsigned-transaction` writes the base64 to **stdout** and sends all other output to stderr, so you can redirect or capture it cleanly. Save it to a file, then expand it from a shell variable rather than pasting it:

```bash
# Capture the unsigned tx (stdout only; notes go to stderr)
hashi register --config /path/to/validator.toml \
  --operator-address 0x<operator-address> \
  --serialize-unsigned-transaction > unsigned-tx.b64

TX_BYTES=$(cat unsigned-tx.b64)
sui keytool sign --address 0x<validator-address> --data "$TX_BYTES"

SIG=<SIGNATURE_BASE64>
sui client execute-signed-tx --tx-bytes "$TX_BYTES" --signatures "$SIG"
```

> This is a shell-quoting pattern, not a Hashi feature: `hashi` has no flag that writes the transaction to a file, and whether `sui keytool sign` accepts the transaction from a file or stdin instead of `--data` is a property of the Sui CLI that these pages do not verify. Use `--data "$TX_BYTES"` as shown. If your shell rejects the argument as too long, the limit is your operating system's argument-length limit (`getconf ARG_MAX`), not a Hashi or Sui constraint.

`--operator-address` is the Sui address of the **fresh operator key** you generate in [Operator key (day-to-day signing)](#operator-key-day-to-day-signing). It is **not** your validator address. Passing it here delegates day-to-day signing in the same transaction, so the validator account key can go straight back to cold storage.

> Do **not** rely on the plain `hashi register` (execute) path for the first registration unless your configured `operator-private-key` is the validator account key. The builder forces the sender to the validator address while the execute path signs with the operator key, producing a signer and sender mismatch.

## Operator key (day-to-day signing)

Generate a fresh key pair for the operator and fund its address with SUI for gas. The running node (`hashi server`) signs **all** its day-to-day Sui transactions with this `operator-private-key`: MPC certificate submission, leader work, and metadata updates. Governance votes go through the CLI, which can sign with the same key (see [How proposals work](governance.mdx#how-proposals-work)).

> **Fund the operator address with at least 2 SUI.** The node pays its transactions from the account's address balance and moves its coins there itself: at startup when the address balance holds less than 1 SUI, every 10 minutes, and within about a minute of its endpoint trying to pay a transaction with coins. Releases up to 1.1 instead move 1 SUI there at startup and every 10 minutes if it holds less, then sweep in the rest. With exactly 1 SUI that first move cannot also pay its own gas: it fails with `InsufficientCoinBalance`, and the node logs `Failed to sweep SUI coin objects into address balance` every 10 minutes until you add SUI. `HashiLowGas` fires when the account holds less than 1 SUI.

Hashi accepts all three basic Sui key schemes (Ed25519, secp256k1, and secp256r1), in any of the formats standard tooling produces. The value can be a file path or the key itself inline:

| Format | Produced by |
| --- | --- |
| Bech32 `suiprivkey...` string | `sui keytool export` / `convert` |
| Base64 keystore entry | The `<address>.key` file from `sui keytool generate`, `sui.keystore` entries, `sui keytool convert` |
| PKCS#8 PEM | `openssl genpkey -algorithm ed25519` |
| PKCS#8 DER (file path only) | `openssl genpkey ... -outform DER` |

```bash
# Option A: sui keytool (writes <address>.key to the current directory)
sui keytool generate ed25519
chmod 600 0x<address>.key   # keytool leaves the file readable by other users

# Option B: openssl
openssl genpkey -algorithm ed25519 -out hashi-operator-key.pem
```

```toml
operator-private-key = "/path/to/hashi-operator-key.pem"
# or the file sui keytool wrote, as it is:
# operator-private-key = "/path/to/0x<address>.key"
# or inline, e.g.:
# operator-private-key = "suiprivkey1..."
```

The `<address>.key` file needs no conversion: point `operator-private-key` straight at it.

**Finding the operator address.** You need the key's Sui address to fund it and to pass as `--operator-address`. With `sui keytool generate` the command prints the address at generation (and is the name of the `.key` file it writes). For an existing openssl PEM, derive it from the public key (Ed25519 keys only; `0x00` is the Ed25519 scheme flag):

```bash
openssl pkey -in hashi-operator-key.pem -pubout -outform DER | tail -c 32 | \
  python3 -c "import sys,hashlib; print('0x' + hashlib.blake2b(b'\x00' + sys.stdin.buffer.read(), digest_size=32).hexdigest())"
```

This command does not apply to secp256k1 or secp256r1 PEM files, and these pages do not document address derivation for those schemes.

> A raw hex private key (the `hexWithoutFlag` output of `sui keytool convert`) is **not** accepted, because it does not carry the key-scheme flag. Convert it to one of the formats above with `sui keytool convert`.

**Delegating to the operator key.** You set delegation with `--operator-address`, normally during initial registration as shown in [Registration must be signed by the account key](#registration-must-be-signed-by-the-account-key), so one transaction registers **and** delegates. If you registered without it, run the same command again; it is idempotent and sends only the missing updates. With no operator delegated yet, the validator account key signs it:

```bash
hashi register --config /path/to/validator.toml \
  --operator-address 0x<operator-address> \
  --serialize-unsigned-transaction
# sign with the validator account key (cold/hardware) and broadcast
```

Onchain, `member_authorized(validator, sender)` authorizes every member action, where the sender must be the member's validator key **or** its registered operator address. So once delegated, the operator key performs cert submission, governance voting, and metadata updates on its own, and **the validator account key can return to cold storage**. You need it again only to recover from a lost or compromised operator key, or to register again after your registration is removed. To rotate a working operator key, a plain `hashi register --operator-address 0x<new-operator>` signs with the configured `operator-private-key`.

Metadata maintenance is automatic once delegated: at startup the node compares its config against the onchain member record and sends only what changed. To update your endpoint URL, TLS key, or other metadata, edit the config file and restart the node; you do not need to re-run `hashi register` by hand.

**Revoking an operator key.** Either key can change the operator address: onchain, `set_operator_address` accepts the validator or the current operator. A compromised operator key can therefore re-delegate or resign the member, but it cannot lock you out, because the validator key keeps full authority. To revoke it, pull the validator key from cold storage, run `hashi register --operator-address 0x<new-operator> --serialize-unsigned-transaction`, and sign offline with the validator key.

> **Break-glass / backup.** Because the validator key always retains full authority, it doubles as a recovery key. If the operator key is unavailable, the validator key can still authorize any member action onchain, such as voting or setting a new operator address. These pages do not document running the node with the validator key as its signing key.

## Backup key (OpenPGP)

Hashi creates encrypted backups of critical state (MPC key shares, DB, config) every epoch. Encryption needs only the **public** OpenPGP certificate, so the private key never has to be on the server during normal operation.

- **Option 1 (recommended): YubiKey.** Generate the key on the device; the private key never leaves it.
- **Option 2: local OpenPGP key.** Generate with `sq` or `gpg`.

Set the public certificate and a persistent, node-specific backup directory outside the database directory, writable only by the node's user:

```toml
backup-pgp-cert = "/path/to/hashi-backup-cert.asc"   # armored OpenPGP public cert, or inline armored text
backup-dir = "/var/lib/hashi/backups"
```

The [Hashi Node Backups](../node-backup.mdx) guide covers key generation, and [Restoring a node](backup-restore.mdx#restoring-a-node) covers restoring a node. Store the private key / YubiKey securely and separately from the backup files. Keep a copy of the public certificate file as well: backups do not include it, and a config that points at a missing certificate file does not load.

## Deprecated `--print-only` flag

`--print-only` still works in current releases. The CLI accepts it as an alias of `--serialize-unsigned-transaction`, so both flags set the same option and print the same unsigned transaction. Because the alias is deprecated, use `--serialize-unsigned-transaction` in new scripts and update existing scripts that pass `--print-only`.
