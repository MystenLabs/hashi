// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! CLI module for the Hashi bridge
//!
//! Provides governance, committee, and configuration management commands.

use anyhow::Context;
use clap::Args;
use clap::Subcommand;
use clap::ValueEnum;
use clap::builder::styling::AnsiColor;
use clap::builder::styling::Effects;
use clap::builder::styling::Styles;
use colored::Colorize;

pub mod client;
pub mod commands;
pub mod config;
pub mod types;
pub mod upgrade;

pub const STYLES: Styles = Styles::styled()
    .header(AnsiColor::Yellow.on_default().effects(Effects::BOLD))
    .usage(AnsiColor::Yellow.on_default().effects(Effects::BOLD))
    .literal(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .placeholder(AnsiColor::Cyan.on_default());

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    HumanTable,
    Json,
}

/// CLI-specific global options, flattened into each CLI subcommand.
#[derive(Args)]
/// Every flag here is `global`, so it parses in any position:
/// `hashi proposal vote <id> -y --dry-run` and `hashi -y proposal vote <id>`
/// both work.
pub struct CliGlobalOpts {
    /// Path to the CLI configuration file
    #[clap(global = true, long, short, env = "HASHI_CLI_CONFIG")]
    pub config: Option<std::path::PathBuf>,

    /// Sui RPC URL (overrides config file)
    #[clap(global = true, long, env = "SUI_RPC_URL")]
    pub sui_rpc_url: Option<String>,

    /// Hashi package ID (overrides config file)
    #[clap(global = true, long, env = "HASHI_PACKAGE_ID")]
    pub package_id: Option<String>,

    /// Hashi shared object ID (overrides config file)
    #[clap(global = true, long, env = "HASHI_OBJECT_ID")]
    pub hashi_object_id: Option<String>,

    /// Path to the keypair file for signing transactions
    #[clap(global = true, long, short = 'k', env = "HASHI_KEYPAIR")]
    pub keypair: Option<std::path::PathBuf>,

    /// Bitcoin RPC URL (overrides config file)
    #[clap(global = true, long, env = "BTC_RPC_URL")]
    pub btc_rpc_url: Option<String>,

    /// Bitcoin RPC username (overrides config file)
    #[clap(global = true, long, env = "BTC_RPC_USER")]
    pub btc_rpc_user: Option<String>,

    /// Bitcoin RPC password (overrides config file)
    #[clap(global = true, long, env = "BTC_RPC_PASSWORD")]
    pub btc_rpc_password: Option<String>,

    /// Bitcoin network: regtest, testnet4, or mainnet (overrides config file)
    #[clap(global = true, long, env = "BTC_NETWORK")]
    pub btc_network: Option<String>,

    /// Path to Bitcoin private key file in WIF format (overrides config file)
    #[clap(global = true, long, env = "BTC_PRIVATE_KEY")]
    pub btc_private_key: Option<std::path::PathBuf>,

    /// Enable verbose output
    #[clap(global = true, long, short)]
    pub verbose: bool,

    /// Skip all confirmation prompts
    #[clap(global = true, long, short = 'y')]
    pub yes: bool,

    /// Gas budget for transactions (in MIST). If not set, estimates via dry-run.
    #[clap(global = true, long, env = "HASHI_GAS_BUDGET")]
    pub gas_budget: Option<u64>,

    /// Simulate the transaction without executing (dry-run)
    #[clap(global = true, long)]
    pub dry_run: bool,

    /// Build the transaction and print it as base64 (BCS `TransactionData`)
    /// instead of signing/executing. The unsigned transaction is the only thing
    /// written to stdout, ready for `sui keytool sign` + `sui client
    /// execute-signed-tx` (e.g. multisig). No keypair required; pair with
    /// --sender to set the signing address.
    #[clap(global = true, long, conflicts_with = "dry_run")]
    pub serialize_unsigned_transaction: bool,

    /// Sender address to build the transaction for (e.g. a multisig address).
    /// Defaults to the configured keypair's address; required when serializing
    /// or dry-running without a keypair, where it is also the committee
    /// identity the governance commands act as.
    #[clap(global = true, long)]
    pub sender: Option<String>,

    /// Pin the gas coin (object id) used to pay for the transaction. Only the
    /// id is needed. Defaults to fullnode gas selection, or `gas_coin` from the
    /// config file.
    #[clap(global = true, long)]
    pub gas: Option<String>,

    /// Gas price override in MIST per unit. Defaults to the reference gas price.
    #[clap(global = true, long)]
    pub gas_price: Option<u64>,
}

#[derive(Subcommand)]
pub enum ProposalCommands {
    /// List proposals (active by default; ids are printed in full so they can
    /// be pasted into `vote` and `view`)
    List {
        /// Filter by proposal type (upgrade, update-deposit-fee, etc.)
        #[clap(long, short = 't')]
        r#type: Option<String>,

        /// Show detailed information
        #[clap(long, short)]
        detailed: bool,

        /// List the executed (archived) proposals instead of the active ones
        #[clap(long)]
        executed: bool,

        /// Add a vote tally column (one live read per proposal)
        #[clap(long)]
        votes: bool,

        /// Print the list as JSON instead of a table
        #[clap(long)]
        json: bool,
    },

    /// View details of a specific proposal
    View {
        /// The proposal object ID
        proposal_id: String,
    },

    /// Vote on a proposal
    Vote {
        /// The proposal object ID to vote on
        proposal_id: String,

        /// Also execute the proposal if this vote pushes it over quorum.
        /// Skipped silently (with an info message) when quorum isn't reached.
        /// Not supported for `Upgrade` proposals — use the dedicated upgrade
        /// flow instead.
        #[clap(long, short = 'e')]
        execute: bool,
    },

    /// Remove your vote from a proposal
    RemoveVote {
        /// The proposal object ID
        proposal_id: String,
    },

    /// Execute a proposal that has reached quorum
    Execute {
        /// The proposal object ID to execute
        proposal_id: String,
    },

    /// Execute an approved upgrade proposal: `<module>::execute`, publish the
    /// package, and `<module>::finalize_upgrade` in one transaction.
    ///
    /// Builds the package with `sui move build` first and verifies that its
    /// `PACKAGE_VERSION` constant is exactly +1 of the currently published
    /// version. Build from the same commit, with the same `sui`, that produced
    /// the proposal's digest: the chain rejects the publish otherwise. Works
    /// for upgrade proposals.
    ExecuteUpgrade {
        /// The proposal object ID to execute
        proposal_id: String,

        /// Path to the upgrade package source (the directory with `Move.toml`).
        #[clap(long, value_name = "PATH")]
        package_path: std::path::PathBuf,

        /// Path to the `sui` CLI binary.
        #[clap(long, env = "SUI_BINARY", default_value = "sui")]
        sui_binary: std::path::PathBuf,

        /// Optional path to a sui `client.yaml` for dependency resolution.
        #[clap(long)]
        sui_client_config: Option<std::path::PathBuf>,
    },

    /// Create a new proposal
    Create {
        #[clap(subcommand)]
        proposal: CreateProposalCommands,
    },
}

#[derive(Subcommand)]
pub enum CreateProposalCommands {
    /// Propose a package upgrade with an explicit version-retirement policy
    ///
    /// `--exclusive true` atomically disables every previous package version;
    /// `--exclusive false` deliberately leaves them callable.
    Upgrade {
        /// The digest of a pre-built package (hex encoded). Skips pre-flight
        /// checks — prefer `--package-path`.
        #[clap(long, conflicts_with = "package_path")]
        digest: Option<String>,

        /// Path to the upgrade package source. The CLI will run `sui move
        /// build` and verify the `PACKAGE_VERSION` constant before submitting.
        #[clap(long, value_name = "PATH")]
        package_path: Option<std::path::PathBuf>,

        /// Path to the `sui` CLI binary. Only used with `--package-path`.
        #[clap(long, env = "SUI_BINARY", default_value = "sui")]
        sui_binary: std::path::PathBuf,

        /// Optional path to a sui `client.yaml` for dependency resolution.
        /// Only used with `--package-path`.
        #[clap(long)]
        sui_client_config: Option<std::path::PathBuf>,

        /// Whether to atomically disable every previous package version when
        /// publishing. Required so every upgrade is explicitly classified.
        #[clap(long, action = clap::ArgAction::Set, required = true)]
        exclusive: bool,

        /// Allow `--digest` together with `--exclusive true`. A pre-built
        /// digest cannot be pre-flight checked, and an exclusive upgrade
        /// publishing a package whose `PACKAGE_VERSION` constant does not
        /// match the new on-chain version bricks the contract with no on-chain
        /// recovery, so skipping the check must be an explicit choice.
        #[clap(long, requires = "digest", conflicts_with = "package_path")]
        allow_unverified_exclusive: bool,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },

    /// Propose updating an existing instant config value (applies as soon as
    /// the proposal executes)
    ///
    /// Known config keys and their expected value types:
    ///   bitcoin_deposit_minimum (u64),
    ///   bitcoin_withdrawal_minimum (u64),
    ///   bitcoin_confirmation_threshold (u64),
    ///   withdrawal_cancellation_cooldown_ms (u64), paused (bool),
    ///   reconfig_hold (bool), guardian_url (string),
    ///   guardian_node_url (string)
    ///
    /// The MPC parameters live in the epoch config: see `update-epoch-config`
    /// and `update-mpc-config`.
    UpdateConfig {
        /// The config key to update
        key: String,

        /// The new value. Prefix with the type: `u64:123`, `bool:true`,
        /// `string:https://guardian.example`
        value: String,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },

    /// Propose updating an existing epoch config value (the MPC parameters
    /// and any epoch-scoped keys governance added)
    ///
    /// The change is copied onto the next committee formed after execution;
    /// the active committee keeps its pinned copy.
    UpdateEpochConfig {
        /// The epoch config key to update
        key: String,

        /// The new value. Prefix with the type: u64:123, bool:true
        value: String,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },

    /// Propose adding a NEW config key
    ///
    /// Insert-only: the proposal aborts if the key already exists in the
    /// target store, and the first value fixes the key's type for later
    /// updates. Use this to make a node-side setting governable without a
    /// package upgrade.
    AddConfig {
        /// The config key to add
        key: String,

        /// The initial value. Prefix with the type: u64:123, bool:true
        value: String,

        /// Add the key to the epoch config (copied onto each new committee)
        /// instead of the instant config.
        #[clap(long)]
        epoch: bool,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },

    /// Propose updating MPC parameters (`f`, `allowed_delta`) in one transaction.
    UpdateMpcConfig {
        #[clap(long)]
        max_faulty_bps: Option<u64>,

        #[clap(long)]
        weight_reduction_allowed_delta: Option<u64>,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },

    /// Propose enabling a package version
    EnableVersion {
        /// The version to enable
        version: u64,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },

    /// Propose disabling a package version
    DisableVersion {
        /// The version to disable
        version: u64,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },

    /// Propose pausing the protocol (or unpausing it with `--unpause`).
    ///
    /// Pausing uses a deliberately low quorum (default 5% of committee
    /// weight) so the committee can halt deposits/withdrawals fast in an
    /// emergency; unpausing requires the normal 2/3 supermajority.
    EmergencyPause {
        /// Propose unpausing instead of pausing.
        #[clap(long)]
        unpause: bool,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },

    /// Propose ignoring a registered member (or re-admitting with
    /// `--unignore`).
    ///
    /// An ignored member is treated as no longer part of the committee. The
    /// flag takes effect at the next committee FORMATION: the current
    /// committee is unchanged, and if a reconfiguration is already in
    /// flight the change lands one epoch later. The member stays registered,
    /// but once a committee forms without it, it cannot create or vote on
    /// proposals until it is re-admitted.
    IgnoreMember {
        /// The target member's Sui validator address.
        #[clap(long)]
        validator: String,

        /// Propose re-admitting the member instead of ignoring them.
        #[clap(long)]
        unignore: bool,

        #[clap(flatten)]
        metadata: MetadataArgs,
    },
}

/// Shared metadata arguments for proposal creation
///
/// Metadata provides additional context about the proposal (e.g., description, rationale).
/// This information is stored on-chain and displayed when viewing proposals.
#[derive(Args)]
pub struct MetadataArgs {
    /// Metadata key-value pairs (format: key=value). Can be specified multiple times.
    ///
    /// Common keys: description, rationale, link
    ///
    /// Example: -m description="Upgrade to v2" -m link="https://..."
    #[clap(long, short, value_name = "KEY=VALUE")]
    pub metadata: Vec<String>,
}

/// Validator lifecycle commands (resign / withdraw a resignation).
#[derive(Subcommand)]
pub enum ValidatorCommands {
    /// Voluntarily resign from the committee.
    ///
    /// Takes effect at the next committee formation: the node keeps serving
    /// the current epoch (keep it RUNNING until then), and once it holds no
    /// epoch duties the registration can be removed by anyone via
    /// `remove-inactive`. After removal, re-joining requires a full
    /// re-registration (`hashi register`). Revocable with
    /// `withdraw-resignation` until the registration is removed. The node
    /// suppresses its own auto-registration while the resignation is
    /// pending.
    Resign,
    /// Withdraw a pending resignation.
    WithdrawResignation,
    /// Permissionlessly remove an inactive member's registration: not in the
    /// current or pending committee, and either resigned or no longer in
    /// Sui's active validator set. Governance-ignored members cannot be
    /// removed.
    RemoveInactive {
        /// The member's validator address (hex).
        validator: String,
    },
}

#[derive(Subcommand)]
pub enum CommitteeCommands {
    /// List current committee members
    List {
        /// Show for a specific epoch (defaults to current)
        #[clap(long)]
        epoch: Option<u64>,
    },

    /// View details of a specific committee member
    View {
        /// The validator address
        address: String,
    },

    /// Show current epoch information
    Epoch,

    /// Abort a stuck reconfiguration. Permissionless and unvoted: the chain
    /// accepts it only while a reconfiguration is pending AND its target
    /// epoch is no longer Sui's current epoch, i.e. the reconfiguration has
    /// overrun the Sui epoch it was formed for. The current committee stays
    /// in place and a fresh reconfiguration can then start from the current
    /// validator set; running nodes submit it themselves unless governance
    /// holds reconfiguration with the `reconfig_hold` config flag.
    AbortReconfig,

    /// Start a reconfiguration by hand. Permissionless: the chain accepts it
    /// only while nothing is pending and Hashi's epoch lags Sui's (or at
    /// genesis, once the launch switch is flipped). Running nodes submit it
    /// themselves, so this is the fallback for when no node is doing so. The
    /// chain refuses it while the `reconfig_hold` config flag is set.
    StartReconfig,
}

#[derive(Subcommand)]
pub enum ConfigCommands {
    /// Generate a configuration file template
    Template {
        /// Output path for the config file
        #[clap(short, long, default_value = "hashi-cli.toml")]
        output: std::path::PathBuf,
    },

    /// Show the current effective configuration
    Show,

    /// View on-chain configuration values
    OnChain,
}

#[derive(Subcommand)]
pub enum BackupCommands {
    /// Encrypt a temporary test message and verify it can be decrypted
    Test {
        /// Public OpenPGP certificate file to encrypt to
        #[clap(long)]
        backup_pgp_cert: std::path::PathBuf,

        /// Decrypt with a local OpenPGP secret key file
        #[clap(long, conflicts_with = "use_gpg_agent")]
        backup_pgp_secret_key: Option<std::path::PathBuf>,

        /// Decrypt through GnuPG using a YubiKey/OpenPGP smartcard or a key in its keyring
        #[clap(long)]
        use_gpg_agent: bool,

        /// GNUPGHOME to use with --use-gpg-agent
        #[clap(
            long,
            requires = "use_gpg_agent",
            conflicts_with = "backup_pgp_secret_key"
        )]
        gpg_homedir: Option<std::path::PathBuf>,
    },

    #[cfg(feature = "backup-assemble-cert")]
    #[clap(about = "Assemble a multi-recipient OpenPGP backup certificate using gpg-agent")]
    AssembleCert {
        #[clap(
            long,
            help = "Public certificate whose primary key will certify the recipients"
        )]
        primary_cert: std::path::PathBuf,

        #[clap(
            long,
            required = true,
            value_name = "PATH[=SUBKEY_FINGERPRINT]",
            help = "Recipient public certificate, optionally selecting a full encryption subkey fingerprint; repeat for each recipient. Every recipient must support SEIPDv2 if the certifier advertises it"
        )]
        recipient: Vec<commands::backup::assemble_cert::RecipientInput>,

        #[clap(
            long,
            num_args = 3,
            action = clap::ArgAction::Append,
            value_names = ["SUBKEY_FINGERPRINT", "DEVICE_PEM", "DEC_PEM"],
            help = "YubiKey device and DEC attestation PEMs for a selected encryption subkey; repeat for each attested recipient. Supplied evidence is always verified against pinned Yubico issuers"
        )]
        recipient_attestation: Vec<std::path::PathBuf>,

        #[clap(
            long,
            help = "Require valid YubiKey DEC attestation for every selected recipient encryption subkey"
        )]
        require_recipient_attestation: bool,

        #[clap(
            long,
            help = "Write the armored public certificate here; must not already exist"
        )]
        output: std::path::PathBuf,

        #[clap(
            long,
            help = "Existing GnuPG home for the certifying primary key (defaults to the agent's normal home)"
        )]
        gpg_homedir: Option<std::path::PathBuf>,
    },

    /// Save an encrypted backup of the node config and referenced files
    Save {
        /// Path to the validator node config file
        node_config_path: std::path::PathBuf,

        /// Override the configured OpenPGP certificate with armored text or a file path
        #[clap(long)]
        backup_pgp_cert: Option<String>,

        /// Directory to write the encrypted backup into
        #[clap(long, default_value = ".")]
        output_dir: std::path::PathBuf,

        /// Keep the archive local without uploading to configured remote storage
        #[clap(long)]
        local_only: bool,
    },

    /// Export the current full on-chain MPC public key as BCS for trusted offline recovery
    ExportMpcPublicKey {
        /// New output file (existing destinations are never overwritten)
        #[clap(long)]
        output: std::path::PathBuf,
    },

    /// Export a backup's recovery record encrypted to an offline recovery coordinator
    ExportMpcRecoveryRecord {
        /// Local .tar or .tar.asc backup archive
        backup: std::path::PathBuf,

        /// New encrypted recovery-record file (recommended: record.bcs.asc; never overwritten)
        #[clap(long)]
        output: std::path::PathBuf,

        /// Public OpenPGP certificate (inline armor or path) for encrypting the record
        #[clap(long, value_name = "ARMORED-CERT-OR-PATH", allow_hyphen_values = true)]
        output_pgp_cert: String,

        /// OpenPGP secret key for the encrypted backup
        #[clap(long, conflicts_with = "use_gpg_agent")]
        backup_pgp_secret_key: Option<std::path::PathBuf>,

        /// Decrypt the backup using the local or forwarded gpg-agent
        #[clap(long)]
        use_gpg_agent: bool,

        /// GNUPGHOME to use with --use-gpg-agent
        #[clap(long, requires = "use_gpg_agent")]
        gpg_homedir: Option<std::path::PathBuf>,
    },

    /// Recover the root MPC key on a trusted offline machine (contains private key material)
    RecoverMpcKey {
        /// Local .tar, .tar.asc, or standalone recovery-record .bcs / .bcs.asc files
        #[clap(required = true, num_args = 1..)]
        inputs: Vec<std::path::PathBuf>,

        /// Independently trusted full MPC public key in BCS format
        #[clap(long)]
        mpc_public_key: std::path::PathBuf,

        /// New encrypted root-key BCS file (recommended: root.bcs.asc; never overwritten)
        #[clap(long)]
        output: std::path::PathBuf,

        /// Public OpenPGP certificate (inline armor or path) for encrypting the recovered key
        #[clap(long, value_name = "ARMORED-CERT-OR-PATH", allow_hyphen_values = true)]
        output_pgp_cert: String,

        /// OpenPGP secret key for encrypted archives or recovery records
        #[clap(long, conflicts_with = "use_gpg_agent")]
        backup_pgp_secret_key: Option<std::path::PathBuf>,

        /// Decrypt encrypted inputs using the local or forwarded gpg-agent
        #[clap(long)]
        use_gpg_agent: bool,

        /// GNUPGHOME to use with --use-gpg-agent
        #[clap(long, requires = "use_gpg_agent")]
        gpg_homedir: Option<std::path::PathBuf>,
    },

    /// Restore files from a backup archive.
    ///
    /// Files are extracted only into the selected output directory. Original
    /// paths recorded in the manifest are metadata, not restore destinations.
    Restore {
        /// Local .tar or .tar.asc path, or s3://bucket/key or gs://bucket/key (.tar.asc only)
        backup_tarball: std::path::PathBuf,

        /// AWS region (required for S3 restores; not accepted for GCS or local files)
        #[clap(long)]
        region: Option<String>,

        /// Restore a specific S3 object version (S3 restores only)
        #[clap(long)]
        version_id: Option<String>,

        /// Restore a specific positive GCS object generation (GCS restores only)
        #[clap(long, value_parser = clap::value_parser!(i64).range(1..))]
        generation: Option<i64>,

        /// OpenPGP secret key file used to decrypt encrypted .tar.asc backups locally
        #[clap(long)]
        backup_pgp_secret_key: Option<std::path::PathBuf>,

        /// Decrypt encrypted .tar.asc backups with gpg instead of a local secret key file.
        ///
        /// Supports YubiKeys attached to this machine, and YubiKeys attached
        /// to a laptop over SSH when the laptop's gpg-agent socket is forwarded
        /// to the restore machine.
        #[clap(long)]
        use_gpg_agent: bool,

        /// GNUPGHOME to use with --use-gpg-agent
        #[clap(long, requires = "use_gpg_agent")]
        gpg_homedir: Option<std::path::PathBuf>,

        /// Directory to extract the restored files into
        #[clap(long, default_value = ".")]
        output_dir: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
pub enum DepositCommands {
    /// Generate a Taproot deposit address from the on-chain MPC public key
    GenerateAddress {
        /// Sui address that will receive hBTC (used as derivation path).
        /// Use empty string for the change address (no recipient).
        #[clap(long)]
        recipient: String,
    },

    /// Submit deposit requests for outputs in a Bitcoin transaction.
    /// Without --outputs, requires Bitcoin RPC to look up matching transaction outputs.
    Request {
        /// Bitcoin transaction ID containing the deposit(s)
        #[clap(long)]
        txid: String,

        /// JSON list of [vout, amount_sats] outputs to request, avoiding Bitcoin RPC lookup
        #[clap(long)]
        outputs: Option<String>,

        /// Sui address that will receive hBTC
        #[clap(long)]
        recipient: Option<String>,
    },

    /// Submit a deposit request for a single specific UTXO (manual vout + amount)
    RequestSingle {
        /// Bitcoin transaction ID containing the deposit
        #[clap(long)]
        txid: String,

        /// Output index in the transaction
        #[clap(long)]
        vout: u32,

        /// Amount deposited (in satoshis)
        #[clap(long)]
        amount: u64,

        /// Sui address that will receive hBTC
        #[clap(long)]
        recipient: Option<String>,
    },

    /// Show the status of a deposit request
    Status {
        /// The deposit request object ID
        request_id: String,
    },

    /// List deposit requests
    List {
        /// Output format
        #[clap(long, value_enum, default_value_t = OutputFormat::HumanTable)]
        output_format: OutputFormat,

        /// Output as JSON (overrides --output-format)
        #[clap(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum WithdrawCommands {
    /// Submit a withdrawal request on Sui
    Request {
        /// Amount to withdraw (in satoshis)
        #[clap(long)]
        amount: u64,

        /// Bitcoin address to receive the withdrawal
        #[clap(long)]
        btc_address: String,

        /// Submit this many identical requests, batched into PTBs
        #[clap(long, default_value_t = 1)]
        count: usize,
    },

    /// Cancel a pending withdrawal request
    Cancel {
        /// The withdrawal request object ID
        request_id: String,
    },

    /// Show the status of a withdrawal request
    Status {
        /// The withdrawal request object ID
        request_id: String,
    },

    /// List withdrawal requests
    List {
        /// Output format
        #[clap(long, value_enum, default_value_t = OutputFormat::HumanTable)]
        output_format: OutputFormat,

        /// Output as JSON (overrides --output-format)
        #[clap(long)]
        json: bool,
    },
}

/// Transaction options passed to commands
pub struct TxOptions {
    /// Gas budget - None means estimate via dry-run
    pub gas_budget: Option<u64>,
    pub skip_confirm: bool,
    /// If true, simulate the transaction without executing
    pub dry_run: bool,
    /// If true, build and print the unsigned transaction as base64 instead of
    /// signing/executing it.
    pub serialize_unsigned: bool,
    /// Explicit sender address (e.g. a multisig). `None` => derive from the
    /// configured keypair.
    pub sender: Option<sui_sdk_types::Address>,
    /// Pin a specific gas coin object id (`None` => fullnode gas selection).
    pub gas_object: Option<sui_sdk_types::Address>,
    /// Gas price override in MIST/unit (`None` => reference price).
    pub gas_price: Option<u64>,
    /// Whose rules the pre-sign check applies, such as whether coins may pay.
    pub caller: crate::sui_tx_executor::draft_check::Caller,
}

impl TxOptions {
    /// The finalization mode implied by the flags. `--serialize-unsigned-transaction`
    /// wins over `--dry-run` (they are also mutually exclusive at the clap layer).
    pub fn mode(&self) -> crate::sui_tx_executor::TxMode {
        use crate::sui_tx_executor::TxMode;
        if self.serialize_unsigned {
            TxMode::SerializeUnsigned
        } else if self.dry_run {
            TxMode::DryRun
        } else {
            TxMode::Execute
        }
    }

    /// The manual gas overrides implied by the flags.
    pub fn gas_overrides(&self) -> crate::sui_tx_executor::GasOverrides {
        crate::sui_tx_executor::GasOverrides {
            gas_object: self.gas_object,
            gas_budget: self.gas_budget,
            gas_price: self.gas_price,
        }
    }

    /// Get gas budget, using the provided estimate if not explicitly set
    pub fn gas_budget_or(&self, estimate: u64) -> u64 {
        self.gas_budget.unwrap_or(estimate)
    }

    /// Get gas budget with a safety margin (1.2x the estimate)
    pub fn gas_budget_or_with_margin(&self, estimate: u64) -> u64 {
        self.gas_budget.unwrap_or_else(|| {
            // Add 20% safety margin to estimates
            estimate.saturating_mul(120).saturating_div(100)
        })
    }
}

// The monitor's pause steps bid this, well above the reference price, so
// ordinary traffic on the Hashi object, nodes' included, can't delay them.
pub const PAUSE_GAS_PRICE: u64 = 100_000;
// About 5 times a pause step's cost at PAUSE_GAS_PRICE.
pub const PAUSE_GAS_BUDGET: u64 = 500_000_000;

pub const PAUSE_TX_OPTIONS: TxOptions = TxOptions {
    gas_budget: Some(PAUSE_GAS_BUDGET),
    skip_confirm: true,
    dry_run: false,
    serialize_unsigned: false,
    sender: None,
    gas_object: None,
    gas_price: Some(PAUSE_GAS_PRICE),
    caller: crate::sui_tx_executor::draft_check::Caller::Pause,
};

#[cfg(test)]
mod explorer_tx_url_tests {
    use super::explorer_tx_url;

    #[test]
    fn maps_known_networks() {
        assert_eq!(
            explorer_tx_url("https://fullnode.testnet.sui.io:443", "D1gest").as_deref(),
            Some("https://devxplorer.io/?network=testnet&search=D1gest"),
        );
        assert_eq!(
            explorer_tx_url("https://fullnode.mainnet.sui.io:443", "D1gest").as_deref(),
            Some("https://devxplorer.io/?network=mainnet&search=D1gest"),
        );
        assert_eq!(
            explorer_tx_url("https://fullnode.devnet.sui.io:443", "D1gest").as_deref(),
            Some("https://devxplorer.io/?network=devnet&search=D1gest"),
        );
    }

    #[test]
    fn unknown_networks_have_no_link() {
        assert_eq!(explorer_tx_url("http://127.0.0.1:9000", "D1gest"), None);
        assert_eq!(explorer_tx_url("http://localhost:9000", "D1gest"), None);
    }
}

#[cfg(test)]
mod tx_options_tests {
    use super::TxOptions;
    use crate::sui_tx_executor::TxMode;

    fn base() -> TxOptions {
        TxOptions {
            gas_budget: None,
            skip_confirm: false,
            dry_run: false,
            serialize_unsigned: false,
            sender: None,
            gas_object: None,
            gas_price: None,
            caller: crate::sui_tx_executor::draft_check::Caller::Cli,
        }
    }

    #[test]
    fn mode_defaults_to_execute() {
        assert_eq!(base().mode(), TxMode::Execute);
    }

    #[test]
    fn dry_run_maps_to_dry_run() {
        let opts = TxOptions {
            dry_run: true,
            ..base()
        };
        assert_eq!(opts.mode(), TxMode::DryRun);
    }

    #[test]
    fn serialize_unsigned_wins_over_dry_run() {
        // The flags are mutually exclusive at the clap layer, but if both were
        // set, serialize-unsigned must take precedence (we never execute).
        let opts = TxOptions {
            serialize_unsigned: true,
            dry_run: true,
            ..base()
        };
        assert_eq!(opts.mode(), TxMode::SerializeUnsigned);
    }

    #[test]
    fn gas_overrides_pass_through() {
        let gas = sui_sdk_types::Address::from_static("0x2");
        let opts = TxOptions {
            gas_object: Some(gas),
            gas_budget: Some(123),
            gas_price: Some(7),
            ..base()
        };
        let overrides = opts.gas_overrides();
        assert_eq!(overrides.gas_object, Some(gas));
        assert_eq!(overrides.gas_budget, Some(123));
        assert_eq!(overrides.gas_price, Some(7));
    }
}

/// Options for the `publish` subcommand.
///
/// Unlike other CLI commands this does *not* use [`CliGlobalOpts`] because
/// `package_id` and `hashi_object_id` do not exist yet – they are the
/// *output* of the publish workflow.
#[derive(Args)]
pub struct PublishOpts {
    /// Sui RPC endpoint URL
    #[clap(
        long,
        env = "SUI_RPC_URL",
        default_value = "https://fullnode.mainnet.sui.io:443"
    )]
    pub sui_rpc_url: String,

    /// Path to the Move package directory
    #[clap(long, short = 'p', default_value = "packages/hashi")]
    pub package_path: std::path::PathBuf,

    /// Path to the `sui` CLI binary
    #[clap(long, env = "SUI_BINARY", default_value = "sui")]
    pub sui_binary: std::path::PathBuf,

    /// Path to the keypair file for signing transactions
    #[clap(long, short = 'k', env = "HASHI_KEYPAIR")]
    pub keypair: std::path::PathBuf,

    /// Network environment for the Move build (e.g. `testnet`, `mainnet`)
    #[clap(long, short = 'e')]
    pub environment: Option<String>,

    /// Optional path to a sui `client.yaml` for dependency resolution
    #[clap(long)]
    pub sui_client_config: Option<std::path::PathBuf>,

    /// Enable verbose output
    #[clap(long, short)]
    pub verbose: bool,

    /// Skip confirmation prompts
    #[clap(long, short = 'y')]
    pub yes: bool,

    /// Build and simulate the publish transaction without executing it;
    /// report the gas estimate and exit.
    #[clap(long)]
    pub dry_run: bool,
}

/// Options for the `launch` subcommand.
///
/// Like [`PublishOpts`] this does *not* use [`CliGlobalOpts`]: launch is a
/// one-time publisher action driven off the `hashi publish` output rather
/// than an operator CLI config.
#[derive(Args)]
pub struct LaunchOpts {
    /// Sui RPC endpoint URL
    #[clap(
        long,
        env = "SUI_RPC_URL",
        default_value = "https://fullnode.mainnet.sui.io:443"
    )]
    pub sui_rpc_url: String,

    /// Path to the `hashi_ids.json` written by `hashi publish`
    /// (alternative: pass --package-id and --hashi-object-id)
    #[clap(long, default_value = "hashi_ids.json")]
    pub hashi_ids: std::path::PathBuf,

    /// Package ID (overrides --hashi-ids; requires --hashi-object-id)
    #[clap(long)]
    pub package_id: Option<String>,

    /// Hashi shared-object ID (overrides --hashi-ids; requires --package-id)
    #[clap(long)]
    pub hashi_object_id: Option<String>,

    /// Bitcoin chain ID (genesis block hash) to store on-chain
    #[clap(long, required_unless_present = "status")]
    pub bitcoin_chain_id: Option<String>,

    /// Guardian's public endpoint URL (`/info`, the key-provisioner relay).
    /// Required — every deposit address is a 2-of-2 (mpc, guardian) taproot
    /// leaf.
    #[clap(long, required_unless_present = "status")]
    pub guardian_url: Option<String>,

    /// Guardian endpoint URL nodes call, presenting their registered TLS key.
    #[clap(long, required_unless_present = "status")]
    pub guardian_node_url: Option<String>,

    /// Guardian BTC pubkey, x-only hex-encoded (32 bytes). Published
    /// on-chain for 2-of-2 deposit address derivation.
    #[clap(long, required_unless_present = "status")]
    pub guardian_btc_public_key: Option<String>,

    /// Override `bitcoin_confirmation_threshold` on-chain at launch time.
    /// Falls back to the Move package's `init_defaults` (currently 6) when omitted.
    /// Sui mainnet refuses a value below the default.
    #[clap(long)]
    pub bitcoin_confirmation_threshold: Option<u64>,

    /// Override `bitcoin_deposit_time_delay_ms` on-chain at launch time.
    /// Falls back to the Move package's `init_defaults` (currently 600_000) when omitted.
    /// Sui mainnet refuses a value below the default.
    #[clap(long)]
    pub bitcoin_deposit_time_delay_ms: Option<u64>,

    /// Path to the publisher keypair (the `UpgradeCap` owner)
    #[clap(long, short = 'k', env = "HASHI_KEYPAIR")]
    pub keypair: Option<std::path::PathBuf>,

    /// `UpgradeCap` object ID. Auto-discovered from the sender's owned
    /// objects when omitted.
    #[clap(long)]
    pub upgrade_cap: Option<String>,

    /// Sender address for --serialize-unsigned-transaction when no local
    /// keypair exists (e.g. a multisig publisher)
    #[clap(long)]
    pub sender: Option<String>,

    /// Build the transaction and print it as base64 (BCS `TransactionData`)
    /// instead of executing it — for offline / multisig signing via
    /// `sui keytool sign`. No private key required.
    #[clap(long = "serialize-unsigned-transaction")]
    pub serialize_unsigned: bool,

    /// Report launch readiness and exit — no transaction is built and no
    /// keypair or guardian parameters are needed. Prints exactly one
    /// machine-readable line to stdout (the human roster goes to stderr):
    ///
    /// ```text
    /// LAUNCH_STATUS launched=<bool> registered=<n> ready=<n>
    ///   ready_stake_bps=<n> registered_stake_bps=<n>
    /// ```
    ///
    /// Stake is in basis points of total Sui voting power (10000 = all).
    /// This line is a STABLE CONTRACT parsed by deployment automation
    /// (sui-operations deploy-hashi.yaml) — change it only in lockstep.
    #[clap(long, conflicts_with = "serialize_unsigned")]
    pub status: bool,

    /// Build and simulate the launch transaction without executing it;
    /// report the gas estimate and exit. Like
    /// --serialize-unsigned-transaction, no private key is required (pass
    /// --sender when no keypair is configured).
    #[clap(long, conflicts_with_all = ["serialize_unsigned", "status"])]
    pub dry_run: bool,

    /// Enable verbose output
    #[clap(long, short)]
    pub verbose: bool,

    /// Skip confirmation prompts
    #[clap(long, short = 'y')]
    pub yes: bool,
}

/// Options for the `register` subcommand.
///
/// Unlike other CLI commands this uses a validator config file (the same one
/// used by `hashi server`) rather than [`CliGlobalOpts`], because registration
/// requires fields like the protocol key and encryption key that only live in
/// the validator config.
#[derive(Args)]
pub struct RegisterOpts {
    /// Path to the validator config file (same as used by `hashi server`)
    #[clap(long, short)]
    pub config: std::path::PathBuf,

    /// Sui RPC URL (overrides config file)
    #[clap(long, env = "SUI_RPC_URL")]
    pub sui_rpc_url: Option<String>,

    /// Optional operator address to set during registration
    #[clap(long)]
    pub operator_address: Option<String>,

    /// Build the transaction and print it as base64 (BCS `TransactionData`)
    /// instead of executing it — for offline / multisig signing via
    /// `sui keytool sign`. No private key required. (`--print-only` is a
    /// deprecated alias.)
    #[clap(long = "serialize-unsigned-transaction", alias = "print-only")]
    pub serialize_unsigned: bool,

    /// Build and simulate the registration transaction without executing it;
    /// report the gas estimate and exit.
    #[clap(long, conflicts_with = "serialize_unsigned")]
    pub dry_run: bool,

    /// Enable verbose output
    #[clap(long, short)]
    pub verbose: bool,

    /// Skip confirmation prompts
    #[clap(long, short = 'y')]
    pub yes: bool,
}

/// CLI command variants (without Server)
pub enum CliCommand {
    Proposal {
        action: ProposalCommands,
    },
    Validator {
        action: ValidatorCommands,
    },
    Committee {
        action: CommitteeCommands,
    },
    Config {
        action: ConfigCommands,
    },
    Backup {
        action: BackupCommands,
    },
    Deposit {
        action: DepositCommands,
    },
    Withdraw {
        action: WithdrawCommands,
    },
    Balance {
        address: String,
        output_format: OutputFormat,
        json: bool,
    },
}

/// Run a CLI command
pub async fn run(opts: CliGlobalOpts, command: CliCommand) -> anyhow::Result<()> {
    crate::init_crypto_provider();
    init_tracing(opts.verbose);

    let btc_overrides = config::BitcoinOverrides {
        rpc_url: opts.btc_rpc_url,
        rpc_user: opts.btc_rpc_user,
        rpc_password: opts.btc_rpc_password,
        network: opts.btc_network,
        private_key: opts.btc_private_key,
    };

    let mut config = config::CliConfig::load(
        opts.config.as_deref(),
        opts.sui_rpc_url,
        opts.package_id,
        opts.hashi_object_id,
        opts.keypair,
        btc_overrides,
    )?;

    let sender = opts
        .sender
        .as_deref()
        .map(str::parse::<sui_sdk_types::Address>)
        .transpose()
        .context("Invalid --sender address")?;
    config.acting_sender = sender;
    let gas_object = opts
        .gas
        .as_deref()
        .map(str::parse::<sui_sdk_types::Address>)
        .transpose()
        .context("Invalid --gas object id")?
        .or(config.gas_coin);

    let tx_opts = TxOptions {
        gas_budget: opts.gas_budget,
        skip_confirm: opts.yes,
        dry_run: opts.dry_run,
        serialize_unsigned: opts.serialize_unsigned_transaction,
        sender,
        gas_object,
        gas_price: opts.gas_price,
        caller: crate::sui_tx_executor::draft_check::Caller::Cli,
    };

    match command {
        CliCommand::Proposal { action } => match action {
            ProposalCommands::List {
                r#type,
                detailed,
                executed,
                votes,
                json,
            } => {
                commands::proposal::list_proposals(
                    &config, r#type, detailed, executed, votes, json,
                )
                .await?;
            }
            ProposalCommands::View { proposal_id } => {
                commands::proposal::view_proposal(&config, &proposal_id).await?;
            }
            ProposalCommands::Vote {
                proposal_id,
                execute,
            } => {
                commands::proposal::vote(&config, &proposal_id, execute, &tx_opts).await?;
            }
            ProposalCommands::RemoveVote { proposal_id } => {
                commands::proposal::remove_vote(&config, &proposal_id, &tx_opts).await?;
            }
            ProposalCommands::Execute { proposal_id } => {
                commands::proposal::execute(&config, &proposal_id, &tx_opts).await?;
            }
            ProposalCommands::ExecuteUpgrade {
                proposal_id,
                package_path,
                sui_binary,
                sui_client_config,
            } => {
                commands::proposal::execute_upgrade(
                    &config,
                    &proposal_id,
                    commands::proposal::ExecuteUpgradeArgs {
                        package_path: &package_path,
                        sui_binary: &sui_binary,
                        sui_client_config: sui_client_config.as_deref(),
                    },
                    &tx_opts,
                )
                .await?;
            }
            ProposalCommands::Create { proposal } => match proposal {
                CreateProposalCommands::Upgrade {
                    digest,
                    package_path,
                    sui_binary,
                    sui_client_config,
                    exclusive,
                    allow_unverified_exclusive,
                    metadata,
                } => {
                    commands::proposal::create_upgrade_proposal(
                        &config,
                        commands::proposal::CreateUpgradeProposalArgs {
                            digest: digest.as_deref(),
                            package_path: package_path.as_deref(),
                            sui_binary: &sui_binary,
                            sui_client_config: sui_client_config.as_deref(),
                            exclusive,
                            allow_unverified_exclusive,
                            metadata: parse_metadata(metadata.metadata),
                        },
                        &tx_opts,
                    )
                    .await?;
                }
                CreateProposalCommands::UpdateConfig {
                    key,
                    value,
                    metadata,
                } => {
                    commands::proposal::create_update_config_proposal(
                        &config,
                        &key,
                        &value,
                        parse_metadata(metadata.metadata),
                        &tx_opts,
                    )
                    .await?;
                }
                CreateProposalCommands::UpdateEpochConfig {
                    key,
                    value,
                    metadata,
                } => {
                    commands::proposal::create_update_epoch_config_proposal(
                        &config,
                        &key,
                        &value,
                        parse_metadata(metadata.metadata),
                        &tx_opts,
                    )
                    .await?;
                }
                CreateProposalCommands::AddConfig {
                    key,
                    value,
                    epoch,
                    metadata,
                } => {
                    commands::proposal::create_add_config_proposal(
                        &config,
                        &key,
                        &value,
                        epoch,
                        parse_metadata(metadata.metadata),
                        &tx_opts,
                    )
                    .await?;
                }
                CreateProposalCommands::UpdateMpcConfig {
                    max_faulty_bps,
                    weight_reduction_allowed_delta,
                    metadata,
                } => {
                    commands::proposal::create_update_mpc_config_proposal(
                        &config,
                        max_faulty_bps,
                        weight_reduction_allowed_delta,
                        parse_metadata(metadata.metadata),
                        &tx_opts,
                    )
                    .await?;
                }
                CreateProposalCommands::EnableVersion { version, metadata } => {
                    commands::proposal::create_enable_version_proposal(
                        &config,
                        version,
                        parse_metadata(metadata.metadata),
                        &tx_opts,
                    )
                    .await?;
                }
                CreateProposalCommands::DisableVersion { version, metadata } => {
                    commands::proposal::create_disable_version_proposal(
                        &config,
                        version,
                        parse_metadata(metadata.metadata),
                        &tx_opts,
                    )
                    .await?;
                }
                CreateProposalCommands::EmergencyPause { unpause, metadata } => {
                    commands::proposal::create_emergency_pause_proposal(
                        &config,
                        unpause,
                        parse_metadata(metadata.metadata),
                        &tx_opts,
                    )
                    .await?;
                }
                CreateProposalCommands::IgnoreMember {
                    validator,
                    unignore,
                    metadata,
                } => {
                    commands::proposal::create_ignore_member_proposal(
                        &config,
                        &validator,
                        unignore,
                        parse_metadata(metadata.metadata),
                        &tx_opts,
                    )
                    .await?;
                }
            },
        },
        CliCommand::Validator { action } => match action {
            ValidatorCommands::Resign => {
                commands::validator::resign(&config, &tx_opts).await?;
            }
            ValidatorCommands::WithdrawResignation => {
                commands::validator::withdraw_resignation(&config, &tx_opts).await?;
            }
            ValidatorCommands::RemoveInactive { validator } => {
                commands::validator::remove_inactive(&config, &validator, &tx_opts).await?;
            }
        },
        CliCommand::Committee { action } => match action {
            CommitteeCommands::List { epoch } => {
                commands::committee::list_members(&config, epoch).await?;
            }
            CommitteeCommands::View { address } => {
                commands::committee::view_member(&config, &address).await?;
            }
            CommitteeCommands::Epoch => {
                commands::committee::show_epoch(&config).await?;
            }
            CommitteeCommands::AbortReconfig => {
                commands::committee::abort_reconfig(&config, &tx_opts).await?;
            }
            CommitteeCommands::StartReconfig => {
                commands::committee::start_reconfig(&config, &tx_opts).await?;
            }
        },
        CliCommand::Config { action } => match action {
            ConfigCommands::Template { output } => {
                commands::config::generate_template(&output)?;
            }
            ConfigCommands::Show => {
                commands::config::show_config(&config)?;
            }
            ConfigCommands::OnChain => {
                commands::config::show_onchain_config(&config).await?;
            }
        },
        CliCommand::Backup { action } => match action {
            BackupCommands::Test {
                backup_pgp_cert,
                backup_pgp_secret_key,
                use_gpg_agent,
                gpg_homedir,
            } => {
                tokio::task::spawn_blocking(move || {
                    commands::backup::test(
                        &backup_pgp_cert,
                        backup_pgp_secret_key.as_deref(),
                        use_gpg_agent,
                        gpg_homedir.as_deref(),
                    )
                })
                .await
                .context("Backup test task failed")??;
            }
            #[cfg(feature = "backup-assemble-cert")]
            BackupCommands::AssembleCert {
                primary_cert,
                recipient,
                recipient_attestation,
                require_recipient_attestation,
                output,
                gpg_homedir,
            } => {
                tokio::task::spawn_blocking(move || {
                    commands::backup::assemble_cert::run(
                        &primary_cert,
                        &recipient,
                        &recipient_attestation,
                        require_recipient_attestation,
                        &output,
                        gpg_homedir.as_deref(),
                    )
                })
                .await
                .context("Backup certificate assembly task failed")??;
            }
            BackupCommands::Save {
                node_config_path,
                backup_pgp_cert,
                output_dir,
                local_only,
            } => {
                commands::backup::save(&node_config_path, backup_pgp_cert, &output_dir, local_only)
                    .await?;
            }
            BackupCommands::Restore {
                backup_tarball,
                region,
                version_id,
                generation,
                backup_pgp_secret_key,
                use_gpg_agent,
                gpg_homedir,
                output_dir,
            } => {
                let source = commands::backup::RestoreSource::parse(
                    &backup_tarball,
                    region.as_deref(),
                    version_id.as_deref(),
                    generation,
                )?;
                let decryptor = commands::backup::select_restore_decryptor(
                    &backup_tarball,
                    backup_pgp_secret_key.as_deref(),
                    use_gpg_agent,
                    gpg_homedir.as_deref(),
                )?;
                match source {
                    commands::backup::RestoreSource::Local(path) => {
                        commands::backup::restore(path, decryptor, &output_dir)?;
                    }
                    commands::backup::RestoreSource::Remote(source) => {
                        commands::backup::restore_from_remote(&source, decryptor, &output_dir)
                            .await?;
                    }
                }
            }
            BackupCommands::ExportMpcPublicKey { output } => {
                commands::backup::export_mpc_public_key(&config, &output).await?;
            }
            BackupCommands::ExportMpcRecoveryRecord {
                backup,
                output,
                output_pgp_cert,
                backup_pgp_secret_key,
                use_gpg_agent,
                gpg_homedir,
            } => {
                let output_recipient = commands::backup::resolve_pgp_recipient(output_pgp_cert)?;
                let decryptor = commands::backup::select_restore_decryptor(
                    &backup,
                    backup_pgp_secret_key.as_deref(),
                    use_gpg_agent,
                    gpg_homedir.as_deref(),
                )?;
                commands::backup::export_mpc_recovery_record(
                    &backup,
                    decryptor,
                    &output,
                    &output_recipient,
                )?;
            }
            BackupCommands::RecoverMpcKey {
                inputs,
                mpc_public_key,
                output,
                output_pgp_cert,
                backup_pgp_secret_key,
                use_gpg_agent,
                gpg_homedir,
            } => {
                let output_recipient = commands::backup::resolve_pgp_recipient(output_pgp_cert)?;
                commands::backup::recover_mpc_key(
                    &inputs,
                    &mpc_public_key,
                    &output,
                    &output_recipient,
                    backup_pgp_secret_key.as_deref(),
                    use_gpg_agent,
                    gpg_homedir.as_deref(),
                )?;
            }
        },
        CliCommand::Deposit { action } => {
            commands::deposit::run(action, &config, &tx_opts).await?;
        }
        CliCommand::Withdraw { action } => {
            commands::withdraw::run(action, &config, &tx_opts).await?;
        }
        CliCommand::Balance {
            address,
            output_format,
            json,
        } => {
            let output_format = if json {
                OutputFormat::Json
            } else {
                output_format
            };
            commands::balance::run(&config, &address, output_format).await?;
        }
    }

    Ok(())
}

/// Parse metadata arguments from "key=value" format into a Vec of tuples
fn parse_metadata(args: Vec<String>) -> Vec<(String, String)> {
    args.into_iter()
        .filter_map(|s| {
            let mut parts = s.splitn(2, '=');
            match (parts.next(), parts.next()) {
                (Some(key), Some(value)) => Some((key.to_string(), value.to_string())),
                _ => {
                    print_warning(&format!(
                        "Ignoring invalid metadata format: '{}' (expected key=value)",
                        s
                    ));
                    None
                }
            }
        })
        .collect()
}

fn init_tracing(verbose: bool) {
    let level = if verbose {
        tracing::level_filters::LevelFilter::DEBUG
    } else {
        tracing::level_filters::LevelFilter::WARN
    };

    hashi_types::telemetry::TelemetryConfig::new()
        .with_default_level(level)
        .with_target(false)
        .with_env()
        .init();
}

/// Print a human-readable note or summary line. Notes always go to stderr:
/// stdout carries only results (tables, JSON, a proposal id, a transaction
/// digest, or the base64 unsigned transaction), so piping any command's
/// stdout into another tool never picks up progress chatter.
pub fn print_detail(msg: &str) {
    eprintln!("{msg}");
}

/// Attach a human explanation to a transaction failure when it is a Move
/// abort (a clever `#[error]` constant with a hint, or the framework's
/// dynamic-field miss); other errors pass through unchanged. Every CLI path
/// that finalizes or executes a transaction maps its error through this, so
/// the operator never has to read a raw `MoveAbort` line first.
pub fn explain_tx_error(err: anyhow::Error) -> anyhow::Error {
    match commands::proposal::explain_move_abort(&err) {
        Some(explanation) => err.context(explanation),
        None => err,
    }
}

/// Ask the operator to confirm. Requires an explicit `y`; anything else is a
/// decline. When stdin is not a terminal there is nobody to answer, so the
/// command refuses to proceed instead of treating an empty read as consent,
/// and points at `--yes`.
pub fn confirm() -> anyhow::Result<bool> {
    use std::io::IsTerminal;

    if !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "this command needs confirmation but stdin is not a terminal; pass --yes / -y \
             to confirm non-interactively"
        );
    }
    eprint!("Continue? [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case("y"))
}

/// Print a success message
pub fn print_success(msg: &str) {
    print_detail(&format!("{} {}", "✓".green().bold(), msg));
}

/// Print an info message
pub fn print_info(msg: &str) {
    print_detail(&format!("{} {}", "ℹ".blue().bold(), msg));
}

/// Print a warning message
pub fn print_warning(msg: &str) {
    print_detail(&format!("{} {}", "⚠".yellow().bold(), msg));
}

/// DevXplorer deep-link for a transaction digest, or `None` when the RPC URL
/// does not map to a network the explorer serves (e.g. localnet).
pub fn explorer_tx_url(sui_rpc_url: &str, digest: &str) -> Option<String> {
    let network = if sui_rpc_url.contains("testnet") {
        "testnet"
    } else if sui_rpc_url.contains("devnet") {
        "devnet"
    } else if sui_rpc_url.contains("mainnet") {
        "mainnet"
    } else {
        return None;
    };
    Some(format!(
        "https://devxplorer.io/?network={network}&search={digest}"
    ))
}

/// Print a transaction digest with its explorer deep-link (when the network
/// has one) so the result can be verified in a browser with one click.
pub fn print_tx_digest(sui_rpc_url: &str, digest: &str) {
    // The digest is the command's result, so it is the one line on stdout.
    println!("\n{} Transaction submitted: {}", "✓".green(), digest.cyan());
    if let Some(url) = explorer_tx_url(sui_rpc_url, digest) {
        print_detail(&format!("  {} {}", "Explorer:".dimmed(), url.cyan()));
    }
}

/// Sign an already-built `transaction`, submit it, and wait for the
/// checkpoint; errors (labelled with `label`) if on-chain execution failed.
/// Used by the CLI commands that build a full `Transaction` up front
/// (`register` / `launch`) instead of going through
/// [`finalize`](crate::sui_tx_executor::finalize).
async fn execute_built_tx(
    client: &mut sui_rpc::Client,
    signer: &sui_crypto::simple::SimpleKeypair,
    transaction: sui_sdk_types::Transaction,
    label: &str,
) -> anyhow::Result<Box<sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse>> {
    use sui_crypto::SuiSigner as _;
    use sui_rpc::field::FieldMask;
    use sui_rpc::field::FieldMaskUtil as _;
    use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;

    let signature = signer.sign_transaction(&transaction)?;
    let response = client
        .execute_transaction_and_wait_for_checkpoint(
            ExecuteTransactionRequest::new(transaction.into())
                .with_signatures(vec![signature.into()])
                .with_read_mask(FieldMask::from_str("*")),
            std::time::Duration::from_secs(30),
        )
        .await?
        .into_inner();
    anyhow::ensure!(
        response.transaction().effects().status().success(),
        "{label} transaction failed: {:?}",
        response.transaction().effects().status()
    );
    Ok(Box::new(response))
}

/// Digest of the transaction that created (or last mutated) `object_id` —
/// for a freshly published package this is the publish transaction itself.
async fn object_previous_transaction(
    client: &mut sui_rpc::Client,
    object_id: sui_sdk_types::Address,
) -> anyhow::Result<String> {
    use sui_rpc::field::FieldMask;
    use sui_rpc::field::FieldMaskUtil as _;
    use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;

    let response = client
        .ledger_client()
        .get_object(
            GetObjectRequest::new(&object_id)
                .with_read_mask(FieldMask::from_paths(["previous_transaction"])),
        )
        .await?
        .into_inner();
    let object = response
        .object
        .ok_or_else(|| anyhow::anyhow!("object {object_id} not found"))?;
    Ok(object.previous_transaction().to_owned())
}

/// Render the result of a finalized transaction and return the execution
/// response when one was produced (execute mode only). The serialized unsigned
/// transaction is the only thing written to stdout; everything else is a note.
/// `sui_rpc_url` is used to derive the explorer deep-link for the digest.
pub fn print_tx_outcome(
    outcome: crate::sui_tx_executor::TxOutcome,
    sui_rpc_url: &str,
) -> Option<Box<sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse>> {
    use crate::sui_tx_executor::TxOutcome;
    match outcome {
        TxOutcome::Serialized(tx_base64) => {
            println!("{tx_base64}");
            None
        }
        TxOutcome::Simulated {
            sender,
            gas_budget,
            gas_price,
        } => {
            print_detail(&format!("\n{}", "🔍 Dry-run Results:".bold()));
            print_detail(&format!(
                "  {} {}",
                "Sender:".dimmed(),
                sender.to_hex().cyan()
            ));
            print_detail(&format!(
                "  {} {} MIST",
                "Gas Budget:".dimmed(),
                gas_budget.to_string().cyan()
            ));
            print_detail(&format!(
                "  {} {} MIST/unit",
                "Gas Price:".dimmed(),
                gas_price.to_string().cyan()
            ));
            let max_cost_sui = (gas_budget as f64) / 1_000_000_000.0;
            print_detail(&format!(
                "  {} {:.6} SUI",
                "Max Cost:".dimmed(),
                format!("{max_cost_sui:.6}").yellow()
            ));
            print_detail(&format!(
                "\n  {} Transaction simulated successfully (not executed).",
                "✓".green()
            ));
            None
        }
        TxOutcome::Executed(response) => {
            print_tx_digest(sui_rpc_url, response.transaction().digest());
            Some(response)
        }
    }
}

/// Print an in-progress status line (no newline) that can be overwritten.
pub fn print_step(msg: &str) {
    use std::io::Write;
    eprint!("\r\x1b[2K{} {}", "ℹ".blue().bold(), msg);
    let _ = std::io::stderr().flush();
}

/// Overwrite the current status line with a success message.
pub fn complete_step(msg: &str) {
    eprint!("\r\x1b[2K");
    eprintln!("{} {}", "✓".green().bold(), msg);
}

/// Run the `publish` command – build, publish, and initialise the Hashi package.
pub async fn run_publish(opts: PublishOpts) -> anyhow::Result<()> {
    crate::init_crypto_provider();
    init_tracing(opts.verbose);

    // Load signer
    let signer = crate::keys::load_keypair_from_path(&opts.keypair)?;
    let sender = signer.verifying_key().derive_address();
    print_info(&format!("Sender address: {sender}"));

    // Build
    print_info(&format!(
        "Building package at {} ...",
        opts.package_path.display()
    ));
    let params = crate::publish::BuildParams {
        sui_binary: &opts.sui_binary,
        package_path: &opts.package_path,
        client_config: opts.sui_client_config.as_deref(),
        environment: opts.environment.as_deref(),
    };
    let compiled = crate::publish::build_package(&params)?;
    print_success(&format!(
        "Package built ({} module(s))",
        compiled.modules.len()
    ));

    if opts.dry_run {
        let mut client = crate::sui_rpc_client::new_sui_rpc_client(&opts.sui_rpc_url)?;
        print_info("Simulating publish transaction (dry-run)...");
        // Mirrors the PTB `publish_package` sends: publish the modules and
        // transfer the resulting UpgradeCap to the sender. The checked
        // simulation resolves gas, so a failing publish errors here.
        let mut builder = sui_transaction_builder::TransactionBuilder::new();
        let upgrade_cap = builder.publish(compiled.modules, compiled.dependencies);
        let sender_arg = builder.pure(&sender);
        builder.transfer_objects(vec![upgrade_cap], sender_arg);
        let transaction = crate::sui_tx_executor::checked_cli_transaction(
            &mut client,
            builder,
            sender,
            &crate::sui_tx_executor::GasOverrides::default(),
            crate::sui_tx_executor::draft_check::Caller::Cli,
            None,
        )
        .await?;
        print_tx_outcome(
            crate::sui_tx_executor::TxOutcome::Simulated {
                sender,
                gas_budget: transaction.gas_payment.budget,
                gas_price: transaction.gas_payment.price,
            },
            &opts.sui_rpc_url,
        );
        return Ok(());
    }

    if !opts.yes {
        print_info("This will publish the package (1 transaction).");
        print_info("Use --yes / -y to skip this prompt.");
        if !confirm()? {
            print_warning("Aborted.");
            return Ok(());
        }
    }

    // Connect to RPC
    let mut client = crate::sui_rpc_client::new_sui_rpc_client(&opts.sui_rpc_url)?;

    // Publish
    print_info("Publishing ...");
    let crate::publish::PublishOutput {
        ids,
        upgrade_cap_id,
    } = crate::publish::publish_package(&mut client, &signer, compiled).await?;
    // `publish_package` does not surface its execution response, so recover
    // the publish digest from the fresh package's `previous_transaction`.
    match object_previous_transaction(&mut client, ids.package_id).await {
        Ok(digest) => print_tx_digest(&opts.sui_rpc_url, &digest),
        Err(error) => print_warning(&format!(
            "published, but could not fetch the publish tx digest: {error:#}"
        )),
    }
    print_success(&format!("package_id:      {}", ids.package_id));
    print_success(&format!("hashi_object_id: {}", ids.hashi_object_id));
    print_success(&format!("upgrade_cap_id:  {upgrade_cap_id}"));
    print_info(
        "The UpgradeCap stays in the publisher's wallet and the deploy is not yet \
         configured. Once all expected validators have registered, run `hashi launch` \
         with the chain id and guardian parameters to configure the deploy and unlock \
         genesis.",
    );

    // Write ids to hashi_ids.json
    let json = serde_json::to_string_pretty(&ids)?;
    let out_path = "hashi_ids.json";
    std::fs::write(out_path, &json)?;
    print_success(&format!("Wrote {out_path}"));

    Ok(())
}

/// Run the `launch` command – send `hashi::finish_publish` (the launch
/// switch): configure the deploy (chain id, guardian, overrides) and hand
/// the package `UpgradeCap` into on-chain custody, which unlocks genesis.
/// The initial committee forms from the validators fully registered at that
/// moment.
pub async fn run_launch(opts: LaunchOpts) -> anyhow::Result<()> {
    use sui_sdk_types::bcs::ToBcs;

    crate::init_crypto_provider();
    init_tracing(opts.verbose);

    // Resolve ids: explicit flags win, else the hashi_ids.json from publish.
    let ids: crate::config::HashiIds = match (&opts.package_id, &opts.hashi_object_id) {
        (Some(package_id), Some(hashi_object_id)) => crate::config::HashiIds {
            package_id: package_id.parse()?,
            hashi_object_id: hashi_object_id.parse()?,
        },
        (None, None) => {
            let raw = std::fs::read_to_string(&opts.hashi_ids).with_context(|| {
                format!(
                    "failed to read {} (or pass --package-id and --hashi-object-id)",
                    opts.hashi_ids.display()
                )
            })?;
            serde_json::from_str(&raw)?
        }
        _ => anyhow::bail!("--package-id and --hashi-object-id must be provided together"),
    };

    print_info(&format!("Sui RPC: {}", opts.sui_rpc_url));

    let mut client = crate::sui_rpc_client::new_sui_rpc_client(&opts.sui_rpc_url)?;

    // Pre-flight: read the launch state and who would form the initial
    // committee. No hard failures yet — status mode reports every state.
    let onchain = crate::onchain::OnchainState::new_reader(
        &opts.sui_rpc_url,
        ids,
        None,
        crate::onchain::ScrapeScope::GovernanceOnly,
    )
    .await?;
    let (launched, roster): (bool, Vec<(sui_sdk_types::Address, bool)>) = {
        let state = onchain.state();
        (
            state.hashi().config.upgrade_cap.is_some(),
            state
                .hashi()
                .committees
                .members()
                .iter()
                .map(|(address, member)| {
                    (
                        *address,
                        member.next_epoch_encryption_public_key().is_some(),
                    )
                })
                .collect(),
        )
    };

    // Stake-weight the roster: the genesis committee's security is the Sui
    // voting power it carries, not its head-count. Sui voting power sums to
    // 10_000 basis points across the active validator set.
    let voting_powers = fetch_voting_powers(&mut client).await?;
    let total_power: u64 = voting_powers.values().sum();
    let power_of = |address: &sui_sdk_types::Address| -> u64 {
        voting_powers.get(address).copied().unwrap_or(0)
    };
    let percent = |power: u64| -> f64 {
        if total_power == 0 {
            0.0
        } else {
            100.0 * power as f64 / total_power as f64
        }
    };

    print_info(&format!("Registered validators ({}):", roster.len()));
    for (address, ready) in &roster {
        let status = if !voting_powers.contains_key(address) {
            "NOT AN ACTIVE SUI VALIDATOR"
        } else if *ready {
            "ready"
        } else {
            "MISSING NEXT-EPOCH KEYS (will be excluded from the committee)"
        };
        print_info(&format!(
            "  {address}  {:6.2}% stake  {status}",
            percent(power_of(address)),
        ));
    }
    let num_ready = roster.iter().filter(|(_, ready)| *ready).count();
    let ready_power: u64 = roster
        .iter()
        .filter(|(_, ready)| *ready)
        .map(|(address, _)| power_of(address))
        .sum();
    let registered_power: u64 = roster.iter().map(|(address, _)| power_of(address)).sum();
    print_info(&format!(
        "Ready to launch: {num_ready}/{} validators, {:.2}% of total Sui voting power \
         (registered: {:.2}%)",
        roster.len(),
        percent(ready_power),
        percent(registered_power),
    ));

    if opts.status {
        // STABLE CONTRACT: the only stdout line in --status mode, parsed by
        // deployment automation (sui-operations deploy-hashi.yaml). Change
        // only in lockstep with its consumers.
        let bps = |power: u64| -> u64 { (power * 10_000).checked_div(total_power).unwrap_or(0) };
        println!(
            "LAUNCH_STATUS launched={launched} registered={} ready={num_ready} \
             ready_stake_bps={} registered_stake_bps={}",
            roster.len(),
            bps(ready_power),
            bps(registered_power),
        );
        return Ok(());
    }

    anyhow::ensure!(
        !launched,
        "the UpgradeCap is already in on-chain custody — the launch (finish_publish) \
         has already happened"
    );
    anyhow::ensure!(
        !roster.is_empty(),
        "no validators are registered yet; the genesis committee would be empty"
    );
    anyhow::ensure!(
        num_ready > 0,
        "no validator has finished key registration; genesis would stall"
    );
    if num_ready < roster.len() {
        print_warning(&format!(
            "{} of {} registered validators ({:.2}% of total Sui voting power) have not \
             finished key registration and would be excluded from the genesis committee",
            roster.len() - num_ready,
            roster.len(),
            percent(registered_power - ready_power),
        ));
    }

    // Guardian parameters are published on-chain by the launch tx (clap
    // requires them in every mode except --status).
    let bitcoin_chain_id = opts
        .bitcoin_chain_id
        .expect("required unless --status (enforced by clap)");
    let guardian_btc_public_key = opts
        .guardian_btc_public_key
        .expect("required unless --status (enforced by clap)");
    let guardian_url = opts
        .guardian_url
        .expect("required unless --status (enforced by clap)");
    let guardian_node_url = opts
        .guardian_node_url
        .expect("required unless --status (enforced by clap)");
    let btc_public_key = hex::decode(
        guardian_btc_public_key
            .strip_prefix("0x")
            .unwrap_or(&guardian_btc_public_key),
    )
    .context("Invalid hex for --guardian-btc-public-key")?;
    anyhow::ensure!(
        btc_public_key.len() == 32,
        "--guardian-btc-public-key must be 32 bytes (x-only), got {} bytes",
        btc_public_key.len(),
    );
    let guardian = crate::publish::GuardianConfig {
        url: guardian_url,
        node_url: guardian_node_url,
        btc_public_key,
    };
    let bitcoin_overrides = crate::publish::BitcoinConfigOverrides {
        confirmation_threshold: opts.bitcoin_confirmation_threshold,
        deposit_time_delay_ms: opts.bitcoin_deposit_time_delay_ms,
    };

    // The chain the launch lands on, from the fullnode itself (the RPC URL
    // defaults to mainnet). Refuse a Bitcoin chain the protocol never pairs
    // with it, and overrides it doesn't allow, before the UpgradeCap lookup
    // and the confirmation prompt; the builder's own checks only run after
    // the operator answers.
    let sui_chain_id = crate::sui_rpc_client::fetch_sui_chain_id(&mut client).await?;
    print_info(&format!("Sui chain ID: {sui_chain_id}"));
    crate::constants::check_sui_bitcoin_chain_pairing(&sui_chain_id, &bitcoin_chain_id)?;
    bitcoin_overrides.check_for_sui_chain(&sui_chain_id)?;

    // Resolve the sender (the UpgradeCap owner): a local keypair, or an
    // explicit --sender for the serialize-unsigned (multisig) path.
    let signer = opts
        .keypair
        .as_deref()
        .map(crate::keys::load_keypair_from_path)
        .transpose()?;
    let sender: sui_sdk_types::Address = match (&signer, &opts.sender) {
        (Some(signer), None) => signer.verifying_key().derive_address(),
        (None, Some(sender)) => sender.parse()?,
        (Some(_), Some(_)) => anyhow::bail!("pass either --keypair or --sender, not both"),
        (None, None) => anyhow::bail!(
            "pass --keypair, or --sender together with \
             --serialize-unsigned-transaction / --dry-run"
        ),
    };
    if signer.is_none() && !opts.serialize_unsigned && !opts.dry_run {
        anyhow::bail!(
            "--sender requires --serialize-unsigned-transaction or --dry-run \
             (no key to sign with)"
        );
    }
    print_info(&format!("Sender (UpgradeCap owner): {sender}"));

    // Locate the cap.
    let upgrade_cap_id: sui_sdk_types::Address = match &opts.upgrade_cap {
        Some(id) => id.parse()?,
        None => {
            print_info("Locating UpgradeCap among the sender's owned objects ...");
            crate::publish::find_upgrade_cap(&mut client, sender, ids.package_id).await?
        }
    };
    print_info(&format!("UpgradeCap: {upgrade_cap_id}"));

    if opts.serialize_unsigned || opts.dry_run {
        let tx = crate::publish::build_finish_publish_tx(
            &mut client,
            sender,
            &ids,
            upgrade_cap_id,
            &bitcoin_chain_id,
            &sui_chain_id,
            &guardian,
            &bitcoin_overrides,
        )
        .await?;
        if opts.serialize_unsigned {
            println!("{}", tx.to_bcs_base64()?);
        } else {
            print_info("Simulated launch transaction (hashi::finish_publish) — not executed.");
            print_tx_outcome(
                crate::sui_tx_executor::TxOutcome::Simulated {
                    sender,
                    gas_budget: tx.gas_payment.budget,
                    gas_price: tx.gas_payment.price,
                },
                &opts.sui_rpc_url,
            );
        }
        return Ok(());
    }

    if !opts.yes {
        print_info(
            "This sends hashi::finish_publish: it configures the deploy (chain id, \
             guardian) and hands the UpgradeCap into on-chain custody, UNLOCKING \
             GENESIS — the initial committee forms from the validators that are fully \
             registered right now (1 transaction).",
        );
        print_info("Use --yes / -y to skip this prompt.");
        if !confirm()? {
            print_warning("Aborted.");
            return Ok(());
        }
    }

    let signer = signer.expect("presence checked during sender resolution");
    print_info("Sending launch transaction (hashi::finish_publish) ...");
    let transaction = crate::publish::build_finish_publish_tx(
        &mut client,
        sender,
        &ids,
        upgrade_cap_id,
        &bitcoin_chain_id,
        &sui_chain_id,
        &guardian,
        &bitcoin_overrides,
    )
    .await?;
    let response =
        execute_built_tx(&mut client, &signer, transaction, "launch (finish_publish)").await?;
    print_tx_digest(&opts.sui_rpc_url, response.transaction().digest());
    print_success("finish_publish executed — genesis unlocked. Validators will now run DKG.");
    Ok(())
}

/// Active Sui validators' voting power (basis points of the 10_000 total),
/// keyed by validator address.
async fn fetch_voting_powers(
    client: &mut sui_rpc::Client,
) -> anyhow::Result<std::collections::HashMap<sui_sdk_types::Address, u64>> {
    use sui_rpc::field::FieldMaskUtil;

    let mut request = sui_rpc::proto::sui::rpc::v2::GetEpochRequest::default();
    request.read_mask = Some(sui_rpc::field::FieldMask::from_paths([
        "system_state.validators.active_validators",
    ]));
    let response = client
        .ledger_client()
        .get_epoch(request)
        .await?
        .into_inner();

    let validators = response
        .epoch
        .and_then(|epoch| epoch.system_state)
        .and_then(|system_state| system_state.validators)
        .map(|validator_set| validator_set.active_validators)
        .unwrap_or_default();

    let mut powers = std::collections::HashMap::new();
    for validator in validators {
        if let (Some(address), Some(power)) = (validator.address, validator.voting_power) {
            powers.insert(address.parse::<sui_sdk_types::Address>()?, power);
        }
    }
    Ok(powers)
}

/// Run the `register` command – register a validator on-chain.
pub async fn run_register(opts: RegisterOpts) -> anyhow::Result<()> {
    use sui_sdk_types::bcs::ToBcs;

    init_tracing(opts.verbose);

    // Load the validator config and refuse a chain pairing the protocol
    // never deploys, or Hashi ids from another chain. The config's Sui chain
    // ID is confirmed against the RPC below, as the node does at startup.
    let config = crate::config::Config::load(&opts.config)?;
    crate::constants::check_sui_bitcoin_chain_pairing(
        config.sui_chain_id(),
        config.bitcoin_chain_id(),
    )?;
    crate::constants::check_hashi_ids_for_sui_chain(config.sui_chain_id(), config.hashi_ids())?;

    // Resolve Sui RPC URL: CLI flag > config file
    let sui_rpc_url = opts
        .sui_rpc_url
        .or_else(|| config.sui_rpc.clone())
        .ok_or_else(|| {
            anyhow::anyhow!("Sui RPC URL not provided (use --sui-rpc-url or set in config file)")
        })?;

    // Parse optional operator address
    let operator_address = opts
        .operator_address
        .map(|s| s.parse::<sui_sdk_types::Address>())
        .transpose()?;

    let validator_address = config.validator_address()?;
    print_info(&format!("Validator address: {validator_address}"));
    print_info(&format!("Sui RPC: {sui_rpc_url}"));

    let mut client = crate::sui_rpc_client::new_sui_rpc_client(&sui_rpc_url)?;
    let rpc_chain_id = crate::sui_rpc_client::fetch_sui_chain_id(&mut client).await?;
    anyhow::ensure!(
        rpc_chain_id == config.sui_chain_id(),
        "Sui chain ID mismatch: config has {}, but RPC endpoint reports {rpc_chain_id}",
        config.sui_chain_id()
    );

    // Every `validator::*` entry gates on the CALLED package's
    // `assert_version_enabled`, so the calls must target a live package.
    // `hashi_ids.package_id` is the original publish id, whose entries abort
    // with `EVersionDisabled` once its version is retired; the node's own
    // startup registration already routes past it. Resolution failure is a
    // hard error, never a fallback to the original id.
    let hashi_ids = config.hashi_ids();
    let call_package = commands::resolve_latest_enabled_package(&sui_rpc_url, hashi_ids).await?;

    if opts.serialize_unsigned || opts.dry_run {
        // Build the transaction without executing: print it as base64
        // (serialize) or report the simulated gas estimate (dry-run).
        // No private key is required for either path.
        print_info("Building registration transaction ...");
        let transaction = crate::sui_tx_executor::build_register_or_update_validator_tx(
            &mut client,
            &hashi_ids,
            call_package,
            &config,
            operator_address,
            None,
            None,
            None,
        )
        .await?;

        match transaction {
            Some(tx) if opts.serialize_unsigned => {
                let tx_base64 = tx.to_bcs_base64()?;
                println!("{tx_base64}");
            }
            Some(tx) => {
                print_tx_outcome(
                    crate::sui_tx_executor::TxOutcome::Simulated {
                        sender: tx.sender,
                        gas_budget: tx.gas_payment.budget,
                        gas_price: tx.gas_payment.price,
                    },
                    &sui_rpc_url,
                );
            }
            None => print_info("Validator metadata is already up-to-date; nothing to do."),
        }
        return Ok(());
    }

    if !opts.yes {
        print_info("This will register the validator on-chain (1 transaction).");
        print_info("Use --yes / -y to skip this prompt.");
        if !confirm()? {
            print_warning("Aborted.");
            return Ok(());
        }
    }

    let signer = config.operator_private_key()?;
    let sender = signer.verifying_key().derive_address();

    print_info("Registering validator ...");
    let transaction = crate::sui_tx_executor::build_register_or_update_validator_tx(
        &mut client,
        &hashi_ids,
        call_package,
        &config,
        operator_address,
        Some(sender),
        None,
        None,
    )
    .await?;

    match transaction {
        Some(transaction) => {
            let response =
                execute_built_tx(&mut client, &signer, transaction, "register_validator").await?;
            print_tx_digest(&sui_rpc_url, response.transaction().digest());
            print_success("Validator registered/updated successfully");
        }
        None => print_info("Validator metadata is already up-to-date; nothing to do."),
    }
    Ok(())
}
