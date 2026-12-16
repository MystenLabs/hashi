// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The Sui poller: the Hashi events read from Sui, in checkpoint order, the
//! hBTC supply, and the deposit settings.
//!
//! Why it exists: the withdrawal E1 and the deposit E2 are Sui events. The
//! poller scans the checkpoints for them and gives each one its time. It
//! also reads the hBTC supply (see `hbtc_supply`) and the deposit settings.
//!
//! How it works:
//! 1. The poller starts at a checkpoint: on a first run, the one that holds
//!    the Hashi package's publish transaction; on a resume, the one the
//!    snapshot saved. Before the first poll, it checks that the node still
//!    serves the start. It sets the progress timestamp from the checkpoint
//!    before the start.
//! 2. Each poll lists the transactions that emit a monitored event, from the
//!    next checkpoint through the checkpoint the caller names, but at most
//!    `MAX_CHECKPOINTS_PER_POLL` checkpoints. The caller names the chain head
//!    it read at the tick's start. A failed range is retried,
//!    then split.
//! 3. The cursor advances through the last checkpoint the node declared
//!    complete. The transactions of later checkpoints wait for the next poll,
//!    so a checkpoint is ingested whole.
//!
//! Assumptions:
//! - Every monitored event type keeps the original package's address across
//!   upgrades.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;

use crate::rpc::PollCursor;
use anyhow::Context;
use futures::StreamExt;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::unix_millis_to_seconds;
use hashi_types::move_types::Hashi;
use hashi_types::move_types::PackageVersions;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::proto_to_timestamp_ms;
use sui_rpc::proto::sui::rpc::v2::ExecutedTransaction;
use sui_rpc::proto::sui::rpc::v2::GetCheckpointRequest;
use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;
use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;
use sui_rpc::proto::sui::rpc::v2::GetTransactionRequest;
use sui_rpc::proto::sui::rpc::v2::ListTransactionsRequest;
use sui_rpc::proto::sui::rpc::v2::Object;
use sui_rpc::proto::sui::rpc::v2::Ordering;
use sui_rpc::proto::sui::rpc::v2::QueryEndReason;
use sui_rpc::proto::sui::rpc::v2::QueryOptions;
use sui_rpc::proto::sui::rpc::v2::TransactionFilter;
use sui_rpc::proto::sui::rpc::v2::filter::transaction as tx_filter;
use sui_sdk_types::Address;
use sui_sdk_types::Digest;
use sui_sdk_types::Identifier;
use sui_sdk_types::StructTag;

use crate::config::SuiConfig;
use crate::domain::MonitorEvent;
use crate::findings::MonitorFinding;
use crate::keys::HashiBTCKeys;
use crate::time::utc_timestamp;

pub mod approval;
pub mod hbtc_supply;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const PAGE_SIZE: u32 = 1_000;
/// Checkpoints one poll scans at most. A backlog, such as a first run from
/// genesis, is walked in ranges of this size: each range fits one request
/// timeout, and its events are released before the next range is read.
const MAX_CHECKPOINTS_PER_POLL: u64 = 10_000;
const MIN_CHECKPOINTS_PER_RETRY: u64 = 25;
const MAX_RANGE_ATTEMPTS: u32 = 3;
const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(250);
/// Distance kept above a pruning node's reported oldest checkpoint: about an hour
/// of checkpoints, since the backends behind one endpoint prune unevenly.
const PRUNING_MARGIN_CHECKPOINTS: u64 = 6 * 60 * 60;

struct TransactionScan {
    transactions: Vec<ExecutedTransaction>,
    completed_checkpoint: Option<u64>,
    end_reason: QueryEndReason,
}

fn completed_checkpoint_for_scan(
    start_checkpoint: u64,
    end_checkpoint: u64,
    end_reason: QueryEndReason,
    watermark_checkpoint: Option<u64>,
) -> anyhow::Result<Option<u64>> {
    anyhow::ensure!(
        start_checkpoint < end_checkpoint,
        "empty Sui transaction checkpoint range"
    );
    let completed_checkpoint = match end_reason {
        QueryEndReason::CheckpointBound => end_checkpoint - 1,
        QueryEndReason::LedgerTip if watermark_checkpoint.is_none() => return Ok(None),
        _ => watermark_checkpoint.context(format!(
            "Sui transaction scan ended with {end_reason:?} without a completion watermark"
        ))?,
    };
    anyhow::ensure!(
        completed_checkpoint < end_checkpoint,
        "Sui transaction scan watermark checkpoint {completed_checkpoint} is outside requested range ending at {end_checkpoint}"
    );
    Ok((completed_checkpoint >= start_checkpoint).then_some(completed_checkpoint))
}

/// A Sui v2 gRPC client for `config`, with `REQUEST_TIMEOUT` on every request.
fn connect(config: &SuiConfig) -> anyhow::Result<sui_rpc::Client> {
    let client = sui_rpc::Client::new(&config.rpc_url)
        .with_context(|| format!("invalid Sui RPC URL {}", config.rpc_url))?
        .request_layer(tower::timeout::TimeoutLayer::new(REQUEST_TIMEOUT));
    Ok(client)
}

/// The bridge's genesis on Sui: the transaction that published the original
/// Hashi package. No Hashi event precedes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Genesis {
    /// The checkpoint that holds the publish transaction.
    pub checkpoint: u64,
    /// The time of that checkpoint.
    pub timestamp: UnixSeconds,
}

/// The genesis of the Hashi package in `config`.
pub async fn package_genesis(config: &SuiConfig) -> anyhow::Result<Genesis> {
    let mut client = connect(config)?;
    publish_genesis(&mut client, config.package_id()).await
}

/// The checkpoint and time of the transaction that published `package_id`.
/// The package object is immutable, so its previous transaction is its publish.
async fn publish_genesis(
    client: &mut sui_rpc::Client,
    package_id: Address,
) -> anyhow::Result<Genesis> {
    let request = GetObjectRequest::new(&package_id)
        .with_read_mask(FieldMask::from_paths(["previous_transaction"]));
    let publish_digest = client
        .ledger_client()
        .get_object(request)
        .await
        .with_context(|| format!("failed to fetch Hashi package {package_id}"))?
        .into_inner()
        .object
        .with_context(|| format!("Sui GetObject response is missing package {package_id}"))?
        .previous_transaction
        .with_context(|| format!("Hashi package {package_id} is missing previous_transaction"))?;
    let digest = Digest::from_str(&publish_digest).with_context(|| {
        format!("invalid publish transaction digest {publish_digest} of Hashi package {package_id}")
    })?;
    let request = GetTransactionRequest::new(&digest)
        .with_read_mask(FieldMask::from_paths(["checkpoint", "timestamp"]));
    let transaction = client
        .ledger_client()
        .get_transaction(request)
        .await
        .with_context(|| format!("failed to fetch the publish transaction of Hashi package {package_id}"))?
        .into_inner()
        .transaction
        .with_context(|| format!("Sui GetTransaction response is missing the publish transaction of Hashi package {package_id}"))?;
    let checkpoint = transaction.checkpoint.with_context(|| {
        format!("publish transaction of Hashi package {package_id} is missing checkpoint")
    })?;
    let timestamp = transaction.timestamp.with_context(|| {
        format!("publish transaction of Hashi package {package_id} is missing timestamp")
    })?;
    let timestamp_ms = proto_to_timestamp_ms(timestamp).with_context(|| {
        format!("invalid publish transaction timestamp of Hashi package {package_id}")
    })?;
    Ok(Genesis {
        checkpoint,
        timestamp: unix_millis_to_seconds(timestamp_ms),
    })
}

/// Hashi's Bitcoin confirmation threshold and deposit delay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HashiSettings {
    /// `bitcoin_confirmation_threshold`: the confirmations the committee
    /// waits for. It is 6 when unset, as in the Hashi node.
    pub confirmation_threshold: u64,
    /// `bitcoin_deposit_time_delay_ms` in seconds: the minimum time from a
    /// deposit approval to its mint. Move's `init` sets 10 minutes.
    pub deposit_delay_secs: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingsRead {
    pub settings: HashiSettings,
    pub version: u64,
}

/// Read `HashiSettings` from the Hashi object. Fail unless the object's
/// type is from `package_id`: the event filter uses that id, so a wrong one
/// reads no events.
async fn read_settings_object(
    client: &mut sui_rpc::Client,
    package_id: Address,
    hashi_object_id: Address,
) -> anyhow::Result<SettingsRead> {
    let request = GetObjectRequest::new(&hashi_object_id).with_read_mask(FieldMask::from_paths([
        Object::path_builder().object_type(),
        Object::path_builder().contents().finish(),
        Object::path_builder().version(),
    ]));
    let object = client
        .ledger_client()
        .get_object(request)
        .await
        .with_context(|| format!("failed to fetch the Hashi object {hashi_object_id}"))?
        .into_inner()
        .object
        .with_context(|| {
            format!("Sui GetObject response is missing the Hashi object {hashi_object_id}")
        })?;
    let expected_type = StructTag::new(
        package_id,
        Identifier::from_static("hashi"),
        Identifier::from_static("Hashi"),
        vec![],
    )
    .to_string();
    anyhow::ensure!(
        object.object_type() == expected_type,
        "the Hashi object {hashi_object_id} has type {}, not {expected_type}; \
         sui.package_id must be the package that defines it",
        object.object_type(),
    );
    let hashi: Hashi = object
        .contents()
        .deserialize()
        .with_context(|| format!("failed to decode the Hashi object {hashi_object_id}"))?;
    let version = object.version.with_context(|| {
        format!(
            "Sui GetObject response is missing the version of the Hashi object {hashi_object_id}"
        )
    })?;
    Ok(SettingsRead {
        settings: HashiSettings {
            confirmation_threshold: hashi.config.get_u64("bitcoin_confirmation_threshold", 6),
            deposit_delay_secs: unix_millis_to_seconds(
                hashi
                    .config
                    .get_u64("bitcoin_deposit_time_delay_ms", 10 * 60 * 1_000),
            ),
        },
        version,
    })
}

/// What one Sui poll read: the events of the new range, and the findings of
/// events that failed a check.
pub struct SuiPoll {
    pub events: Vec<MonitorEvent>,
    pub findings: Vec<MonitorFinding>,
}

pub struct SuiPoller {
    /// Sui v2 gRPC client used for checkpoint, transaction and object requests.
    client: sui_rpc::Client,
    /// Deployed package versions used to identify Hashi event and object types.
    package_versions: PackageVersions,
    /// The keys every bridge address derives from.
    hashi_btc_keys: HashiBTCKeys,
    /// Original Hashi package used to construct server-side transaction filters.
    package_id: String,
    /// The time of the last checkpoint scanned. `ensure_start_is_served`
    /// sets it for the start.
    last_read_checkpoint_timestamp: UnixSeconds,
    /// The first checkpoint not yet scanned.
    next_checkpoint: u64,
    /// Hashi's `TreasuryCap<BTC>`. `find_hbtc_treasury_cap` sets it.
    hbtc_treasury_cap_id: Address,
    /// The Hashi object's version after the newest transaction read in this
    /// run. Every monitored event comes from a transaction that writes it.
    newest_hashi_version: u64,
    /// Whether a transaction read without a lamport version was logged.
    logged_missing_lamport_version: bool,
}

impl PollCursor for SuiPoller {
    type Position = u64;

    fn read_until(&self) -> UnixSeconds {
        self.last_read_checkpoint_timestamp
    }

    fn next_item_to_poll(&self) -> Self::Position {
        self.next_checkpoint
    }
}

impl SuiPoller {
    /// A poller whose scan starts at checkpoint `start`.
    pub fn new(
        config: &SuiConfig,
        hashi_btc_keys: HashiBTCKeys,
        start: u64,
    ) -> anyhow::Result<Self> {
        let package_id = config.package_id();

        let package_versions = PackageVersions::new(BTreeMap::from([(1, package_id)]));

        Ok(Self {
            client: connect(config)?,
            package_versions,
            hashi_btc_keys,
            package_id: package_id.to_string(),
            last_read_checkpoint_timestamp: 0,
            next_checkpoint: start,
            hbtc_treasury_cap_id: Address::ZERO,
            newest_hashi_version: 0,
            logged_missing_lamport_version: false,
        })
    }

    pub fn newest_hashi_version(&self) -> u64 {
        self.newest_hashi_version
    }

    pub async fn read_settings(
        &mut self,
        hashi_object_id: Address,
    ) -> anyhow::Result<SettingsRead> {
        let package_id = Address::from_str(&self.package_id)
            .with_context(|| format!("invalid Hashi package ID {}", self.package_id))?;
        read_settings_object(&mut self.client, package_id, hashi_object_id).await
    }

    /// The newest checkpoint the node serves.
    pub async fn latest_checkpoint(&mut self) -> anyhow::Result<u64> {
        Ok(self.checkpoint_range().await?.1)
    }

    /// Scan up to checkpoint `up_to`, inclusive, but at most
    /// `MAX_CHECKPOINTS_PER_POLL` checkpoints.
    ///
    /// The progress timestamp advances only through `watermark.checkpoint`, which
    /// is the inclusive boundary that `ListTransactions` reports as fully
    /// covered. Each transaction's nested events provide the Hashi payloads.
    /// The Sui SDK handles item and scan limits, resumable scans,
    /// and retryable partial streams. A terminal failure discards the partial
    /// range; that range is retried and may be split. Return `None` when the
    /// cursor does not move.
    pub async fn poll(&mut self, up_to: u64) -> anyhow::Result<Option<SuiPoll>> {
        let start_checkpoint = self.next_checkpoint;
        if start_checkpoint > up_to {
            return Ok(None);
        }
        // A backlog is scanned in bounded ranges. The caller polls again while
        // the cursor advances, so the rest follows in the next polls.
        let mut end_checkpoint = up_to
            .saturating_add(1)
            .min(start_checkpoint.saturating_add(MAX_CHECKPOINTS_PER_POLL));

        let mut range_attempt = 0u32;
        let scan = loop {
            let scan = tokio::time::timeout(
                REQUEST_TIMEOUT,
                self.list_transactions_in_range(start_checkpoint, end_checkpoint),
            )
            .await
            .context("Sui transaction scan timed out")
            .and_then(|result| result);
            match scan {
                Ok(transactions) => break transactions,
                Err(error) if range_attempt + 1 < MAX_RANGE_ATTEMPTS => {
                    let delay = INITIAL_RETRY_DELAY.saturating_mul(1 << range_attempt);
                    range_attempt += 1;
                    tracing::warn!(
                        start_checkpoint,
                        end_checkpoint,
                        range_attempt,
                        ?delay,
                        ?error,
                        "Sui transaction scan failed; retrying range"
                    );
                    tokio::time::sleep(delay).await;
                }
                Err(error) => {
                    let checkpoint_count = end_checkpoint.saturating_sub(start_checkpoint);
                    if checkpoint_count <= MIN_CHECKPOINTS_PER_RETRY {
                        return Err(error).context("Sui transaction scan failed after retries");
                    }
                    end_checkpoint = start_checkpoint + checkpoint_count / 2;
                    tracing::warn!(
                        start_checkpoint,
                        end_checkpoint,
                        ?error,
                        "Sui transaction scan failed after retries; retrying a smaller range"
                    );
                    range_attempt = 0;
                }
            }
        };

        let Some(completed_checkpoint) = completed_checkpoint_for_scan(
            start_checkpoint,
            end_checkpoint,
            scan.end_reason,
            scan.completed_checkpoint,
        )?
        else {
            return Ok(None);
        };

        let mut events = Vec::with_capacity(scan.transactions.len());
        let mut findings = Vec::new();
        for transaction in scan.transactions {
            let checkpoint = transaction
                .checkpoint
                .context("filtered Sui transaction is missing checkpoint")?;
            // A LedgerTip response can include transactions from a checkpoint
            // that its watermark does not yet declare complete. Leave those
            // transactions for the next poll so the checkpoint is ingested
            // atomically and cannot be skipped as indexing catches up.
            if checkpoint > completed_checkpoint {
                continue;
            }
            match transaction
                .effects
                .as_ref()
                .and_then(|effects| effects.lamport_version)
            {
                Some(version) => self.newest_hashi_version = self.newest_hashi_version.max(version),
                None if !self.logged_missing_lamport_version => {
                    self.logged_missing_lamport_version = true;
                    tracing::warn!(
                        checkpoint,
                        "Sui returned a transaction with no lamport version; settings reads are not checked against such transactions"
                    );
                }
                None => {}
            }
            self.parse_transaction(transaction, &mut events, &mut findings)?;
        }

        let scanned_through_timestamp = self.checkpoint_timestamp(completed_checkpoint).await?;
        self.next_checkpoint = completed_checkpoint.saturating_add(1);
        self.last_read_checkpoint_timestamp = self
            .last_read_checkpoint_timestamp
            .max(scanned_through_timestamp);
        tracing::info!(
            start_checkpoint,
            end_checkpoint,
            completed_checkpoint,
            end_reason = ?scan.end_reason,
            last_read_checkpoint_timestamp = %utc_timestamp(self.last_read_checkpoint_timestamp),
            events = events.len(),
            findings = findings.len(),
            "completed Sui event range"
        );
        Ok(Some(SuiPoll { events, findings }))
    }

    /// Verify that the node retains the required history.
    /// Set `last_read_checkpoint_timestamp` from the checkpoint before `next_checkpoint`.
    pub async fn ensure_start_is_served(&mut self) -> anyhow::Result<()> {
        let (lowest, _) = self.checkpoint_range().await?;
        let previous = self.next_checkpoint.saturating_sub(1);
        anyhow::ensure!(
            lowest == 0 || lowest.saturating_add(PRUNING_MARGIN_CHECKPOINTS) <= previous,
            "the Sui node has pruned checkpoint {previous}, which the scan from checkpoint {} needs: it serves from {lowest}. Use a Sui node that keeps the history from there",
            self.next_checkpoint,
        );
        self.last_read_checkpoint_timestamp = self.checkpoint_timestamp(previous).await?;
        Ok(())
    }

    /// The oldest and the newest checkpoint the node serves. The oldest is 0
    /// unless the node prunes.
    async fn checkpoint_range(&mut self) -> anyhow::Result<(u64, u64)> {
        let service_info = self
            .client
            .ledger_client()
            .get_service_info(GetServiceInfoRequest::default())
            .await
            .context("failed to fetch Sui service info")?
            .into_inner();
        let latest = service_info
            .checkpoint_height
            .context("Sui service info is missing checkpoint_height")?;
        Ok((
            service_info.lowest_available_checkpoint.unwrap_or(0),
            latest,
        ))
    }

    /// The timestamp of checkpoint `sequence_number`, read from the node.
    async fn checkpoint_timestamp(&mut self, sequence_number: u64) -> anyhow::Result<UnixSeconds> {
        let request = GetCheckpointRequest::by_sequence_number(sequence_number).with_read_mask(
            FieldMask::from_paths(["sequence_number", "summary.timestamp"]),
        );
        let checkpoint = self
            .client
            .ledger_client()
            .get_checkpoint(request)
            .await
            .context("failed to fetch Sui checkpoint")?
            .into_inner()
            .checkpoint
            .context("missing Sui checkpoint")?;
        let actual_sequence = checkpoint
            .sequence_number
            .context("Sui checkpoint is missing sequence_number")?;
        let timestamp = checkpoint
            .summary
            .and_then(|summary| summary.timestamp)
            .context("Sui checkpoint is missing summary.timestamp")?;
        let timestamp_ms =
            proto_to_timestamp_ms(timestamp).context("invalid Sui checkpoint timestamp")?;
        let timestamp_secs = unix_millis_to_seconds(timestamp_ms);
        anyhow::ensure!(
            actual_sequence == sequence_number,
            "requested Sui checkpoint {sequence_number}, received {actual_sequence}"
        );
        Ok(timestamp_secs)
    }

    async fn list_transactions_in_range(
        &mut self,
        start_checkpoint: u64,
        end_checkpoint: u64,
    ) -> anyhow::Result<TransactionScan> {
        if start_checkpoint >= end_checkpoint {
            anyhow::bail!("empty Sui transaction checkpoint range");
        }

        let request = ListTransactionsRequest::default()
            .with_read_mask(FieldMask::from_paths([
                "checkpoint",
                "effects.lamport_version",
                "events.events.event_type",
                "events.events.contents",
            ]))
            .with_start_checkpoint(start_checkpoint)
            .with_end_checkpoint(end_checkpoint)
            .with_filter(self.transaction_filter())
            .with_options(
                QueryOptions::default()
                    .with_limit(PAGE_SIZE)
                    .with_ordering(Ordering::Ascending),
            );
        let stream = self.client.list_transactions(request);
        futures::pin_mut!(stream);

        let mut all_transactions = Vec::new();
        let mut completed_checkpoint = None;
        let mut end_reason = None;
        tracing::info!(
            start_checkpoint,
            end_checkpoint,
            "starting Sui transaction scan"
        );

        while let Some(frame) = stream.next().await {
            // The SDK validates watermarks and transparently resumes page
            // limits and retryable partial streams before yielding frames.
            let frame = frame.context("Sui ListTransactions stream failed")?;
            if let Some(checkpoint) = frame
                .watermark
                .as_ref()
                .and_then(|watermark| watermark.checkpoint)
            {
                completed_checkpoint = Some(checkpoint);
            }
            if let Some(transaction) = frame.transaction {
                all_transactions.push(transaction);
            }
            if let Some(end) = frame.end {
                end_reason = end
                    .reason
                    .and_then(|reason| QueryEndReason::try_from(reason).ok());
            }
        }

        Ok(TransactionScan {
            transactions: all_transactions,
            completed_checkpoint,
            end_reason: end_reason.context("Sui ListTransactions ended without QueryEnd")?,
        })
    }

    fn transaction_filter(&self) -> TransactionFilter {
        let event_types = [
            format!(
                "{}::withdrawal_queue::WithdrawalPickedForProcessing",
                self.package_id
            ),
            format!("{}::deposit::DepositApproved", self.package_id),
            format!("{}::deposit::DepositRequested", self.package_id),
        ];
        TransactionFilter::any(event_types.into_iter().map(tx_filter::event_type))
    }

    /// Parse the monitored events of one transaction into `events`. An event
    /// that fails a check adds its findings to `findings` instead.
    fn parse_transaction(
        &self,
        transaction: ExecutedTransaction,
        events: &mut Vec<MonitorEvent>,
        findings: &mut Vec<MonitorFinding>,
    ) -> anyhow::Result<()> {
        let sui_events = transaction
            .events
            .context("filtered Sui transaction is missing events")?
            .events;

        for sui_event in sui_events {
            approval::parse_event(
                &self.package_versions,
                &self.hashi_btc_keys,
                sui_event,
                events,
                findings,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use super::approval::tests::PACKAGE_ID;
    use super::approval::tests::WID;
    use super::approval::tests::approval_tx;
    use super::approval::tests::deposit_requested_event;
    use super::approval::tests::withdrawal_transaction;
    use super::*;
    use crate::domain::MonitorWithdrawalEvent;
    use crate::domain::WithdrawalEventType;
    use crate::test_utils::test_hashi_btc_keys;
    use hashi_types::move_types::ConfigValue;

    use std::sync::Arc;
    use std::sync::Mutex;

    use sui_rpc::proto::sui::rpc::v2::Bcs;
    use sui_rpc::proto::sui::rpc::v2::Checkpoint;
    use sui_rpc::proto::sui::rpc::v2::CheckpointSummary;
    use sui_rpc::proto::sui::rpc::v2::GetCheckpointResponse;
    use sui_rpc::proto::sui::rpc::v2::GetObjectResponse;
    use sui_rpc::proto::sui::rpc::v2::GetServiceInfoResponse;
    use sui_rpc::proto::sui::rpc::v2::GetTransactionResponse;
    use sui_rpc::proto::sui::rpc::v2::LedgerPosition;
    use sui_rpc::proto::sui::rpc::v2::ListTransactionsResponse;
    use sui_rpc::proto::sui::rpc::v2::QueryEnd;
    use sui_rpc::proto::sui::rpc::v2::TransactionEffects;
    use sui_rpc::proto::sui::rpc::v2::TransactionEvents;
    use sui_rpc::proto::sui::rpc::v2::Watermark;
    use sui_rpc::proto::sui::rpc::v2::get_checkpoint_request::CheckpointId;
    use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerService;
    use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerServiceServer;
    use sui_rpc::proto::timestamp_ms_to_proto;

    /// Checkpoints `lowest..=head`, one a second from `GENESIS_SECS`. Like a pruning
    /// fullnode, it reports `lowest` and answers older checkpoints with `NotFound`.
    #[derive(Clone)]
    struct PrunedLedger {
        lowest: u64,
        head: u64,
    }

    const GENESIS_SECS: UnixSeconds = 1_700_000_000;

    #[tonic::async_trait]
    impl LedgerService for PrunedLedger {
        async fn get_service_info(
            &self,
            _: tonic::Request<GetServiceInfoRequest>,
        ) -> Result<tonic::Response<GetServiceInfoResponse>, tonic::Status> {
            let mut info = GetServiceInfoResponse::default();
            info.checkpoint_height = Some(self.head);
            info.timestamp = Some(timestamp_ms_to_proto((GENESIS_SECS + self.head) * 1_000));
            info.lowest_available_checkpoint = Some(self.lowest);
            Ok(tonic::Response::new(info))
        }

        async fn get_checkpoint(
            &self,
            request: tonic::Request<GetCheckpointRequest>,
        ) -> Result<tonic::Response<GetCheckpointResponse>, tonic::Status> {
            let Some(CheckpointId::SequenceNumber(sequence)) = request.into_inner().checkpoint_id
            else {
                return Err(tonic::Status::invalid_argument(
                    "expected a sequence number",
                ));
            };
            if !(self.lowest..=self.head).contains(&sequence) {
                return Err(tonic::Status::not_found("pruned"));
            }
            let mut summary = CheckpointSummary::default();
            summary.timestamp = Some(timestamp_ms_to_proto((GENESIS_SECS + sequence) * 1_000));
            let mut checkpoint = Checkpoint::default();
            checkpoint.sequence_number = Some(sequence);
            checkpoint.summary = Some(summary);
            let mut response = GetCheckpointResponse::default();
            response.checkpoint = Some(checkpoint);
            Ok(tonic::Response::new(response))
        }
    }

    /// A ledger holding the package `PACKAGE_ID`, published by the transaction
    /// `PUBLISH_DIGEST` at `PUBLISH_SECS`. Each `None` leaves that field out.
    #[derive(Clone)]
    struct PublishedPackageLedger {
        previous_transaction: Option<String>,
        timestamp: Option<UnixSeconds>,
    }

    const PUBLISH_DIGEST: &str = "11111111111111111111111111111111";
    const PUBLISH_CHECKPOINT: u64 = 4_200;
    const PUBLISH_SECS: UnixSeconds = 1_690_000_000;

    #[tonic::async_trait]
    impl LedgerService for PublishedPackageLedger {
        async fn get_object(
            &self,
            request: tonic::Request<GetObjectRequest>,
        ) -> Result<tonic::Response<GetObjectResponse>, tonic::Status> {
            if request.into_inner().object_id != Some(PACKAGE_ID.to_string()) {
                return Err(tonic::Status::not_found("no such object"));
            }
            let mut object = Object::default();
            object.previous_transaction = self.previous_transaction.clone();
            Ok(tonic::Response::new(GetObjectResponse::new(object)))
        }

        async fn get_transaction(
            &self,
            request: tonic::Request<GetTransactionRequest>,
        ) -> Result<tonic::Response<GetTransactionResponse>, tonic::Status> {
            if request.into_inner().digest.as_deref() != Some(PUBLISH_DIGEST) {
                return Err(tonic::Status::not_found("no such transaction"));
            }
            let mut transaction = ExecutedTransaction::default();
            transaction.checkpoint = Some(PUBLISH_CHECKPOINT);
            transaction.timestamp = self
                .timestamp
                .map(|seconds| timestamp_ms_to_proto(seconds * 1_000));
            Ok(tonic::Response::new(GetTransactionResponse::new(
                transaction,
            )))
        }
    }

    /// A ledger whose every object has the type `object_type` and no contents.
    struct TypedObjectLedger {
        object_type: String,
    }

    #[tonic::async_trait]
    impl LedgerService for TypedObjectLedger {
        async fn get_object(
            &self,
            _request: tonic::Request<GetObjectRequest>,
        ) -> Result<tonic::Response<GetObjectResponse>, tonic::Status> {
            let mut object = Object::default();
            object.object_type = Some(self.object_type.clone());
            Ok(tonic::Response::new(GetObjectResponse::new(object)))
        }
    }

    /// Serve `ledger` on a local port and return the config that reaches it.
    async fn serve(ledger: impl LedgerService) -> SuiConfig {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            let result = listener.accept().await.map(|(stream, _)| stream);
            Some((result, listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(LedgerServiceServer::new(ledger))
                .serve_with_incoming(incoming),
        );
        SuiConfig {
            rpc_url: format!("http://{addr}"),
            package_id: Some(PACKAGE_ID),
        }
    }

    async fn poller_for(ledger: impl LedgerService) -> SuiPoller {
        let config = serve(ledger).await;
        SuiPoller::new(&config, test_hashi_btc_keys(), 0).unwrap()
    }

    #[tokio::test]
    async fn the_genesis_is_the_checkpoint_and_time_of_the_publish_transaction() {
        let config = serve(PublishedPackageLedger {
            previous_transaction: Some(PUBLISH_DIGEST.to_string()),
            timestamp: Some(PUBLISH_SECS),
        })
        .await;

        assert_eq!(
            package_genesis(&config).await.unwrap(),
            Genesis {
                checkpoint: PUBLISH_CHECKPOINT,
                timestamp: PUBLISH_SECS,
            }
        );
    }

    #[tokio::test]
    async fn a_hashi_object_from_another_package_is_refused() {
        let other_package = format!("0x{}", "22".repeat(32));
        let mut poller = poller_for(TypedObjectLedger {
            object_type: format!("{other_package}::hashi::Hashi"),
        })
        .await;

        let error = poller
            .read_settings(Address::ZERO)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("sui.package_id"), "{error}");
    }

    #[tokio::test]
    async fn a_package_without_a_previous_transaction_is_an_error() {
        let config = serve(PublishedPackageLedger {
            previous_transaction: None,
            timestamp: Some(PUBLISH_SECS),
        })
        .await;

        let error = format!("{:#}", package_genesis(&config).await.unwrap_err());

        assert!(
            error.contains(&format!(
                "Hashi package {PACKAGE_ID} is missing previous_transaction"
            )),
            "{error}"
        );
    }

    /// The Hashi approval of `withdrawal_transaction(WID)`.
    pub fn hashi_approval() -> MonitorWithdrawalEvent {
        let txn = withdrawal_transaction(WID);
        MonitorWithdrawalEvent {
            event_type: WithdrawalEventType::E1HashiApproved,
            wid: WID,
            timestamp_secs: unix_millis_to_seconds(txn.created_timestamp_ms),
            btc_txid: txn.txid.into(),
            tx: approval_tx(&txn),
        }
    }

    /// A poller checked through `last_read_checkpoint_timestamp`. No Sui node serves it.
    pub fn poller_scanned(last_read_checkpoint_timestamp: UnixSeconds) -> SuiPoller {
        let config = SuiConfig {
            rpc_url: "http://127.0.0.1:9".to_string(),
            package_id: Some(PACKAGE_ID),
        };
        let mut poller = SuiPoller::new(&config, test_hashi_btc_keys(), 0).unwrap();
        poller.last_read_checkpoint_timestamp = last_read_checkpoint_timestamp;
        poller
    }

    #[test]
    fn ledger_tip_only_advances_through_watermark() {
        let completed =
            completed_checkpoint_for_scan(100, 111, QueryEndReason::LedgerTip, Some(109)).unwrap();

        assert_eq!(completed, Some(109));
    }

    #[test]
    fn ledger_tip_without_newly_completed_checkpoint_does_not_advance() {
        let completed =
            completed_checkpoint_for_scan(110, 111, QueryEndReason::LedgerTip, Some(109)).unwrap();

        assert_eq!(completed, None);
    }

    #[test]
    fn checkpoint_bound_advances_through_requested_range() {
        for watermark in [None, Some(109), Some(110)] {
            assert_eq!(
                completed_checkpoint_for_scan(
                    100,
                    111,
                    QueryEndReason::CheckpointBound,
                    watermark,
                )
                .unwrap(),
                Some(110)
            );
        }
    }

    /// A poller over `PrunedLedger` whose scan starts at checkpoint `start`.
    async fn pruned_poller_starting_at(start: u64) -> SuiPoller {
        let config = serve(PrunedLedger {
            lowest: 100_000,
            head: 200_000,
        })
        .await;
        SuiPoller::new(&config, test_hashi_btc_keys(), start).unwrap()
    }

    #[tokio::test]
    async fn a_served_start_sets_progress_to_the_previous_checkpoint_time() {
        let mut poller = pruned_poller_starting_at(130_000).await;

        poller.ensure_start_is_served().await.unwrap();

        assert_eq!(poller.next_item_to_poll(), 130_000);
        assert_eq!(poller.read_until(), GENESIS_SECS + 129_999);
    }

    #[tokio::test]
    async fn a_start_at_or_near_the_pruned_history_fails() {
        // Below the oldest checkpoint, and inside the margin above it.
        for start in [50_000, 100_000 + PRUNING_MARGIN_CHECKPOINTS] {
            let mut poller = pruned_poller_starting_at(start).await;

            let error = format!("{:#}", poller.ensure_start_is_served().await.unwrap_err());

            assert!(error.contains("has pruned checkpoint"), "{error}");
        }
    }

    /// `PrunedLedger`'s checkpoints, plus a `ListTransactions` that records each
    /// requested range and answers it with no transactions, up to its bound.
    /// The final frame resumes at the start of `end_checkpoint`, the exclusive
    /// bound, as sui 1.84 and later report it in `cursor_position`.
    #[derive(Clone)]
    struct ScanningLedger {
        checkpoints: PrunedLedger,
        ranges: Arc<Mutex<Vec<(u64, u64)>>>,
    }

    #[tonic::async_trait]
    impl LedgerService for ScanningLedger {
        async fn get_service_info(
            &self,
            request: tonic::Request<GetServiceInfoRequest>,
        ) -> Result<tonic::Response<GetServiceInfoResponse>, tonic::Status> {
            self.checkpoints.get_service_info(request).await
        }

        async fn get_checkpoint(
            &self,
            request: tonic::Request<GetCheckpointRequest>,
        ) -> Result<tonic::Response<GetCheckpointResponse>, tonic::Status> {
            self.checkpoints.get_checkpoint(request).await
        }

        async fn list_transactions(
            &self,
            request: tonic::Request<ListTransactionsRequest>,
        ) -> Result<
            tonic::Response<tonic::codegen::BoxStream<ListTransactionsResponse>>,
            tonic::Status,
        > {
            let request = request.into_inner();
            let (start, end) = (
                request.start_checkpoint.unwrap_or(0),
                request.end_checkpoint.unwrap_or(0),
            );
            self.ranges.lock().unwrap().push((start, end));
            let mut watermark = Watermark::default();
            watermark.cursor = Some(b"bound".to_vec().into());
            watermark.checkpoint = Some(end - 1);
            watermark.cursor_position = Some(
                LedgerPosition::default()
                    .with_checkpoint(end)
                    .with_transaction_index(0),
            );
            let mut query_end = QueryEnd::default();
            query_end.reason = Some(QueryEndReason::CheckpointBound as i32);
            let mut frame = ListTransactionsResponse::default();
            frame.watermark = Some(watermark);
            frame.end = Some(query_end);
            Ok(tonic::Response::new(Box::pin(futures::stream::once(
                async { Ok(frame) },
            ))))
        }
    }

    struct HashiLedger {
        reads: Vec<(u64, u64)>,
        served: std::sync::atomic::AtomicUsize,
    }

    #[tonic::async_trait]
    impl LedgerService for HashiLedger {
        async fn get_object(
            &self,
            request: tonic::Request<GetObjectRequest>,
        ) -> Result<tonic::Response<GetObjectResponse>, tonic::Status> {
            let wants_version = request
                .into_inner()
                .read_mask
                .is_some_and(|mask| mask.paths.iter().any(|path| path == "version"));
            let served = self
                .served
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (version, confirmation_threshold) = self.reads[served.min(self.reads.len() - 1)];
            let bag = (Address::ZERO, 0u64);
            let config = vec![(
                "bitcoin_confirmation_threshold".to_string(),
                ConfigValue::U64(confirmation_threshold),
            )];
            let hashi = (
                Address::ZERO,
                (bag, bag, 0u64, bag, None::<u64>, Vec::<u8>::new()),
                config,
                Vec::<(String, ConfigValue)>::new(),
                (Vec::<u64>::new(), None::<u64>),
                bag,
                (bag, bag),
                bag,
                0u64,
            );
            let mut object = Object::default();
            object.object_type = Some(
                StructTag::new(
                    PACKAGE_ID,
                    Identifier::from_static("hashi"),
                    Identifier::from_static("Hashi"),
                    vec![],
                )
                .to_string(),
            );
            object.contents = Some(Bcs::serialize(&hashi).unwrap());
            object.version = wants_version.then_some(version);
            Ok(tonic::Response::new(GetObjectResponse::new(object)))
        }
    }

    pub async fn poller_serving_hashi(
        reads: Vec<(u64, u64)>,
        newest_hashi_version: u64,
    ) -> SuiPoller {
        let mut poller = poller_for(HashiLedger {
            reads,
            served: Default::default(),
        })
        .await;
        poller.newest_hashi_version = newest_hashi_version;
        poller
    }

    #[tokio::test]
    async fn a_settings_read_carries_the_hashi_objects_version() {
        let mut poller = poller_serving_hashi(vec![(10, 3)], 0).await;

        assert_eq!(
            poller.read_settings(Address::ZERO).await.unwrap(),
            SettingsRead {
                settings: HashiSettings {
                    confirmation_threshold: 3,
                    deposit_delay_secs: 600,
                },
                version: 10,
            }
        );
    }

    #[derive(Clone)]
    struct RequestLedger {
        checkpoints: PrunedLedger,
        request_checkpoint: u64,
        lamport_version: u64,
    }

    #[tonic::async_trait]
    impl LedgerService for RequestLedger {
        async fn get_service_info(
            &self,
            request: tonic::Request<GetServiceInfoRequest>,
        ) -> Result<tonic::Response<GetServiceInfoResponse>, tonic::Status> {
            self.checkpoints.get_service_info(request).await
        }

        async fn get_checkpoint(
            &self,
            request: tonic::Request<GetCheckpointRequest>,
        ) -> Result<tonic::Response<GetCheckpointResponse>, tonic::Status> {
            self.checkpoints.get_checkpoint(request).await
        }

        async fn list_transactions(
            &self,
            request: tonic::Request<ListTransactionsRequest>,
        ) -> Result<
            tonic::Response<tonic::codegen::BoxStream<ListTransactionsResponse>>,
            tonic::Status,
        > {
            let request = request.into_inner();
            let end = request.end_checkpoint.unwrap_or(0);
            let wants_lamport_version = request.read_mask.is_some_and(|mask| {
                mask.paths
                    .iter()
                    .any(|path| path == "effects.lamport_version")
            });
            let mut events = TransactionEvents::default();
            events.events = vec![deposit_requested_event(&withdrawal_transaction(WID), 1_000)];
            let mut transaction = ExecutedTransaction::default();
            transaction.checkpoint = Some(self.request_checkpoint);
            transaction.events = Some(events);
            if wants_lamport_version {
                let mut effects = TransactionEffects::default();
                effects.lamport_version = Some(self.lamport_version);
                transaction.effects = Some(effects);
            }
            let mut item_watermark = Watermark::default();
            item_watermark.cursor = Some(b"item".to_vec().into());
            item_watermark.cursor_position = Some(
                LedgerPosition::default()
                    .with_checkpoint(self.request_checkpoint)
                    .with_transaction_index(1),
            );
            let mut item = ListTransactionsResponse::default();
            item.transaction = Some(transaction);
            item.watermark = Some(item_watermark);
            let mut end_watermark = Watermark::default();
            end_watermark.cursor = Some(b"bound".to_vec().into());
            end_watermark.checkpoint = Some(end - 1);
            end_watermark.cursor_position = Some(
                LedgerPosition::default()
                    .with_checkpoint(end)
                    .with_transaction_index(0),
            );
            let mut query_end = QueryEnd::default();
            query_end.reason = Some(QueryEndReason::CheckpointBound as i32);
            let mut bound = ListTransactionsResponse::default();
            bound.watermark = Some(end_watermark);
            bound.end = Some(query_end);
            Ok(tonic::Response::new(Box::pin(futures::stream::iter([
                Ok(item),
                Ok(bound),
            ]))))
        }
    }

    #[tokio::test]
    async fn a_poll_records_the_hashi_version_after_the_newest_transaction() {
        let mut poller = poller_for(RequestLedger {
            checkpoints: PrunedLedger {
                lowest: 0,
                head: 100,
            },
            request_checkpoint: 40,
            lamport_version: 77,
        })
        .await;
        assert_eq!(poller.newest_hashi_version(), 0);

        let poll = poller.poll(100).await.unwrap().unwrap();

        assert!(matches!(
            poll.events[..],
            [MonitorEvent::DepositRequested(_)]
        ));
        assert_eq!(poller.newest_hashi_version(), 77);
    }

    #[tokio::test]
    async fn a_poll_scans_at_most_the_range_cap_and_the_next_poll_continues() {
        let ledger = ScanningLedger {
            checkpoints: PrunedLedger {
                lowest: 0,
                head: 3 * MAX_CHECKPOINTS_PER_POLL,
            },
            ranges: Arc::default(),
        };
        let mut poller = poller_for(ledger.clone()).await;

        for expected_cursor_checkpoint in [MAX_CHECKPOINTS_PER_POLL, 2 * MAX_CHECKPOINTS_PER_POLL] {
            assert!(
                poller
                    .poll(3 * MAX_CHECKPOINTS_PER_POLL)
                    .await
                    .unwrap()
                    .is_some()
            );
            assert_eq!(poller.next_item_to_poll(), expected_cursor_checkpoint);
            assert_eq!(
                poller.read_until(),
                GENESIS_SECS + expected_cursor_checkpoint - 1
            );
        }
        assert_eq!(
            *ledger.ranges.lock().unwrap(),
            vec![
                (0, MAX_CHECKPOINTS_PER_POLL),
                (MAX_CHECKPOINTS_PER_POLL, 2 * MAX_CHECKPOINTS_PER_POLL),
            ]
        );
    }
}
