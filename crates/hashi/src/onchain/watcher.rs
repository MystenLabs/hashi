// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The watcher's two streams.
//!
//! 1. The clock stream (here): an unfiltered checkpoint subscription
//!    with a minimal mask. It keeps [`CheckpointInfo`] — the
//!    leader tick, timestamps, and Sui epoch-change detection — fresh
//!    regardless of Hashi activity, and costs a few scalar fields per
//!    checkpoint, plus the summary's signed bytes and signature when the
//!    node verifies them.
//! 2. The state stream ([`super::mirror`]): the filtered transaction
//!    stream that applies every Hashi-touching transaction's changed
//!    objects to the mirror.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use futures::StreamExt;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::proto_to_timestamp_ms;
use sui_rpc::proto::sui::rpc::v2::Checkpoint;
use sui_rpc::proto::sui::rpc::v2::SubscribeCheckpointsRequest;
use sui_rpc::proto::sui::rpc::v2::SubscribeCheckpointsResponse;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio_util::task::AbortOnDropHandle;
use tracing::Instrument;

use crate::metrics::Metrics;
use crate::onchain::CheckpointInfo;
use crate::onchain::Notification;
use crate::onchain::OnchainState;
use crate::verified_reader::CheckError;
use crate::verified_reader::Checked;
use crate::verified_reader::CheckpointVerifier;
use crate::verified_reader::SignedSummary;
use crate::verified_reader::SummaryHeader;
use crate::verified_reader::VerificationMode;
use crate::verified_reader::VerifiedEpochs;

/// Reconnect if the checkpoint stream goes silent this long. A half-open h2
/// stream yields neither an item nor an error, so an unbounded read hangs — the
/// SDK's keepalive only trips on a fully-dead connection, not a live one whose
/// server silently stopped sending checkpoints.
const CHECKPOINT_STREAM_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

const RECONNECT_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

const SHADOW_QUEUE: usize = 1024;

const LOG_EVERY: Duration = Duration::from_secs(600);

pub struct ClockVerification {
    pub mode: VerificationMode,
    pub verifier: CheckpointVerifier<sui_rpc::Client>,
    pub epochs: Arc<VerifiedEpochs>,
}

enum Clock {
    Unverified,
    Shadowed(mpsc::Sender<ClockSample>),
    Enforced(Box<ClockChecks>),
}

/// Run the clock stream and the object mirror side by side.
pub async fn watcher(
    sui_rpc_url: String,
    state: OnchainState,
    seed: super::route::MirrorSeed,
    asks: tokio::sync::mpsc::Receiver<super::tob_fetch::TobAsk>,
    metrics: Option<Arc<Metrics>>,
    verification: Option<ClockVerification>,
) {
    let (clock, _shadow) = match verification {
        None => (Clock::Unverified, None),
        Some(ClockVerification {
            mode: VerificationMode::Enforce,
            verifier,
            ..
        }) => (
            Clock::Enforced(Box::new(ClockChecks::new(verifier, metrics.clone()))),
            None,
        ),
        Some(ClockVerification {
            mode: VerificationMode::Shadow,
            verifier,
            ..
        }) => {
            let (samples, mut queued) = mpsc::channel(SHADOW_QUEUE);
            let mut checks = ClockChecks::new(verifier, metrics.clone());
            let shadow = tokio::spawn(
                async move {
                    while let Some(sample) = queued.recv().await {
                        checks.check(&sample).await;
                    }
                }
                .instrument(tracing::info_span!("sui_checkpoint_checks")),
            );
            (
                Clock::Shadowed(samples),
                Some(AbortOnDropHandle::new(shadow)),
            )
        }
    };
    tokio::join!(
        clock_watcher(sui_rpc_url.clone(), state.clone(), metrics.clone(), clock),
        super::mirror::run(sui_rpc_url, state, seed, asks, metrics),
    );
}

#[tracing::instrument(name = "clock_watcher", skip_all)]
async fn clock_watcher(
    sui_rpc_url: String,
    state: OnchainState,
    metrics: Option<Arc<Metrics>>,
    mut clock: Clock,
) {
    loop {
        // Reconnect with a fresh client each iteration: re-subscribing on
        // the same channel can reuse a wedged h2 connection — the one
        // whose stream just stalled — and silently hang again.
        let mut client = match crate::sui_rpc_client::new_sui_rpc_client(&sui_rpc_url) {
            Ok(client) => client,
            Err(e) => {
                tracing::warn!("error creating Sui RPC client: {e}");
                tokio::time::sleep(RECONNECT_DELAY).await;
                continue;
            }
        };

        let mut subscription = match subscribe(&mut client, &mut clock, metrics.as_deref()).await {
            Ok(subscription) => subscription,
            Err(e) => {
                tracing::warn!("error trying to subscribe to checkpoints: {e}");
                tokio::time::sleep(RECONNECT_DELAY).await;
                continue;
            }
        };

        while let Ok(Some(item)) =
            tokio::time::timeout(CHECKPOINT_STREAM_STALL_TIMEOUT, subscription.next()).await
        {
            let response = match item {
                Ok(response) => response,
                Err(e) => {
                    tracing::warn!("error in checkpoint stream: {e}");
                    break;
                }
            };
            if let Some(metrics) = &metrics {
                metrics.task_heartbeat("state_watcher");
            }
            let mut checker_stopped = false;
            let info = match &mut clock {
                Clock::Unverified => Some(reported(&response)),
                Clock::Shadowed(samples) => {
                    let sample = ClockSample::new(&response);
                    let reported = sample.reported;
                    match samples.try_send(sample) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            if let Some(metrics) = &metrics {
                                metrics
                                    .sui_checkpoint_checks_total
                                    .with_label_values(&["skipped"])
                                    .inc();
                            }
                        }
                        Err(TrySendError::Closed(_)) => checker_stopped = true,
                    }
                    Some(reported)
                }
                Clock::Enforced(checks) => checks.check(&ClockSample::new(&response)).await.1,
            };
            if checker_stopped {
                tracing::error!("Not verifying Sui checkpoint signatures: the checker stopped");
                if let Some(metrics) = &metrics {
                    metrics.sui_checkpoint_verification.set(-1);
                }
                clock = Clock::Unverified;
            }
            if let Some(info) = info {
                advance(&state, info);
            }
            if let Some(metrics) = &metrics {
                metrics.update_onchain_state(&state);
            }
        }

        // The stream stalled, errored, or closed. Loop to rebuild the
        // client and re-subscribe; the stream carries no state, and the
        // verifier keeps its own, so nothing needs recovering.
        tracing::warn!("clock checkpoint stream ended; reconnecting");
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

async fn subscribe(
    client: &mut sui_rpc::Client,
    clock: &mut Clock,
    metrics: Option<&Metrics>,
) -> Result<tonic::Streaming<SubscribeCheckpointsResponse>, tonic::Status> {
    loop {
        let mut paths = vec![
            Checkpoint::path_builder().sequence_number(),
            Checkpoint::path_builder().summary().timestamp(),
            Checkpoint::path_builder().summary().epoch(),
        ];
        if !matches!(clock, Clock::Unverified) {
            paths.extend(SignedSummary::read_mask_paths());
        }
        let request =
            SubscribeCheckpointsRequest::default().with_read_mask(FieldMask::from_paths(paths));
        match client
            .subscription_client()
            .subscribe_checkpoints(request)
            .await
        {
            Err(e)
                if e.code() == tonic::Code::InvalidArgument
                    && matches!(clock, Clock::Shadowed(_)) =>
            {
                tracing::error!(
                    "Not verifying Sui checkpoint signatures: the Sui endpoint refuses the signed summary fields: {e}"
                );
                if let Some(metrics) = metrics {
                    metrics.sui_checkpoint_verification.set(-1);
                }
                *clock = Clock::Unverified;
            }
            result => return result.map(tonic::Response::into_inner),
        }
    }
}

fn advance(state: &OnchainState, info: CheckpointInfo) {
    tracing::trace!("received checkpoint {}", info.height);
    let previous_epoch = state.latest_checkpoint_epoch();
    if info.epoch != previous_epoch {
        tracing::debug!("Sui epoch changed from {previous_epoch} to {}", info.epoch);
        state.notify(Notification::SuiEpochChanged(info.epoch));
    }
    state.update_latest_checkpoint_info(info);
}

fn reported(response: &SubscribeCheckpointsResponse) -> CheckpointInfo {
    let summary = response.checkpoint().summary();
    CheckpointInfo {
        height: response.cursor(),
        timestamp_ms: summary
            .timestamp
            .and_then(|t| proto_to_timestamp_ms(t).ok())
            .unwrap_or(0),
        epoch: summary.epoch(),
    }
}

struct ClockSample {
    reported: CheckpointInfo,
    summary: Option<anyhow::Result<SignedSummary>>,
}

impl ClockSample {
    fn new(response: &SubscribeCheckpointsResponse) -> Self {
        let checkpoint = response.checkpoint();
        Self {
            reported: reported(response),
            summary: SignedSummary::carried_by(checkpoint)
                .then(|| SignedSummary::from_proto(checkpoint)),
        }
    }
}

struct ClockChecks {
    verifier: CheckpointVerifier<sui_rpc::Client>,
    metrics: Option<Arc<Metrics>>,
    logged: HashMap<&'static str, Instant>,
}

impl ClockChecks {
    fn new(verifier: CheckpointVerifier<sui_rpc::Client>, metrics: Option<Arc<Metrics>>) -> Self {
        Self {
            verifier,
            metrics,
            logged: HashMap::new(),
        }
    }

    async fn check(&mut self, sample: &ClockSample) -> (&'static str, Option<CheckpointInfo>) {
        let (result, verified, error) = match &sample.summary {
            None => (
                "unsigned",
                None,
                Some("the endpoint sent it without its signed summary".to_owned()),
            ),
            Some(Err(error)) => ("undecodable", None, Some(format!("{error:#}"))),
            Some(Ok(summary)) => {
                let checked = self.verifier.check(summary).await;
                let said = match &checked {
                    Ok(Checked::Advanced(header) | Checked::Stale(header)) => Some(*header),
                    Err(_) => SummaryHeader::decode(&summary.bcs).ok(),
                }
                .map(|header| CheckpointInfo {
                    height: header.sequence_number,
                    timestamp_ms: header.timestamp_ms,
                    epoch: header.epoch,
                });
                let verified = said.filter(|_| matches!(checked, Ok(Checked::Advanced(_))));
                let disagreeing = said.filter(|claimed| *claimed != sample.reported);
                match (checked, disagreeing) {
                    (
                        Err(
                            error @ (CheckError::Invalid { .. }
                            | CheckError::EpochMismatch { .. }
                            | CheckError::OutOfOrder { .. }),
                        ),
                        _,
                    ) => ("invalid", None, Some(error.to_string())),
                    (_, Some(claimed)) => (
                        "mismatch",
                        verified,
                        Some(format!(
                            "its summary says {claimed:?}, but the endpoint reported {:?}",
                            sample.reported
                        )),
                    ),
                    (Ok(Checked::Advanced(_)), None) => ("verified", verified, None),
                    (Ok(Checked::Stale(_)), None) => ("stale", None, None),
                    (Err(error @ CheckError::Undecodable(_)), None) => {
                        ("undecodable", None, Some(error.to_string()))
                    }
                    (Err(error @ CheckError::NoCommittee { .. }), None) => {
                        ("unverifiable", None, Some(error.to_string()))
                    }
                }
            }
        };

        if let Some(metrics) = &self.metrics {
            metrics
                .sui_checkpoint_checks_total
                .with_label_values(&[result])
                .inc();
            if let Some(verified) = verified {
                metrics
                    .sui_verified_checkpoint_height
                    .set(verified.height as i64);
                metrics
                    .sui_verified_checkpoint_timestamp_ms
                    .set(verified.timestamp_ms as i64);
            }
            metrics
                .sui_verified_committee_epoch
                .set(self.verifier.newest_committee_epoch() as i64);
        }

        if let Some(error) = error
            && self
                .logged
                .get(result)
                .is_none_or(|logged| logged.elapsed() >= LOG_EVERY)
        {
            self.logged.insert(result, Instant::now());
            let checkpoint = sample.reported.height;
            let quiet_minutes = LOG_EVERY.as_secs() / 60;
            if matches!(result, "invalid" | "mismatch" | "undecodable") {
                tracing::error!(
                    checkpoint,
                    result,
                    "Sui checkpoint failed verification: {error}. Further {result} results \
                     for {quiet_minutes} minutes are counted in \
                     hashi_sui_checkpoint_checks_total, not logged"
                );
            } else {
                tracing::warn!(
                    checkpoint,
                    result,
                    "Sui checkpoint not verified: {error}. Further {result} results for \
                     {quiet_minutes} minutes are counted in hashi_sui_checkpoint_checks_total, \
                     not logged"
                );
            }
        }
        (result, verified)
    }
}

#[cfg(test)]
mod tests {
    use sui_crypto::bls12381::Bls12381PrivateKey;
    use sui_rpc::proto::sui::rpc::v2::subscription_service_server::SubscriptionService;
    use sui_rpc::proto::sui::rpc::v2::subscription_service_server::SubscriptionServiceServer;

    use super::*;
    use crate::verified_reader::test_support::committee;
    use crate::verified_reader::test_support::key;
    use crate::verified_reader::test_support::signed;
    use crate::verified_reader::test_support::summary_bcs;

    fn frame(
        reported: CheckpointInfo,
        sequence_number: u64,
        signer: &Bls12381PrivateKey,
    ) -> ClockSample {
        ClockSample {
            reported,
            summary: Some(Ok(signed(summary_bcs(5, sequence_number, None), 5, signer))),
        }
    }

    fn honest(sequence_number: u64) -> CheckpointInfo {
        CheckpointInfo {
            height: sequence_number,
            timestamp_ms: 1_000 + sequence_number,
            epoch: 5,
        }
    }

    #[tokio::test]
    async fn the_endpoint_fields_must_match_every_summary_even_a_stale_one() {
        let (signer, forger) = (key(1), key(2));
        let verifier =
            CheckpointVerifier::new(committee(5, &signer), Vec::<sui_rpc::Client>::new()).unwrap();
        let mut checks = ClockChecks::new(verifier, None);

        assert_eq!(
            checks.check(&frame(honest(100), 100, &signer)).await,
            ("verified", Some(honest(100)))
        );
        assert_eq!(
            checks.check(&frame(honest(100), 100, &signer)).await,
            ("stale", None)
        );
        assert_eq!(
            checks
                .check(&frame(
                    CheckpointInfo {
                        epoch: 6,
                        ..honest(101)
                    },
                    99,
                    &signer
                ))
                .await,
            ("mismatch", None)
        );
        assert_eq!(
            checks.check(&frame(honest(99), 99, &forger)).await,
            ("invalid", None)
        );
        assert_eq!(
            checks
                .check(&frame(
                    CheckpointInfo {
                        timestamp_ms: 7,
                        ..honest(101)
                    },
                    101,
                    &signer
                ))
                .await,
            ("mismatch", Some(honest(101)))
        );
    }

    #[tokio::test]
    async fn a_frame_without_its_signed_summary_is_unsigned_not_undecodable() {
        use sui_rpc::proto::sui::rpc::v2::Bcs;
        use sui_rpc::proto::sui::rpc::v2::CheckpointSummary;
        use sui_rpc::proto::sui::rpc::v2::ValidatorAggregatedSignature;

        let signer = key(1);
        let verifier =
            CheckpointVerifier::new(committee(5, &signer), Vec::<sui_rpc::Client>::new()).unwrap();
        let mut checks = ClockChecks::new(verifier, None);
        let response = |bcs: Option<Vec<u8>>, signature: Option<ValidatorAggregatedSignature>| {
            let mut summary = CheckpointSummary::default();
            summary.bcs = bcs.map(|bcs| {
                let mut value = Bcs::default();
                value.value = Some(bcs.into());
                value
            });
            let mut checkpoint = Checkpoint::default();
            checkpoint.summary = Some(summary);
            checkpoint.signature = signature;
            let mut response = SubscribeCheckpointsResponse::default();
            response.cursor = Some(100);
            response.checkpoint = Some(checkpoint);
            ClockSample::new(&response)
        };
        let genuine = signed(summary_bcs(5, 100, None), 5, &signer);
        let mut malformed = ValidatorAggregatedSignature::from(genuine.signature.clone());
        malformed.signature = Some(vec![1, 2, 3].into());

        for absent in [
            response(None, Some(genuine.signature.clone().into())),
            response(Some(genuine.bcs.to_vec()), None),
        ] {
            assert_eq!(checks.check(&absent).await, ("unsigned", None));
        }
        assert_eq!(
            checks
                .check(&response(Some(genuine.bcs.to_vec()), Some(malformed)))
                .await,
            ("undecodable", None)
        );
    }

    struct RefusesSignedSummaries;

    #[tonic::async_trait]
    impl SubscriptionService for RefusesSignedSummaries {
        async fn subscribe_checkpoints(
            &self,
            request: tonic::Request<SubscribeCheckpointsRequest>,
        ) -> Result<
            tonic::Response<tonic::codegen::BoxStream<SubscribeCheckpointsResponse>>,
            tonic::Status,
        > {
            let mask = request.into_inner().read_mask.unwrap_or_default();
            if mask.paths.iter().any(|path| path == "signature") {
                return Err(tonic::Status::invalid_argument(
                    "invalid read_mask path: signature",
                ));
            }
            let frame = SubscribeCheckpointsResponse::default().with_cursor(7);
            let frames = futures::stream::iter([Ok(frame)]);
            Ok(tonic::Response::new(Box::pin(frames)))
        }
    }

    #[tokio::test]
    async fn a_shadow_clock_drops_the_signed_summary_fields_its_endpoint_refuses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            let result = listener.accept().await.map(|(stream, _)| stream);
            Some((result, listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(SubscriptionServiceServer::new(RefusesSignedSummaries))
                .serve_with_incoming(incoming),
        );
        let mut client = sui_rpc::Client::new(format!("http://{addr}").as_str()).unwrap();
        let metrics = Metrics::new(&prometheus::Registry::new());
        let (samples, _queued) = mpsc::channel(1);
        let mut clock = Clock::Shadowed(samples);

        let mut frames = subscribe(&mut client, &mut clock, Some(&metrics))
            .await
            .unwrap();

        assert_eq!(frames.next().await.unwrap().unwrap().cursor(), 7);
        assert!(matches!(clock, Clock::Unverified));
        assert_eq!(metrics.sui_checkpoint_verification.get(), -1);
    }
}
