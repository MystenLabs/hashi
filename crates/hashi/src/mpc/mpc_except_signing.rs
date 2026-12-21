// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::communication::ChannelError;
use crate::communication::ChannelResult;
use crate::communication::OrderedBroadcastChannel;
use crate::communication::P2PChannel;
use crate::communication::PublishOutcome;
use crate::communication::sui_tob::tob_wait_superseded;
use crate::communication::timeout_and_retry::CALL_TIMEOUT;
use crate::communication::timeout_and_retry::MAX_RETRIES;
use crate::communication::with_timeout_and_retry;
use crate::communication::with_timeout_and_retry_budget;
use crate::config::ComplaintResponsePolicy;
use crate::constants::is_production_sui_chain;
use crate::metrics::MPC_LABEL_DKG;
use crate::metrics::MPC_LABEL_KEY_ROTATION;
use crate::metrics::MPC_LABEL_NONCE_GENERATION;
use crate::metrics::Metrics;
use crate::metrics::RefusalCounters;
use crate::metrics::STORED_ROW_LOAD;
use crate::metrics::STORED_ROW_READ;
use crate::mpc::count_check;
use crate::mpc::count_check::AvssCiphertexts;
use crate::mpc::fair_rwlock::FairRwLock;
use crate::mpc::identified_bad_nodes::IdentifiedBadNodes;
use crate::mpc::message_cache::Cached;
use crate::mpc::message_cache::MessageCache;
use crate::mpc::public_outputs::MpcOutputs;
use crate::mpc::public_outputs::PublicOutputs;
use crate::mpc::rpc::public_output_response_limit;
use crate::mpc::rpc::response_checks;
use crate::mpc::shape_params::CommitteeShape;
use crate::mpc::shape_params::ShapeParams;
use crate::mpc::stored_rows;
use crate::mpc::types::AdmittedCertRef;
use crate::mpc::types::AdmittedNonceDealer;
use crate::mpc::types::AdmittedNonceDealers;
use crate::mpc::types::AvidCertificate;
use crate::mpc::types::AvidConfirmCertificate;
use crate::mpc::types::AvidDealerFlowData;
use crate::mpc::types::AvidNonceMessage;
use crate::mpc::types::AvidNonceMessageKind;
use crate::mpc::types::AvidNonceRetrievalMessage;
use crate::mpc::types::AvidRoundState;
use crate::mpc::types::AvidVoteMessagesHash;
use crate::mpc::types::AvssVoteMessagesHash;
use crate::mpc::types::BadComplaint;
use crate::mpc::types::CertKind;
use crate::mpc::types::CertificateV1;
pub use crate::mpc::types::ComplainRequest;
use crate::mpc::types::ComplaintRefusal;
pub use crate::mpc::types::ComplaintResponse;
pub use crate::mpc::types::ComplaintResponsesKey;
pub use crate::mpc::types::ComplaintsToProcessKey;
use crate::mpc::types::DealerCertificate;
pub use crate::mpc::types::DealerFlowData;
use crate::mpc::types::DealerMessagesHash;
pub use crate::mpc::types::DealerOutputsKey;
use crate::mpc::types::DkgReconstructionContext;
use crate::mpc::types::EXPECT_SERIALIZATION_SUCCESS;
pub use crate::mpc::types::EncryptionGroupElement;
pub use crate::mpc::types::GetPublicMpcOutputRequest;
pub use crate::mpc::types::GetPublicMpcOutputResponse;
use crate::mpc::types::HeldAvidEchoes;
pub use crate::mpc::types::MessageResponsesKey;
pub use crate::mpc::types::Messages;
pub use crate::mpc::types::MessagesHash;
use crate::mpc::types::MpcConfig;
pub use crate::mpc::types::MpcError;
pub use crate::mpc::types::MpcOutput;
use crate::mpc::types::MpcOutputRecoveryOutcome;
pub use crate::mpc::types::MpcResult;
use crate::mpc::types::NonceCertTimestamp;
use crate::mpc::types::NonceCertToVerify;
use crate::mpc::types::NonceCollectionWindow;
use crate::mpc::types::PreviousReconstruction;
use crate::mpc::types::PreviousSelection;
pub use crate::mpc::types::ProtocolComplaint;
pub use crate::mpc::types::ProtocolType;
pub use crate::mpc::types::ProtocolTypeIndicator;
pub use crate::mpc::types::PublicMpcOutput;
use crate::mpc::types::ReconfigOutcome;
use crate::mpc::types::ReconstructionOutcome;
pub use crate::mpc::types::RetrieveMessagesRequest;
pub use crate::mpc::types::RetrieveMessagesResponse;
use crate::mpc::types::RotationComplainContext;
use crate::mpc::types::RotationMessages;
use crate::mpc::types::RotationReconstructionContext;
use crate::mpc::types::RotationRole;
pub use crate::mpc::types::SendMessagesRequest;
pub use crate::mpc::types::SendMessagesResponse;
pub use crate::mpc::types::SessionId;
use crate::mpc::types::UnclassifiedNonceCert;
use crate::mpc::types::VerifiedAvidVoteCert;
use crate::mpc::types::VerifiedCertificateV1;
use crate::mpc::types::hash_avid_vote;
use crate::onchain::OnchainState;
use crate::onchain::types::CommitteeSet;
use crate::storage::PublicMessagesStore;
use bytes::Bytes;
use fastcrypto::bls12381::min_pk::BLS12381Signature;
use fastcrypto::encoding::Encoding;
use fastcrypto::encoding::Hex;
use fastcrypto::error::FastCryptoError;
use fastcrypto::hash::Blake2b256;
use fastcrypto::hash::HashFunction;
use fastcrypto::serde_helpers::ToFromByteArray;
use fastcrypto_threshold::ecies_v1::Ciphertext;
use fastcrypto_threshold::ecies_v1::PrivateKey;
use fastcrypto_threshold::ecies_v1::PublicKey;
use fastcrypto_threshold::ecies_v1::SharedComponents;
use fastcrypto_threshold::nodes::Node;
use fastcrypto_threshold::nodes::Nodes;
use fastcrypto_threshold::nodes::PartyId;
use fastcrypto_threshold::random_oracle::RandomOracle;
use fastcrypto_threshold::threshold_schnorr::Certificate;
use fastcrypto_threshold::threshold_schnorr::G;
use fastcrypto_threshold::threshold_schnorr::Parameters;
use fastcrypto_threshold::threshold_schnorr::avss;
use fastcrypto_threshold::threshold_schnorr::batch_avss_avid;
use fastcrypto_threshold::types::IndexedValue;
use fastcrypto_threshold::types::ShareIndex;
use futures::stream::FuturesUnordered;
use futures::stream::StreamExt;
use hashi_types::committee::Bls12381PrivateKey;
use hashi_types::committee::BlsSignatureAggregator;
use hashi_types::committee::EncryptionPrivateKey;
use hashi_types::committee::MemberSignature;
use hashi_types::committee::ReducedWeight;
use hashi_types::committee::RuntimeCommittee;
use hashi_types::committee::SignedMessage;
use hashi_types::proto;
use rand::seq::SliceRandom;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;
use sui_sdk_types::Address;

const ERR_PUBLISH_CERT_FAILED: &str = "Failed to publish certificate";
const EXPECT_THRESHOLD_VALIDATED: &str = "Threshold already validated";

const MAX_BASIS_POINTS: u32 = 10000;
const MIN_TOTAL_WEIGHT_AFTER_REDUCTION: u16 = 100;
const PRUNE_KEEP_RECENT_BATCHES: u32 = 2;
const AVID_UNPROTECTED_INDICES_PER_DEALER: usize = 4;
/// Per-call budget for pulling AVID dispersal artifacts from a cert's signers.
const AVID_RETRIEVAL_CALL_TIMEOUT: Duration = Duration::from_secs(10);
const AVID_RETRIEVAL_CALL_RETRIES: usize = 2;
const AVID_LOCAL_READ_ATTEMPTS: usize = 3;
const AVID_LOCAL_READ_RETRY_DELAY: Duration = Duration::from_millis(200);
const PUBLIC_OUTPUT_CALL_TIMEOUT: Duration = Duration::from_secs(30);
const PUBLIC_OUTPUT_CALL_RETRIES: usize = 1;

const HEDGED_RETRIEVE_INITIAL_ROUND_SIZE: usize = 2;
const HEDGED_RETRIEVE_ROUND_GROWTH_FACTOR: usize = 2;
const HEDGED_RETRIEVE_ROUND_TIMEOUT: Duration = Duration::from_secs(1);
const PREVIOUS_MESSAGE_REPAIR_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the first phase of batch AVSS keeps waiting for unanimity once the
/// pessimistic fallback is already assured.
const BATCH_AVSS_VOTES_GRACE: Duration = Duration::from_secs(90);

/// Backstop on a dealer's whole collection, for the case where the stopping
/// threshold is never reached.
const DEALER_COLLECTION_CEILING: Duration = Duration::from_secs(240);

type AvidEchoAndVote = (
    BLS12381Signature,
    batch_avss_avid::AvidVote,
    Vec<(Address, Messages)>,
);

#[derive(Clone, Copy)]
pub(crate) enum AdjudicatedCert {
    Rejected,
    Accepted(Option<CertKind>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LocalMaterial {
    Matches { expected_common: MessagesHash },
    Absent,
    Mismatches,
    Unreadable(String),
}

#[derive(Clone, Debug)]
pub struct TaggedAvidOutput {
    pub output: batch_avss_avid::ReceiverOutput,
    pub common_hash: MessagesHash,
    pub cert_digest: Option<MessagesHash>,
}

enum AvidPullEnd {
    Resolved,
    DecodeFailed,
    Complaint {
        complaint: Box<ProtocolComplaint>,
        verified_common: Box<batch_avss_avid::VerifiedAvssCommonMessage>,
        public_keys: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ComplaintTries {
    WithRetries,
    Once,
}

#[derive(Clone, Copy)]
pub(crate) enum NoncePartyCaller<'a> {
    Refill,
    RestartRebuild,
    SkippedBatchRetry {
        gives_way_between_dealers: &'a (dyn Fn() -> bool + Sync),
    },
}

pub(crate) struct NoncePartyWatch<'a> {
    pub chain: Option<(OnchainState, u64)>,
    pub caller: NoncePartyCaller<'a>,
}

impl NoncePartyWatch<'_> {
    fn complaint_tries(watch: &Option<Self>) -> ComplaintTries {
        match watch {
            Some(Self {
                caller: NoncePartyCaller::SkippedBatchRetry { .. },
                ..
            }) => ComplaintTries::Once,
            _ => ComplaintTries::WithRetries,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalSkipReason {
    ZeroWeightDealer,
    NotANonceCert,
    NoUsableRoundState,
    CertKindMismatch,
    RetrievalFailed,
    DecodeFailed,
    ComplaintNotRecovered,
    ComplaintWithheld { verified_public_keys: usize },
    NoOutput,
    Unmaterialised,
}

impl LocalSkipReason {
    fn label(self) -> &'static str {
        match self {
            Self::ZeroWeightDealer => "zero_weight_dealer",
            Self::NotANonceCert => "not_a_nonce_cert",
            Self::NoUsableRoundState => "no_usable_round_state",
            Self::CertKindMismatch => "cert_kind_mismatch",
            Self::RetrievalFailed => "retrieval_failed",
            Self::DecodeFailed => "decode_failed",
            Self::ComplaintNotRecovered => "complaint_not_recovered",
            Self::ComplaintWithheld { .. } => "complaint_withheld",
            Self::NoOutput => "no_output",
            Self::Unmaterialised => "unmaterialised",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalSkip {
    pub dealer: Address,
    pub reason: LocalSkipReason,
}

impl std::fmt::Display for LocalSkip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.dealer, self.reason.label())
    }
}

const LOCAL_SKIPS_LISTED: usize = 8;

pub(crate) fn describe_local_skips(skips: &[LocalSkip]) -> String {
    let listed = skips
        .iter()
        .take(LOCAL_SKIPS_LISTED)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    match skips.len().saturating_sub(LOCAL_SKIPS_LISTED) {
        0 => listed,
        more => format!("{listed}, and {more} more"),
    }
}

#[derive(Debug)]
pub struct NoncePartyAdmission {
    pub certified: HashSet<Address>,
    pub local_skips: Vec<LocalSkip>,
}

pub struct NoncePartyOutcome {
    pub outputs: Vec<batch_avss_avid::ReceiverOutput>,
    pub local_skips: Vec<LocalSkip>,
}

impl NoncePartyOutcome {
    pub(crate) fn skipped_only_over_withheld_complaints(
        &self,
        admitted_weight: u32,
        batch_size_per_weight: u16,
    ) -> bool {
        let skipped_keys: Option<usize> = self
            .local_skips
            .iter()
            .map(|skip| match skip.reason {
                LocalSkipReason::ComplaintWithheld {
                    verified_public_keys,
                } => Some(verified_public_keys),
                _ => None,
            })
            .sum();
        let built_keys: usize = self.outputs.iter().map(|o| o.public_keys.len()).sum();
        !self.local_skips.is_empty()
            && skipped_keys.is_some_and(|skipped_keys| {
                skipped_keys + built_keys
                    == admitted_weight as usize * usize::from(batch_size_per_weight)
            })
    }
}

struct TargetIdentity {
    party_id: PartyId,
    encryption_key: EncryptionPrivateKey,
    signing_key: Bls12381PrivateKey,
}

pub struct MpcManager {
    // Immutable during the epoch
    /// Identity in the target epoch's committee, absent when this node is not one of its members.
    identity: Option<TargetIdentity>,
    pub address: Address,
    pub mpc_config: MpcConfig,
    protocol_type: ProtocolType,
    pub previous_encryption_key: Option<EncryptionPrivateKey>,
    pub committee: RuntimeCommittee,
    pub previous_committee: Option<RuntimeCommittee>,
    pub previous_nodes: Option<Nodes<EncryptionGroupElement>>,
    pub previous_reconfig_output_threshold: Option<u16>,
    pub previous_reconfig_output_max_faulty: Option<u16>,
    pub previous_reconfig_input_threshold: Option<u16>,
    previous_reconfig_input: Option<CommitteeShape>,
    chain_id: String,
    /// The Hashi shared-object id, bound into every signing preimage this
    /// manager produces or verifies.
    pub hashi_object_id: Address,
    pub previous_epoch: u64,
    outputs: MpcOutputs,
    pub batch_size_per_weight: u16,

    // Mutable during the epoch
    pub dealer_outputs: HashMap<DealerOutputsKey, avss::AvssOutput>,
    pub current_dkg_messages: MessageCache<avss::Message>,
    pub current_rotation_messages: MessageCache<RotationMessages>,
    stored_row_hashes: HashMap<(ProtocolTypeIndicator, Address), MessagesHash>,
    skipped_rows: HashSet<(ProtocolTypeIndicator, Address)>,
    pub rotation_ack_signatures: HashMap<Address, (MessagesHash, BLS12381Signature)>,
    pub current_avid_round_state: HashMap<(u32, Address), Arc<AvidRoundState>>,
    pub current_avid_verified_common:
        HashMap<(u32, Address), batch_avss_avid::VerifiedAvssCommonMessage>,
    pub avid_held_echoes: HashMap<(u32, Address), Arc<HeldAvidEchoes>>,
    pub message_responses: HashMap<MessageResponsesKey, MpcResult<SendMessagesResponse>>,
    pub complaints_to_process: HashMap<ComplaintsToProcessKey, ProtocolComplaint>,
    pub complaint_responses: HashMap<ComplaintResponsesKey, ComplaintResponse>,
    pub public_messages_store: Arc<dyn PublicMessagesStore>,
    /// Must be `BTreeMap` so that all nodes iterate outputs in
    /// the same deterministic order when constructing `Presignatures`.
    pub dealer_avid_nonce_outputs: BTreeMap<(u32, Address), TaggedAvidOutput>,
    avid_party_phases: HashMap<u32, usize>,
    /// Test-only: corrupt shares for this target address during dealing.
    test_corrupt_shares_for: Option<Address>,
    /// Which valid complaints `handle_complain_request` answers.
    complaint_response_policy: ComplaintResponsePolicy,
    identified_bad_nodes: Arc<IdentifiedBadNodes>,
}

impl AdmittedNonceDealers {
    pub(crate) fn below_floor_error(&self, batch_index: u32, metrics: &Metrics) -> MpcError {
        if self.window_closed {
            metrics
                .mpc_nonce_decided_set_window_closed_below_floor_total
                .inc();
            tracing::warn!(
                "nonce batch {batch_index} closed on the window cutoff under the floor: \
                 admitted {} of {} required",
                self.weight,
                self.required_weight,
            );
        } else {
            metrics
                .mpc_nonce_decided_set_exhausted_below_floor_total
                .inc();
            tracing::warn!(
                "nonce batch {batch_index} ran out of certs under the floor: admitted {} \
                 of {} required",
                self.weight,
                self.required_weight,
            );
        }
        MpcError::NotEnoughParticipants {
            expected: self.required_weight as usize,
            got: self.weight as usize,
        }
    }
}

pub(crate) struct VerifiedNonceCerts<T> {
    certs: Vec<(Address, T)>,
    kinds: HashMap<Address, CertKind>,
}

impl<T> VerifiedNonceCerts<T> {
    pub(crate) fn new(certs: Vec<(Address, T)>, kinds: HashMap<Address, CertKind>) -> Self {
        Self { certs, kinds }
    }

    pub(crate) fn as_slice(&self) -> &[(Address, T)] {
        &self.certs
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    pub(crate) fn kind_of(&self, dealer: &Address) -> Option<CertKind> {
        self.kinds.get(dealer).copied()
    }

    pub(crate) fn filter_map<U>(
        &self,
        f: impl Fn(&Address, &T) -> Option<(Address, U)>,
    ) -> VerifiedNonceCerts<U> {
        let certs: Vec<(Address, U)> = self.certs.iter().filter_map(|(a, t)| f(a, t)).collect();
        let kinds = certs
            .iter()
            .filter_map(|(a, _)| self.kinds.get(a).map(|k| (*a, *k)))
            .collect();
        VerifiedNonceCerts { certs, kinds }
    }
}

impl MpcManager {
    fn identity(&self) -> MpcResult<&TargetIdentity> {
        self.identity.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig(format!(
                "node {} is not in the committee for epoch {}",
                self.address, self.mpc_config.epoch
            ))
        })
    }

    pub fn is_committee_member(&self) -> bool {
        self.identity.is_some()
    }

    pub fn is_previous_committee_member(&self) -> bool {
        self.previous_committee
            .as_ref()
            .is_some_and(|c| c.index_of(&self.address).is_some())
    }

    pub(crate) fn shape_params(&self) -> ShapeParams {
        let previous = self
            .previous_committee
            .as_ref()
            .zip(self.previous_nodes.as_ref())
            .zip(self.previous_reconfig_output_threshold)
            .map(|((committee, nodes), threshold)| {
                CommitteeShape::new(committee, nodes, threshold, &self.address)
            });
        let min_batch_presigs = crate::mpc::service::presig_count(
            self.required_nonce_weight() as usize,
            Parameters {
                t: self.mpc_config.threshold,
                f: self.mpc_config.max_faulty,
            },
            self.batch_size_per_weight,
        ) as u64;
        ShapeParams::new(
            self.mpc_config.epoch,
            self.previous_epoch,
            self.protocol_type.clone(),
            self.batch_size_per_weight,
            min_batch_presigs,
            self.mpc_config.max_faulty,
            CommitteeShape::new(
                &self.committee,
                &self.mpc_config.nodes,
                self.mpc_config.threshold,
                &self.address,
            ),
            previous,
            self.previous_reconfig_input.clone(),
        )
    }

    pub fn party_id(&self) -> MpcResult<PartyId> {
        Ok(self.identity()?.party_id)
    }

    fn encryption_key(&self) -> MpcResult<&EncryptionPrivateKey> {
        Ok(&self.identity()?.encryption_key)
    }

    fn signing_key(&self) -> MpcResult<&Bls12381PrivateKey> {
        Ok(&self.identity()?.signing_key)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        address: Address,
        committee_set: &CommitteeSet,
        epoch: u64,
        protocol_type: ProtocolType,
        encryption_key: Option<EncryptionPrivateKey>,
        previous_encryption_key: Option<EncryptionPrivateKey>,
        signing_key: Option<Bls12381PrivateKey>,
        public_message_store: Arc<dyn PublicMessagesStore>,
        chain_id: &str,
        hashi_object_id: Address,
        weight_divisor: Option<u16>,
        batch_size_per_weight: u16,
        test_corrupt_shares_for: Option<Address>,
        complaint_response_policy: ComplaintResponsePolicy,
        metrics: &Metrics,
    ) -> MpcResult<Self> {
        if weight_divisor.is_some() {
            assert!(
                !is_production_sui_chain(chain_id),
                "weight_divisor must not be set on mainnet or testnet"
            );
        }
        let weight_divisor = weight_divisor.unwrap_or(1);
        let committee = committee_set
            .committees()
            .get(&epoch)
            .ok_or_else(|| MpcError::InvalidConfig(format!("no committee for epoch {epoch}")))?
            .clone();
        let (nodes, threshold, max_faulty) =
            build_reduced_nodes(&committee, weight_divisor, chain_id)?;
        let total_weight = nodes.total_weight();
        let mpc_config = MpcConfig::new(
            epoch,
            nodes,
            threshold,
            max_faulty,
            committee.mpc_nonce_accumulation_window_ms(),
        );
        let party_id_opt = committee.index_of(&address).map(|i| i as u16);
        let my_pk = encryption_key
            .as_ref()
            .map(EncryptionPrivateKey::public_key);
        // Both are member-only: a non-member has no committee record to compare against.
        let committee_pk = party_id_opt.map(|pid| {
            mpc_config
                .nodes
                .node_id_to_node(pid as PartyId)
                .expect("party_id not in nodes")
                .pk
                .clone()
        });
        let keys_match = my_pk
            .as_ref()
            .zip(committee_pk.as_ref())
            .map(|(mine, theirs)| {
                mine.as_element().to_byte_array() == theirs.as_element().to_byte_array()
            });
        tracing::info!(
            epoch,
            party_id = party_id_opt,
            address = %address,
            threshold,
            total_weight,
            max_faulty,
            num_nodes = mpc_config.nodes.num_nodes(),
            encryption_keys_match = keys_match,
            my_encryption_pk = my_pk
                .as_ref()
                .map(|pk| hex::encode(pk.as_element().to_byte_array())),
            committee_encryption_pk = committee_pk
                .as_ref()
                .map(|pk| hex::encode(pk.as_element().to_byte_array())),
            "MpcManager initialized"
        );
        metrics
            .mpc_party_reduced_weight
            .set(party_id_opt.map_or(0, |pid| {
                mpc_config
                    .nodes
                    .weight_of(pid)
                    .expect("nodes holds one entry per committee index") as i64
            }));
        if keys_match == Some(false) {
            return Err(MpcError::InvalidConfig(format!(
                "encryption key mismatch at epoch {epoch}: local {my} vs on-chain {chain}",
                my = my_pk
                    .as_ref()
                    .map(|pk| hex::encode(pk.as_element().to_byte_array()))
                    .unwrap_or_default(),
                chain = committee_pk
                    .as_ref()
                    .map(|pk| hex::encode(pk.as_element().to_byte_array()))
                    .unwrap_or_default(),
            )));
        }
        let (previous_epoch, previous_committee) =
            match committee_set.previous_committee_for_target(epoch) {
                Some((prev, committee)) => (prev, Some(committee.clone())),
                None => (committee_set.epoch(), None),
            };
        let (
            previous_committee,
            previous_nodes,
            previous_reconfig_output_threshold,
            previous_reconfig_output_max_faulty,
        ) = match previous_committee {
            Some(prev_committee) => {
                match build_reduced_nodes(&prev_committee, weight_divisor, chain_id) {
                    Ok((nodes, threshold, prev_max_faulty)) => (
                        Some(prev_committee),
                        Some(nodes),
                        Some(threshold),
                        Some(prev_max_faulty),
                    ),
                    Err(e) => {
                        tracing::warn!(
                            epoch = prev_committee.epoch(),
                            error = %e,
                            "cannot derive parameters for the previous committee; this node starts but \
                             cannot participate in key rotation for this epoch"
                        );
                        (None, None, None, None)
                    }
                }
            }
            None => (None, None, None, None),
        };
        let previous_reconfig_input = committee_set
            .committees()
            .range(..previous_epoch)
            .next_back()
            .and_then(|(_, input_committee)| {
                build_reduced_nodes(input_committee, weight_divisor, chain_id)
                    .inspect_err(|e| {
                        tracing::warn!(
                            epoch = input_committee.epoch(),
                            error = %e,
                            "cannot derive parameters for the reconfig input committee"
                        );
                    })
                    .ok()
                    .map(|(nodes, threshold, _)| {
                        CommitteeShape::new(input_committee, &nodes, threshold, &address)
                    })
            });
        let previous_reconfig_input_threshold = previous_reconfig_input
            .as_ref()
            .map(CommitteeShape::threshold);
        let identity = match (party_id_opt, encryption_key, signing_key) {
            (Some(party_id), Some(encryption_key), Some(signing_key)) => Some(TargetIdentity {
                party_id,
                encryption_key,
                signing_key,
            }),
            (None, _, _) => None,
            (Some(_), _, _) => {
                return Err(MpcError::InvalidConfig(format!(
                    "node is in the epoch {epoch} committee but is missing its encryption or \
                     signing key for it"
                )));
            }
        };
        let mut manager = Self {
            identity,
            address,
            mpc_config,
            protocol_type,
            previous_encryption_key,
            committee,
            previous_committee,
            previous_nodes,
            previous_reconfig_output_threshold,
            previous_reconfig_output_max_faulty,
            previous_reconfig_input_threshold,
            previous_reconfig_input,
            dealer_outputs: HashMap::new(),
            current_dkg_messages: MessageCache::default(),
            current_rotation_messages: MessageCache::default(),
            stored_row_hashes: HashMap::new(),
            skipped_rows: HashSet::new(),
            rotation_ack_signatures: HashMap::new(),
            current_avid_round_state: HashMap::new(),
            current_avid_verified_common: HashMap::new(),
            avid_held_echoes: HashMap::new(),
            message_responses: HashMap::new(),
            complaints_to_process: HashMap::new(),
            complaint_responses: HashMap::new(),
            public_messages_store: public_message_store,
            chain_id: chain_id.to_string(),
            hashi_object_id,
            previous_epoch,
            outputs: MpcOutputs::default(),
            batch_size_per_weight,
            dealer_avid_nonce_outputs: BTreeMap::new(),
            avid_party_phases: HashMap::new(),
            test_corrupt_shares_for,
            complaint_response_policy,
            identified_bad_nodes: Arc::default(),
        };
        manager.load_stored_messages(metrics)?;
        Ok(manager)
    }

    pub(crate) fn handle_prepared_messages(
        &mut self,
        sender: Address,
        prepared: PreparedMessages,
    ) -> MpcResult<SendMessagesResponse> {
        if !self.is_committee_member() {
            return Err(MpcError::InvalidMessage {
                sender,
                reason: format!(
                    "not in the epoch {} committee: no receiver role this epoch",
                    self.mpc_config.epoch
                ),
            });
        }
        let protocol_type = match &prepared {
            PreparedMessages::Dkg(_) => ProtocolTypeIndicator::Dkg,
            PreparedMessages::Rotation(_) => ProtocolTypeIndicator::KeyRotation,
            PreparedMessages::NonceGenerationAvid(_) => ProtocolTypeIndicator::NonceGeneration,
            PreparedMessages::AvidNonceRetrieval => {
                return Err(MpcError::InvalidMessage {
                    sender,
                    reason: "retrieval messages are response-only".into(),
                });
            }
        };
        self.reject_kind_mismatch(sender, protocol_type)?;
        let (cache_key, incoming_hash) = match &prepared {
            PreparedMessages::Dkg(entry) => (
                Some(MessageResponsesKey::Dkg { sender }),
                Some(entry.hash()),
            ),
            PreparedMessages::Rotation(entry) => (
                Some(MessageResponsesKey::Rotation { sender }),
                Some(entry.hash()),
            ),
            PreparedMessages::NonceGenerationAvid(_) | PreparedMessages::AvidNonceRetrieval => {
                (None, None)
            }
        };
        let existing = self.accepted_messages_hash(protocol_type, &sender)?;
        if let Some(existing_hash) = existing {
            if Some(existing_hash) != incoming_hash {
                let held = match protocol_type {
                    ProtocolTypeIndicator::Dkg => self.current_dkg_messages.contains_key(&sender),
                    ProtocolTypeIndicator::KeyRotation => {
                        self.current_rotation_messages.contains_key(&sender)
                    }
                    ProtocolTypeIndicator::NonceGeneration => false,
                };
                let reason = if held {
                    "Dealer sent different messages"
                } else {
                    "Dealer's message differs from this node's stored copy"
                };
                return Err(MpcError::InvalidMessage {
                    sender,
                    reason: reason.to_string(),
                });
            }
            if let Some(cached) = cache_key.and_then(|key| self.message_responses.get(&key)) {
                return cached.clone();
            }
            tracing::info!(
                "handle_prepared_messages: existing message from {sender:?} but no \
                 cached response (e.g. post-restart), re-processing"
            );
        }
        let result = match prepared {
            PreparedMessages::Dkg(entry) => {
                Self::member_party_id(&self.committee, &sender, "committee")?;
                self.persist_and_cache_dkg_entry(sender, Arc::clone(&entry))?;
                self.sign_dkg_message(sender, &entry, entry.hash())
            }
            PreparedMessages::Rotation(entry) => {
                let previous = self
                    .previous_output()
                    .cloned()
                    .ok_or_else(|| MpcError::NotReady("Rotation not started".into()))?;
                self.reject_unowned_rotation_indices(sender, &entry)?;
                self.persist_and_cache_rotation_entry(sender, Arc::clone(&entry))?;
                self.sign_rotation_messages(&previous, sender, &entry, entry.hash())
            }
            PreparedMessages::NonceGenerationAvid(avid) => {
                self.handle_avid_nonce_message(sender, &avid)
            }
            PreparedMessages::AvidNonceRetrieval => unreachable!("rejected above"),
        }
        .map(|signature| SendMessagesResponse { signature });
        if let Some(key) = cache_key
            && !matches!(result, Err(MpcError::InvalidConfig(_)))
        {
            self.message_responses.insert(key, result.clone());
        }
        result
    }

    pub(crate) fn begin_retrieve(
        &self,
        requester: Address,
        request: &RetrieveMessagesRequest,
    ) -> MpcResult<RetrieveOutcome> {
        if request.epoch == self.mpc_config.epoch {
            let cached = match request.protocol_type {
                ProtocolTypeIndicator::Dkg => self
                    .current_dkg_messages
                    .get_entry(&request.dealer)
                    .map(|entry| RetrieveReply::Dkg(entry.bytes().clone())),
                ProtocolTypeIndicator::KeyRotation => self
                    .current_rotation_messages
                    .get_entry(&request.dealer)
                    .map(|entry| RetrieveReply::Rotation(entry.bytes().clone())),
                ProtocolTypeIndicator::NonceGeneration => None,
            };
            if let Some(reply) = cached {
                return Ok(RetrieveOutcome::Ready(reply));
            }
            if self
                .skipped_rows
                .contains(&(request.protocol_type, request.dealer))
            {
                return Err(MpcError::NotFound(format!(
                    "stored row for dealer {:?} was refused at load",
                    request.dealer
                )));
            }
        }
        if request.protocol_type == ProtocolTypeIndicator::NonceGeneration {
            let batch_index = request.batch_index.ok_or_else(|| {
                MpcError::NotFound("batch_index required for nonce gen retrieval".into())
            })?;
            {
                if request.epoch != self.mpc_config.epoch {
                    return Err(MpcError::NotFound(
                        "AVID retrieval serves the current epoch only".into(),
                    ));
                }
                let key = (batch_index, request.dealer);
                let round_state = self.current_avid_round_state.get(&key).cloned();
                let held = self.avid_held_echoes.get(&key).cloned();
                return Ok(RetrieveOutcome::NeedsAvidStore(AvidPending {
                    epoch: self.mpc_config.epoch,
                    batch_index,
                    dealer: request.dealer,
                    requester,
                    round_state: match round_state {
                        Some(state) => Lookup::Resolved(state),
                        None => Lookup::Pending,
                    },
                    held: match held {
                        Some(echoes) => Lookup::Resolved(echoes),
                        None => Lookup::Pending,
                    },
                }));
            }
        }
        Ok(RetrieveOutcome::NeedsStore)
    }

    pub fn handle_complain_request(
        &mut self,
        caller: Address,
        request: &ComplainRequest,
    ) -> MpcResult<ComplaintResponse> {
        let response = self.complaint_response(caller, request)?;
        if !self
            .complaint_response_policy
            .allows(request.epoch, &request.dealer)
        {
            tracing::warn!(
                "Withholding the response to a complaint from {caller:?}: dealer {:?}, epoch {}, \
                 protocol {:?}",
                request.dealer,
                request.epoch,
                request.protocol_type,
            );
            return Err(MpcError::ComplaintWithheld {
                epoch: request.epoch,
                dealer: request.dealer,
            });
        }
        tracing::info!(
            "Serving the response to a complaint from {caller:?}: dealer {:?}, epoch {}, \
             protocol {:?}",
            request.dealer,
            request.epoch,
            request.protocol_type,
        );
        Ok(response)
    }

    /// Verifies a complaint and computes the response to it, without
    /// releasing it.
    fn complaint_response(
        &mut self,
        caller: Address,
        request: &ComplainRequest,
    ) -> MpcResult<ComplaintResponse> {
        if let Some(refusal) = self.identified_bad_nodes.complaint_refusal(
            request.protocol_type,
            request.epoch,
            &caller,
            &request.dealer,
        ) {
            return Err(MpcError::ComplaintRefused(refusal));
        }
        if request.epoch == self.mpc_config.epoch && !self.is_committee_member() {
            return Err(MpcError::InvalidMessage {
                sender: caller,
                reason: format!(
                    "not in the epoch {} committee: no receiver role this epoch",
                    self.mpc_config.epoch
                ),
            });
        }
        let cache_key = match request.protocol_type {
            ProtocolTypeIndicator::Dkg => ComplaintResponsesKey::Dkg {
                dealer: request.dealer,
            },
            ProtocolTypeIndicator::KeyRotation => {
                let share_index = request
                    .share_index
                    .ok_or_else(|| MpcError::InvalidMessage {
                        sender: request.dealer,
                        reason: "Rotation complaint requires share_index".into(),
                    })?;
                if request.epoch == self.mpc_config.epoch {
                    let owns = match self.previous_share_ids_of(&request.dealer) {
                        Ok(owned) => owned.contains(&share_index),
                        Err(MpcError::InvalidMessage { .. }) => false,
                        Err(e) => return Err(e),
                    };
                    if !owns {
                        return Err(MpcError::InvalidMessage {
                            sender: caller,
                            reason: format!(
                                "Share index {} does not belong to dealer {}",
                                share_index, request.dealer
                            ),
                        });
                    }
                }
                ComplaintResponsesKey::Rotation {
                    dealer: request.dealer,
                    share_index,
                }
            }
            ProtocolTypeIndicator::NonceGeneration => {
                let batch_index = request
                    .batch_index
                    .ok_or_else(|| MpcError::InvalidMessage {
                        sender: request.dealer,
                        reason: "batch_index required for nonce complaint".into(),
                    })?;
                ComplaintResponsesKey::NonceGeneration {
                    batch_index,
                    dealer: request.dealer,
                }
            }
        };
        // It is safe to return a response from cache since we already know that dealer was malicious.
        let cache_is_current = request.epoch == self.mpc_config.epoch;
        if cache_is_current && let Some(cached_response) = self.complaint_responses.get(&cache_key)
        {
            return Ok(cached_response.clone());
        }
        if matches!(
            request.complaint,
            ProtocolComplaint::AvidReveal(_) | ProtocolComplaint::AvidBlame { .. }
        ) {
            if request.protocol_type != ProtocolTypeIndicator::NonceGeneration {
                return Err(MpcError::InvalidMessage {
                    sender: caller,
                    reason: "AVID complaints require the nonce-generation protocol type".into(),
                });
            }
            let response = self.handle_avid_nonce_complaint_request(caller, request)?;
            if cache_is_current {
                self.complaint_responses.insert(cache_key, response.clone());
                if let ComplaintResponsesKey::NonceGeneration {
                    batch_index,
                    dealer,
                } = cache_key
                {
                    self.cap_avid_dealer_state(dealer, batch_index);
                }
            }
            return Ok(response);
        }
        let responses = match cache_key {
            ComplaintResponsesKey::Dkg { .. } => {
                self.dkg_complaint_response(caller, request, cache_is_current)?
            }
            ComplaintResponsesKey::Rotation { share_index, .. } => {
                self.rotation_complaint_response(caller, request, share_index, cache_is_current)?
            }
            ComplaintResponsesKey::NonceGeneration { .. } => {
                return Err(MpcError::InvalidMessage {
                    sender: caller,
                    reason: "nonce complaints must be AVID complaints".into(),
                });
            }
        };
        if cache_is_current {
            self.complaint_responses
                .insert(cache_key, responses.clone());
        }
        Ok(responses)
    }

    fn dkg_complaint_response(
        &self,
        caller: Address,
        request: &ComplainRequest,
        cache_is_current: bool,
    ) -> MpcResult<ComplaintResponse> {
        let shape = self.shape_params();
        let cached = cache_is_current
            .then(|| {
                self.current_dkg_messages
                    .get_entry(&request.dealer)
                    .cloned()
            })
            .flatten();
        let stored;
        let (message, bytes, ciphertexts): (&avss::Message, &[u8], _) = match &cached {
            Some(entry) => (
                entry,
                entry.bytes(),
                stored_rows::avss_ciphertexts(
                    &shape,
                    request.epoch,
                    &request.dealer,
                    entry.bytes(),
                )?,
            ),
            None => {
                let bytes = self
                    .public_messages_store
                    .get_dealer_message(request.epoch, &request.dealer)
                    .map_err(|e| MpcError::StorageError(e.to_string()))?
                    .ok_or_else(|| MpcError::NotFound("No message from dealer".into()))?;
                let (message, ciphertexts) = stored_rows::avss_message_with_ciphertexts(
                    &shape,
                    request.epoch,
                    &request.dealer,
                    &bytes,
                )?;
                stored = (bytes, message);
                (&stored.1, &stored.0, ciphertexts)
            }
        };
        let (nodes, party_id, params) = self.config_for_epoch(request.epoch)?;
        let accuser_id = self.accuser_party_id(request.epoch, &caller)?;
        let session_id = self
            .base_session_id_for_epoch(request.epoch, &ProtocolType::Dkg)
            .dealer_session_id(&request.dealer);
        let partial_output = self.get_or_derive_dkg_output(
            &request.dealer,
            message,
            &ciphertexts,
            request.epoch,
            &session_id,
        )?;
        let encryption_key = self.encryption_key_for_epoch(request.epoch)?;
        let ProtocolComplaint::Avss(complaint) = &request.complaint else {
            return Err(MpcError::InvalidMessage {
                sender: request.dealer,
                reason: "DKG complaint requires an AVSS complaint".into(),
            });
        };
        let complaint_response = match wrong_length_accuser_complaint_response(
            &nodes,
            accuser_id,
            &ciphertexts,
            &session_id,
            complaint,
            &partial_output,
        )? {
            Some(response) => response,
            None => avss::Receiver::new(
                nodes,
                party_id,
                params,
                session_id.to_vec(),
                None,
                encryption_key.inner().clone(),
            )?
            .handle_complaint(message, accuser_id, complaint, &partial_output)?,
        };
        log_verified_messages_complaint(caller, request, Messages::DKG_VARIANT, bytes);
        Ok(ComplaintResponse::Dkg(complaint_response))
    }

    fn rotation_complaint_response(
        &self,
        caller: Address,
        request: &ComplainRequest,
        share_index: ShareIndex,
        cache_is_current: bool,
    ) -> MpcResult<ComplaintResponse> {
        let shape = self.shape_params();
        let cached = cache_is_current
            .then(|| {
                self.current_rotation_messages
                    .get_entry(&request.dealer)
                    .cloned()
            })
            .flatten();
        let stored_row;
        let row: &[u8] = match &cached {
            Some(entry) => entry.bytes(),
            None => {
                stored_row = self
                    .public_messages_store
                    .get_rotation_messages(request.epoch, &request.dealer)
                    .map_err(|e| MpcError::StorageError(e.to_string()))?
                    .ok_or_else(|| MpcError::NotFound("No message from dealer".into()))?;
                &stored_row
            }
        };
        let no_message = || {
            MpcError::ProtocolFailed(format!(
                "No rotation message for complained share_index {}",
                share_index
            ))
        };
        let entry =
            stored_rows::rotation_entry(&shape, request.epoch, &request.dealer, row, share_index)?
                .ok_or_else(no_message)?;
        let decoded;
        let (complained_message, ciphertexts) = match &cached {
            Some(cached_row) => (
                cached_row.get(&share_index).ok_or_else(no_message)?,
                stored_rows::avss_ciphertexts(&shape, request.epoch, &request.dealer, entry)?,
            ),
            None => {
                let (message, ciphertexts) = stored_rows::avss_message_with_ciphertexts(
                    &shape,
                    request.epoch,
                    &request.dealer,
                    entry,
                )?;
                decoded = message;
                (&decoded, ciphertexts)
            }
        };
        let (nodes, party_id, params) = self.config_for_epoch(request.epoch)?;
        let accuser_id = self.accuser_party_id(request.epoch, &caller)?;
        let session_id = self
            .base_session_id_for_epoch(request.epoch, &ProtocolType::KeyRotation)
            .rotation_session_id(&request.dealer, share_index);
        let complained_output = self.get_or_derive_rotation_output(
            &request.dealer,
            share_index,
            complained_message,
            &ciphertexts,
            request.epoch,
            &session_id,
        )?;
        let encryption_key = self.encryption_key_for_epoch(request.epoch)?;
        let ProtocolComplaint::Avss(complaint) = &request.complaint else {
            return Err(MpcError::InvalidMessage {
                sender: request.dealer,
                reason: "Rotation complaint requires an AVSS complaint".into(),
            });
        };
        let response = match wrong_length_accuser_complaint_response(
            &nodes,
            accuser_id,
            &ciphertexts,
            &session_id,
            complaint,
            &complained_output,
        )? {
            Some(response) => response,
            None => avss::Receiver::new(
                nodes,
                party_id,
                params,
                session_id.to_vec(),
                None,
                encryption_key.inner().clone(),
            )?
            .handle_complaint(
                complained_message,
                accuser_id,
                complaint,
                &complained_output,
            )?,
        };
        log_verified_messages_complaint(caller, request, Messages::ROTATION_VARIANT, row);
        Ok(ComplaintResponse::Rotation(response))
    }

    pub fn handle_get_public_mpc_output_request(
        &self,
        request: &GetPublicMpcOutputRequest,
    ) -> MpcResult<Arc<proto::GetPublicMpcOutputResponse>> {
        self.outputs
            .public()
            .lookup(request.epoch, self.mpc_config.epoch, self.previous_epoch)
    }

    // TODO: Consider making dealer and party flows concurrent
    pub async fn run_dkg(
        mpc_manager: &Arc<FairRwLock<Self>>,
        p2p_channel: &impl P2PChannel,
        tob_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        metrics: &Metrics,
    ) -> MpcResult<MpcOutput> {
        let certified = tob_channel.certified_dealers().await;
        let certified_reduced_weight: u32 =
            Self::verified_dealer_weight_blocking(mpc_manager, certified, metrics)
                .await
                .into_values()
                .sum();
        let threshold = mpc_manager.read().unwrap().mpc_config.threshold as u32;
        if certified_reduced_weight < threshold
            && let Err(e) =
                Self::run_dkg_as_dealer(mpc_manager, p2p_channel, tob_channel, metrics).await
        {
            tracing::error!("Dealer phase failed: {}. Continuing as party only.", e);
        }
        let output = Self::run_dkg_as_party(mpc_manager, p2p_channel, tob_channel, metrics).await?;
        mpc_manager
            .write()
            .unwrap()
            .set_current_output(output.clone());
        Ok(output)
    }

    /// Calls `on_previous_output` synchronously, outside the manager lock, once
    /// predecessor preparation succeeds and before any subsequent protocol await.
    pub async fn run_key_rotation(
        mpc_manager: &Arc<FairRwLock<Self>>,
        previous_certificates: &[VerifiedCertificateV1],
        onchain_mpc_key: &[u8],
        p2p_channel: &impl P2PChannel,
        ordered_broadcast_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        metrics: &Metrics,
        on_previous_output: impl FnOnce(u64, &MpcOutput) + Send,
    ) -> MpcResult<ReconfigOutcome> {
        let role = {
            let mgr = mpc_manager.read().unwrap();
            if mgr.is_committee_member() {
                RotationRole::DealerAndParty
            } else if mgr.is_previous_committee_member() {
                RotationRole::DealerOnly
            } else {
                return Ok(ReconfigOutcome::NoRole);
            }
        };
        tracing::info!("run_key_rotation: starting prepare_previous_output, role={role:?}");
        let _timer = metrics
            .mpc_rotation_prepare_previous_duration_seconds
            .with_label_values(&[MPC_LABEL_KEY_ROTATION])
            .start_timer();
        let (previous, is_member_of_previous_committee) = Self::prepare_previous_output(
            mpc_manager,
            previous_certificates,
            onchain_mpc_key,
            p2p_channel,
            metrics,
            role,
        )
        .await?;
        drop(_timer);
        tracing::info!(
            "run_key_rotation: prepare_previous_output complete, \
             is_member={is_member_of_previous_committee}",
        );
        let previous_epoch = {
            let mut mgr = mpc_manager.write().unwrap();
            mgr.set_previous_output(previous.clone());
            mgr.previous_epoch
        };
        on_previous_output(previous_epoch, &previous);
        {
            let mut mgr = mpc_manager.write().unwrap();
            // Load rotation messages from DB for restart recovery.
            // For live rotation this is a no-op (no messages stored yet).
            mgr.load_stored_rotation_messages(metrics)?;
        }
        // Optimization: a node that fell back to the new-member path has empty
        // key shares and cannot generate valid rotation messages.
        let has_previous_shares = !previous.key_shares.shares.is_empty();
        if is_member_of_previous_committee && !has_previous_shares {
            let owed_previous_shares = {
                let mgr = mpc_manager.read().unwrap();
                let address = mgr.address;
                mgr.previous_share_ids_of(&address)
                    .is_ok_and(|ids| !ids.is_empty())
            };
            if owed_previous_shares {
                tracing::warn!(
                    "run_key_rotation: in the previous committee but holding no shares to \
                     reshare; this node's previous-epoch weight will not reach the rotation"
                );
                metrics.mpc_rotation_previous_shares_missing_total.inc();
            } else {
                tracing::info!(
                    "run_key_rotation: in the previous committee with no reduced weight; \
                     nothing to reshare"
                );
            }
        }
        let should_deal = is_member_of_previous_committee && has_previous_shares && {
            let certified = ordered_broadcast_channel.certified_dealers().await;
            let verified =
                Self::verified_dealer_weight_blocking(mpc_manager, certified, metrics).await;
            let mgr = mpc_manager.read().unwrap();
            let prev_committee = mgr.previous_committee.as_ref().expect(
                "previous_committee must be set when is_member_of_previous_committee is true",
            );
            let prev_nodes = mgr
                .previous_nodes
                .as_ref()
                .expect("previous_nodes must be set when is_member_of_previous_committee is true");
            let certified_share_count: usize = verified
                .keys()
                .filter_map(|d| {
                    let messages = mgr.current_rotation_messages.get(d)?;
                    let party_id = prev_committee.index_of(d)? as u16;
                    let owned = prev_nodes.share_ids_of(party_id).ok()?;
                    Some(
                        owned
                            .iter()
                            .filter(|index| messages.contains_key(index))
                            .count(),
                    )
                })
                .sum();
            tracing::info!(
                "run_key_rotation: certified_share_count={certified_share_count}, \
                     threshold={}, skip_dealer={}",
                previous.threshold,
                certified_share_count >= previous.threshold as usize,
            );
            certified_share_count < previous.threshold as usize
        };
        let mut dealt = false;
        if should_deal {
            match Self::run_key_rotation_as_dealer(
                mpc_manager,
                &previous,
                p2p_channel,
                ordered_broadcast_channel,
                metrics,
            )
            .await
            {
                Ok(()) => dealt = true,
                Err(e) if role == RotationRole::DealerOnly => return Err(e),
                Err(e) => tracing::error!(
                    "Rotation dealer phase failed: {}. Continuing as party only.",
                    e
                ),
            }
        }
        if role == RotationRole::DealerOnly {
            let outcome = if dealt {
                ReconfigOutcome::Dealt
            } else if !has_previous_shares {
                ReconfigOutcome::NoShares
            } else {
                ReconfigOutcome::NotNeeded
            };
            tracing::info!(
                "run_key_rotation: dealer-only run complete, outcome={}",
                outcome.label()
            );
            return Ok(outcome);
        }
        tracing::info!(
            "run_key_rotation: entering party phase, previous_vk={}, \
             previous_threshold={}, previous_commitments_len={}",
            hex::encode(previous.public_key.to_byte_array()),
            previous.threshold,
            previous.commitments.len(),
        );
        let output = Self::run_key_rotation_as_party(
            mpc_manager,
            &previous,
            onchain_mpc_key,
            p2p_channel,
            ordered_broadcast_channel,
            metrics,
        )
        .await?;
        mpc_manager
            .write()
            .unwrap()
            .set_current_output(output.clone());
        Ok(ReconfigOutcome::Output(output))
    }

    pub async fn run_nonce_dealer_phase(
        mpc_manager: &Arc<FairRwLock<Self>>,
        batch_index: u32,
        p2p_channel: &impl P2PChannel,
        tob_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        metrics: &Metrics,
    ) {
        Self::prune_nonce_state(mpc_manager, batch_index);
        let certified = tob_channel.certified_dealers().await;
        let certified_reduced_weight: u32 =
            Self::verified_dealer_weight_blocking(mpc_manager, certified, metrics)
                .await
                .into_values()
                .sum();
        let required_reduced_weight = mpc_manager.read().unwrap().required_nonce_weight();
        if certified_reduced_weight < required_reduced_weight {
            {
                let mgr = mpc_manager.read().unwrap();
                if mgr.this_node_deals_nothing() {
                    tracing::debug!(
                        "Skipping nonce dealing for batch {batch_index}: this node has no \
                         reduced weight in this committee"
                    );
                    return;
                }
            }
            let dealer_result = Self::run_as_avid_nonce_dealer(
                mpc_manager,
                batch_index,
                p2p_channel,
                tob_channel,
                metrics,
            )
            .await;
            if let Err(e) = dealer_result {
                tracing::error!("Nonce dealer phase failed for batch {batch_index}: {e}");
            }
        }
    }

    pub(crate) async fn run_avid_nonce_party_phase(
        mpc_manager: &Arc<FairRwLock<Self>>,
        batch_index: u32,
        p2p_channel: &impl P2PChannel,
        admitted: &AdmittedNonceDealers,
        watch: Option<NoncePartyWatch<'_>>,
        metrics: &Metrics,
    ) -> MpcResult<NoncePartyOutcome> {
        let party_phase = AvidPartyPhaseMark::new(mpc_manager, batch_index);
        let admission = Self::run_as_avid_nonce_party(
            mpc_manager,
            batch_index,
            p2p_channel,
            admitted,
            watch,
            metrics,
        )
        .await?;
        let mut mgr = mpc_manager.write().unwrap();
        party_phase.end(&mut mgr);
        let (pre_filter, dealers, outputs) = consume_certified_nonce_outputs(
            &mut mgr.dealer_avid_nonce_outputs,
            batch_index,
            &admission.certified,
            |tagged| tagged.cert_digest.is_some(),
            |tagged| tagged.output.clone(),
        );
        Self::finish_nonce_party_phase(
            &mgr,
            batch_index,
            admitted.cutoff_ms,
            admission,
            pre_filter,
            dealers,
            outputs,
        )
    }

    fn finish_nonce_party_phase(
        mgr: &Self,
        batch_index: u32,
        cutoff_ms: Option<u64>,
        admission: NoncePartyAdmission,
        pre_filter: usize,
        dealers: Vec<Address>,
        outputs: Vec<batch_avss_avid::ReceiverOutput>,
    ) -> MpcResult<NoncePartyOutcome> {
        let mut unmaterialised: Vec<Address> = if dealers.len() == admission.certified.len() {
            Vec::new()
        } else {
            admission
                .certified
                .iter()
                .filter(|dealer| {
                    !dealers.contains(dealer)
                        && !Self::dealer_deals_nothing(
                            &mgr.committee,
                            &mgr.mpc_config.nodes,
                            dealer,
                        )
                })
                .copied()
                .collect()
        };
        unmaterialised.sort();
        let mut local_skips = admission.local_skips;
        local_skips.extend(unmaterialised.iter().map(|&dealer| LocalSkip {
            dealer,
            reason: LocalSkipReason::Unmaterialised,
        }));
        tracing::info!(
            "nonce party phase: epoch={}, batch_index={batch_index}, \
             cutoff_ms={cutoff_ms:?}, {pre_filter} outputs before filter, {} after, \
             local_skips={} ({} certified without an output). \
             dealers={dealers:?}",
            mgr.mpc_config.epoch,
            dealers.len(),
            local_skips.len(),
            unmaterialised.len(),
        );
        Ok(NoncePartyOutcome {
            outputs,
            local_skips,
        })
    }

    pub(crate) fn window_certified_nonce_dealers<T: NonceCertTimestamp>(
        &self,
        certs: &VerifiedNonceCerts<T>,
    ) -> (HashSet<Address>, NonceCollectionWindow) {
        let (admitted, window) = self.certified_nonce_dealers_in_window(
            certs,
            self.nonce_collection_window(),
            |_, _| true,
        );
        (admitted.into_iter().map(|a| a.dealer).collect(), window)
    }

    fn certified_nonce_dealers_in_window<T: NonceCertTimestamp>(
        &self,
        certs: &VerifiedNonceCerts<T>,
        mut window: NonceCollectionWindow,
        admit: impl Fn(&T, Option<CertKind>) -> bool,
    ) -> (Vec<AdmittedCertRef>, NonceCollectionWindow) {
        let mut admitted: Vec<AdmittedCertRef> = Vec::new();
        let mut certified = HashSet::new();
        for (index, (table_dealer, cert)) in certs.as_slice().iter().enumerate() {
            let dealer = match cert.signed_dealer(self.mpc_config.epoch) {
                Some(signed) => {
                    if signed != *table_dealer {
                        tracing::warn!(
                            "Nonce cert served under table key {:?} but signed for dealer {:?}; \
                             counting the signed dealer",
                            table_dealer,
                            signed
                        );
                    }
                    signed
                }
                None => *table_dealer,
            };
            if certified.contains(&dealer) {
                continue;
            }
            if !admit(cert, certs.kind_of(table_dealer)) {
                continue;
            }
            let Some(admission) = window.try_admit(cert.nonce_timestamp_ms()) else {
                break;
            };
            if let Some(party_id) = self.committee.index_of(&dealer)
                && let Ok(w) = self.mpc_config.nodes.weight_of(party_id as u16)
            {
                if w == 0 {
                    continue;
                }
                window.record(admission, w as u32);
                certified.insert(dealer);
                admitted.push(AdmittedCertRef {
                    dealer,
                    index,
                    kind: certs.kind_of(table_dealer),
                });
            }
        }
        (admitted, window)
    }

    pub(crate) fn avid_admitted_nonce_weight(
        &self,
        certs: &VerifiedNonceCerts<CertificateV1>,
        settled_cutoff_ms: Option<u64>,
    ) -> u32 {
        self.avid_admitted_walk(certs, settled_cutoff_ms).1.weight()
    }

    fn avid_admitted_walk(
        &self,
        certs: &VerifiedNonceCerts<CertificateV1>,
        settled_cutoff_ms: Option<u64>,
    ) -> (Vec<AdmittedCertRef>, NonceCollectionWindow) {
        let window = match settled_cutoff_ms {
            Some(cutoff_ms) => {
                NonceCollectionWindow::with_cutoff(self.required_nonce_weight(), Some(cutoff_ms))
            }
            None => self.nonce_collection_window(),
        };
        self.certified_nonce_dealers_in_window(certs, window, self.avid_admission())
    }

    pub(crate) fn avid_admitted_nonce_dealers(
        &self,
        certs: &VerifiedNonceCerts<CertificateV1>,
        settled_cutoff_ms: Option<u64>,
    ) -> MpcResult<AdmittedNonceDealers> {
        let (admitted, window) = self.avid_admitted_walk(certs, settled_cutoff_ms);
        let slice = certs.as_slice();
        let dealers = admitted
            .into_iter()
            .map(|a| {
                let (_, cert) = slice.get(a.index).ok_or_else(|| {
                    MpcError::InvalidCertificate(format!(
                        "admitted dealer {:?} indexes outside the cert list",
                        a.dealer
                    ))
                })?;
                let kind = a.kind.ok_or_else(|| {
                    MpcError::InvalidCertificate(format!(
                        "admitted dealer {:?} carries no signing domain",
                        a.dealer
                    ))
                })?;
                Ok(AdmittedNonceDealer {
                    dealer: a.dealer,
                    cert: cert.clone(),
                    kind,
                })
            })
            .collect::<MpcResult<Vec<_>>>()?;
        Ok(AdmittedNonceDealers {
            weight: window.weight(),
            required_weight: window.required_weight(),
            cutoff_ms: window.cutoff_ms(),
            window_closed: window.closed(),
            dealers,
        })
    }

    fn avid_admission(&self) -> impl Fn(&CertificateV1, Option<CertKind>) -> bool + '_ {
        move |stamped, kind| {
            let CertificateV1::NonceGeneration { cert, .. } = stamped else {
                return false;
            };
            let dealer = &cert.message().dealer_address;
            let signer_weight = match self.reduced_weight_of_cert(cert) {
                Ok(weight) => weight,
                Err(e) => {
                    tracing::info!("Unreadable nonce cert signers for {:?}: {}", dealer, e);
                    return false;
                }
            };
            let required = match kind {
                Some(kind) => Self::required_cert_weight(
                    &self.mpc_config.nodes,
                    self.mpc_config.max_faulty,
                    kind,
                ),
                None => {
                    tracing::warn!(
                        "Excluding AVID nonce cert for dealer {:?} from sizing: \
                         no signing domain classified it",
                        dealer,
                    );
                    return false;
                }
            };
            if signer_weight < required {
                tracing::warn!(
                    "Excluding AVID nonce cert for dealer {:?} from sizing: \
                     signer weight {} below the {:?} bar {}",
                    dealer,
                    signer_weight,
                    kind,
                    required,
                );
                return false;
            }
            true
        }
    }

    pub(crate) async fn verified_nonce_certs<T>(
        mpc_manager: &Arc<FairRwLock<Self>>,
        epoch: u64,
        certs: Vec<(Address, T)>,
        batch_index: u32,
        adjudicated: &mut HashMap<Address, AdjudicatedCert>,
        metrics: &Metrics,
    ) -> VerifiedNonceCerts<T>
    where
        T: NonceCertToVerify,
    {
        let mut verified = Vec::with_capacity(certs.len());
        let mut kinds: HashMap<Address, CertKind> = HashMap::new();
        for (dealer, cert) in certs {
            if let Some(&adjudged) = adjudicated.get(&dealer) {
                if let AdjudicatedCert::Accepted(kind) = adjudged {
                    if let Some(kind) = kind {
                        kinds.insert(dealer, kind);
                    }
                    verified.push((dealer, cert));
                }
                continue;
            }
            let dealer_cert = match cert.to_dealer_certificate(epoch) {
                Ok(dealer_cert) => dealer_cert,
                Err(e) => {
                    tracing::warn!(
                        "dropping malformed nonce cert from {dealer:?} for epoch {epoch}: {e}"
                    );
                    metrics
                        .mpc_certs_rejected_total
                        .with_label_values(&[MPC_LABEL_NONCE_GENERATION, "malformed"])
                        .inc();
                    adjudicated.insert(dealer, AdjudicatedCert::Rejected);
                    continue;
                }
            };
            let mgr = Arc::clone(mpc_manager);
            let _verify_timer = metrics
                .mpc_cert_verify_duration_seconds
                .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
                .start_timer();
            let verification = spawn_blocking(move || {
                let mgr = mgr.read().unwrap();
                let unclassified =
                    UnclassifiedNonceCert::from_dealer_certificate(&dealer_cert, batch_index);
                mgr.verify_and_classify_nonce_cert(&unclassified)
                    .map_err(|e| {
                        let reason = mgr.rejection_reason(
                            &dealer_cert,
                            mgr.nonce_cert_required_weight(&unclassified),
                        );
                        (e, reason)
                    })
            })
            .await;
            match verification {
                Ok((kind, _)) => {
                    adjudicated.insert(dealer, AdjudicatedCert::Accepted(kind));
                    if let Some(kind) = kind {
                        kinds.insert(dealer, kind);
                    }
                    verified.push((dealer, cert));
                }
                Err((e, reason)) => {
                    tracing::warn!(
                        "dropping nonce cert with invalid signature from {dealer:?} for epoch \
                         {epoch}: {e}"
                    );
                    metrics
                        .mpc_certs_rejected_total
                        .with_label_values(&[MPC_LABEL_NONCE_GENERATION, reason])
                        .inc();
                    adjudicated.insert(dealer, AdjudicatedCert::Rejected);
                }
            }
        }
        VerifiedNonceCerts::new(verified, kinds)
    }

    async fn run_dkg_as_dealer(
        mpc_manager: &Arc<FairRwLock<Self>>,
        p2p_channel: &impl P2PChannel,
        tob_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        metrics: &Metrics,
    ) -> MpcResult<()> {
        // TODO(Optimization): Skip dealer phase if certificate is already on TOB
        let _timer = metrics
            .mpc_dealer_crypto_duration_seconds
            .with_label_values(&[MPC_LABEL_DKG])
            .start_timer();
        let dealer_data = {
            let mgr = Arc::clone(mpc_manager);
            spawn_blocking(move || {
                let mut rng = rand::thread_rng();
                let mut mgr = mgr.write().unwrap();
                mgr.prepare_dkg_dealer_flow(&mut rng)
            })
            .await?
        };
        drop(_timer);
        let mut aggregator = dealer_data
            .committee
            .reduced_signature_aggregator(
                dealer_data.hashi_id,
                dealer_data.messages_hash.clone(),
                &dealer_data.nodes,
            )
            .map_err(|e| MpcError::InvalidConfig(e.to_string()))?;
        aggregator
            .add_signature(
                dealer_data.my_signature.ok_or_else(|| {
                    MpcError::InvalidConfig(
                        "a DKG dealer always deals to the committee it belongs to, so it must have acked its own deal".into(),
                    )
                })?,
            )
            .expect("own signature must always verify");
        let _timer = metrics
            .mpc_p2p_broadcast_duration_seconds
            .with_label_values(&[MPC_LABEL_DKG])
            .start_timer();
        let request = Arc::new(dealer_data.request.clone());
        let requests = dealer_data
            .recipients
            .iter()
            .map(|addr| (*addr, Arc::clone(&request)))
            .collect();
        collect_dealer_signatures(
            &mut aggregator,
            requests,
            DealerStopRule {
                threshold: dealer_data.required_reduced_weight,
                grace: Duration::ZERO,
            },
            p2p_channel,
            MPC_LABEL_DKG,
            metrics,
        )
        .await;
        drop(_timer);
        if aggregator.reduced_weight_reached(dealer_data.required_reduced_weight) {
            let dkg_cert = aggregator
                .finish()
                .expect("signatures should always be valid");
            let cert = CertificateV1::Dkg(dkg_cert);
            publish_dealer_cert(tob_channel, cert, MPC_LABEL_DKG, metrics).await?;
        } else {
            tracing::warn!(
                "Dealer: insufficient signatures ({} < {}); publishing no cert",
                aggregator.reduced_weight(),
                dealer_data.required_reduced_weight,
            );
            metrics
                .mpc_dealer_cert_shortfall_total
                .with_label_values(&[MPC_LABEL_DKG])
                .inc();
            return Err(MpcError::NotEnoughApprovals {
                needed: dealer_data.required_reduced_weight as usize,
                got: aggregator.reduced_weight() as usize,
            });
        }
        Ok(())
    }

    async fn run_dkg_as_party(
        mpc_manager: &Arc<FairRwLock<Self>>,
        p2p_channel: &impl P2PChannel,
        tob_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        metrics: &Metrics,
    ) -> MpcResult<MpcOutput> {
        let threshold = {
            let mgr = mpc_manager.read().unwrap();
            mgr.mpc_config.threshold as u32
        };
        let mut certified_dealers = HashSet::new();
        let mut dealer_weight_sum = 0u32;
        loop {
            if dealer_weight_sum >= threshold {
                break;
            }
            let _timer = metrics
                .mpc_tob_poll_duration_seconds
                .with_label_values(&[MPC_LABEL_DKG])
                .start_timer();
            let cert = tob_channel
                .receive()
                .await
                .map_err(|e| MpcError::BroadcastError(e.to_string()))?;
            drop(_timer);
            let CertificateV1::Dkg(dkg_cert) = cert else {
                continue;
            };
            let message = dkg_cert.message();
            let dealer = message.dealer_address;
            if certified_dealers.contains(&dealer) {
                continue;
            }
            {
                let _timer = metrics
                    .mpc_cert_verify_duration_seconds
                    .with_label_values(&[MPC_LABEL_DKG])
                    .start_timer();
                let mgr = Arc::clone(mpc_manager);
                let cert = dkg_cert.clone();
                let verified = spawn_blocking(move || {
                    let mgr = mgr.read().unwrap();
                    mgr.verify_certificate(CertificateV1::Dkg(cert)).map(|_| ())
                })
                .await;
                drop(_timer);
                if let Err(e) = verified {
                    tracing::warn!("Rejected DKG cert from {:?}: {}", &dealer, e);
                    let reason = {
                        let mgr = mpc_manager.read().unwrap();
                        mgr.rejection_reason(
                            &dkg_cert,
                            mgr.key_generation_cert_quorum(dkg_cert.epoch()),
                        )
                    };
                    metrics
                        .mpc_certs_rejected_total
                        .with_label_values(&[MPC_LABEL_DKG, reason])
                        .inc();
                    continue;
                }
            }
            let needs_retrieval = {
                let mgr = mpc_manager.read().unwrap();
                mgr.current_dkg_messages
                    .get_entry(&dealer)
                    .is_none_or(|entry| entry.hash() != message.messages_hash)
            };
            if needs_retrieval {
                tracing::info!(
                    "Certificate from dealer {:?} received but message missing or hash mismatch, retrieving from signers",
                    &dealer
                );
                let _timer = metrics
                    .mpc_message_retrieval_duration_seconds
                    .with_label_values(&[MPC_LABEL_DKG])
                    .start_timer();
                Self::retrieve_dealer_message(mpc_manager, message, &dkg_cert, p2p_channel, metrics)
                    .await
                    .map_err(|e| {
                        tracing::error!(
                            "Failed to retrieve message from any signer for dealer {:?}: {}. Certificate exists but message unavailable from all signers.",
                            &dealer,
                            e
                        );
                        e
                    })?;
                drop(_timer);
                // Delete stale output from the RPC handler so the party phase
                // reprocesses with the retrieved (certified) message.
                mpc_manager
                    .write()
                    .unwrap()
                    .dealer_outputs
                    .remove(&DealerOutputsKey::Dkg(dealer));
            }
            let _timer = metrics
                .mpc_message_process_duration_seconds
                .with_label_values(&[MPC_LABEL_DKG])
                .start_timer();
            let has_complaint = {
                let mgr = Arc::clone(mpc_manager);
                spawn_blocking(move || {
                    let mut mgr = mgr.write().unwrap();
                    if !mgr
                        .dealer_outputs
                        .contains_key(&DealerOutputsKey::Dkg(dealer))
                        && !mgr
                            .complaints_to_process
                            .contains_key(&ComplaintsToProcessKey::Dkg(dealer))
                    {
                        mgr.process_certified_dkg_message(dealer)?;
                    }
                    Ok::<_, MpcError>(
                        mgr.complaints_to_process
                            .contains_key(&ComplaintsToProcessKey::Dkg(dealer)),
                    )
                })
                .await?
            };
            drop(_timer);
            if has_complaint {
                tracing::info!(
                    "DKG complaint detected for dealer {:?}, recovering via Complain RPC",
                    dealer
                );
                let _timer = metrics
                    .mpc_complaint_recovery_duration_seconds
                    .with_label_values(&[MPC_LABEL_DKG])
                    .start_timer();
                let (signers, epoch, message) = {
                    let mgr = mpc_manager.read().unwrap();
                    let signers = mgr
                        .committee
                        .signers(dkg_cert.committee_signature())
                        .map_err(|e| {
                            MpcError::InvalidCertificate(format!("cert signers unavailable: {e}"))
                        })?;
                    let message = mgr
                        .current_dkg_messages
                        .get_entry(&dealer)
                        .cloned()
                        .ok_or_else(|| {
                            MpcError::ProtocolFailed(format!(
                                "No DKG message for dealer {:?} during complaint recovery",
                                dealer
                            ))
                        })?;
                    (signers, mgr.mpc_config.epoch, message)
                };
                let recovered = Self::recover_dkg_shares_via_complaint(
                    mpc_manager,
                    &dealer,
                    &message,
                    signers,
                    p2p_channel,
                    epoch,
                    metrics,
                )
                .await?;
                {
                    let mut mgr = mpc_manager.write().unwrap();
                    mgr.dealer_outputs
                        .insert(DealerOutputsKey::Dkg(dealer), recovered);
                    mgr.complaints_to_process
                        .remove(&ComplaintsToProcessKey::Dkg(dealer));
                }
                drop(_timer);
            }
            let dealer_weight = {
                let mgr = mpc_manager.read().unwrap();
                if !mgr
                    .dealer_outputs
                    .contains_key(&DealerOutputsKey::Dkg(dealer))
                {
                    // Processing a certified dealer either stores an output, directly or via
                    // complaint recovery, or returns an error above, so a missing output is a
                    // bug. Skipping the dealer could make the parties disagree on the set of
                    // dealers.
                    return Err(MpcError::ProtocolFailed(format!(
                        "No dealer output for certified dealer {dealer:?} after processing"
                    )));
                }
                match Self::certified_dealer_party_id(&mgr.committee, &dealer).and_then(|id| {
                    mgr.mpc_config.nodes.weight_of(id).map_err(|_| {
                        MpcError::InvalidCertificate(format!(
                            "No reduced weight for certified dealer {dealer:?}"
                        ))
                    })
                }) {
                    Ok(weight) => weight,
                    Err(e) => {
                        tracing::warn!("Skipping certified dealer: {e}");
                        metrics
                            .mpc_certs_rejected_total
                            .with_label_values(&[MPC_LABEL_DKG, "dealer"])
                            .inc();
                        continue;
                    }
                }
            };
            dealer_weight_sum += dealer_weight as u32;
            certified_dealers.insert(dealer);
        }
        let _timer = metrics
            .mpc_completion_duration_seconds
            .with_label_values(&[MPC_LABEL_DKG])
            .start_timer();
        let output = {
            let mgr = Arc::clone(mpc_manager);
            spawn_blocking(move || {
                let mgr = mgr.read().unwrap();
                mgr.complete_dkg(certified_dealers.into_iter())
            })
            .await?
        };
        drop(_timer);
        Ok(output)
    }

    async fn run_key_rotation_as_dealer(
        mpc_manager: &Arc<FairRwLock<Self>>,
        previous: &MpcOutput,
        p2p_channel: &impl P2PChannel,
        ordered_broadcast_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        metrics: &Metrics,
    ) -> MpcResult<()> {
        // TODO(Optimization): Skip dealer phase if certificate is already on TOB
        let _timer = metrics
            .mpc_dealer_crypto_duration_seconds
            .with_label_values(&[MPC_LABEL_KEY_ROTATION])
            .start_timer();
        let dealer_data = {
            let mgr = Arc::clone(mpc_manager);
            let previous = previous.clone();
            spawn_blocking(move || {
                let mut rng = rand::thread_rng();
                let mut mgr = mgr.write().unwrap();
                mgr.prepare_rotation_dealer_flow(&previous, &mut rng)
            })
            .await?
        };
        drop(_timer);
        let mut aggregator = dealer_data
            .committee
            .reduced_signature_aggregator(
                dealer_data.hashi_id,
                dealer_data.messages_hash.clone(),
                &dealer_data.nodes,
            )
            // Not a crypto failure: the local `nodes` do not match the committee
            // they are being aggregated against.
            .map_err(|e| MpcError::InvalidConfig(e.to_string()))?;
        if let Some(my_signature) = dealer_data.my_signature {
            aggregator
                .add_signature(my_signature)
                .expect("own signature must always verify");
        }
        let _timer = metrics
            .mpc_p2p_broadcast_duration_seconds
            .with_label_values(&[MPC_LABEL_KEY_ROTATION])
            .start_timer();
        let request = Arc::new(dealer_data.request.clone());
        let requests = dealer_data
            .recipients
            .iter()
            .map(|addr| (*addr, Arc::clone(&request)))
            .collect();
        collect_dealer_signatures(
            &mut aggregator,
            requests,
            DealerStopRule {
                threshold: dealer_data.required_reduced_weight,
                grace: Duration::ZERO,
            },
            p2p_channel,
            MPC_LABEL_KEY_ROTATION,
            metrics,
        )
        .await;
        drop(_timer);
        if aggregator.reduced_weight_reached(dealer_data.required_reduced_weight) {
            let rotation_cert = aggregator
                .finish()
                .map_err(|e| MpcError::InvalidConfig(e.to_string()))?;
            let cert = CertificateV1::Rotation(rotation_cert);
            publish_dealer_cert(
                ordered_broadcast_channel,
                cert,
                MPC_LABEL_KEY_ROTATION,
                metrics,
            )
            .await?;
        } else {
            tracing::warn!(
                "Dealer: insufficient signatures ({} < {}); publishing no cert",
                aggregator.reduced_weight(),
                dealer_data.required_reduced_weight,
            );
            metrics
                .mpc_dealer_cert_shortfall_total
                .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                .inc();
            return Err(MpcError::NotEnoughApprovals {
                needed: dealer_data.required_reduced_weight as usize,
                got: aggregator.reduced_weight() as usize,
            });
        }
        Ok(())
    }

    async fn run_key_rotation_as_party(
        mpc_manager: &Arc<FairRwLock<Self>>,
        previous: &MpcOutput,
        onchain_mpc_key: &[u8],
        p2p_channel: &impl P2PChannel,
        ordered_broadcast_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        metrics: &Metrics,
    ) -> MpcResult<MpcOutput> {
        let mut certified_share_indices: Vec<(Address, ShareIndex)> = Vec::new();
        let mut certified_dealers = HashSet::new();
        tracing::info!(
            "run_key_rotation_as_party: waiting for certs (threshold={})",
            previous.threshold,
        );
        loop {
            if certified_share_indices.len() >= previous.threshold as usize {
                break;
            }
            let _timer = metrics
                .mpc_tob_poll_duration_seconds
                .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                .start_timer();
            let cert = ordered_broadcast_channel
                .receive()
                .await
                .map_err(|e| MpcError::BroadcastError(e.to_string()))?;
            drop(_timer);
            let CertificateV1::Rotation(rotation_cert) = cert else {
                continue;
            };
            let message = rotation_cert.message();
            let dealer = message.dealer_address;
            if certified_dealers.contains(&dealer) {
                continue;
            }
            {
                let _timer = metrics
                    .mpc_cert_verify_duration_seconds
                    .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                    .start_timer();
                let mgr = Arc::clone(mpc_manager);
                let cert = rotation_cert.clone();
                let verified = spawn_blocking(move || {
                    let mgr = mgr.read().unwrap();
                    mgr.verify_certificate(CertificateV1::Rotation(cert))
                        .map(|_| ())
                })
                .await;
                drop(_timer);
                if let Err(e) = verified {
                    tracing::warn!("Rejected rotation cert from {:?}: {}", &dealer, e);
                    let reason = {
                        let mgr = mpc_manager.read().unwrap();
                        mgr.rejection_reason(
                            &rotation_cert,
                            mgr.key_generation_cert_quorum(rotation_cert.epoch()),
                        )
                    };
                    metrics
                        .mpc_certs_rejected_total
                        .with_label_values(&[MPC_LABEL_KEY_ROTATION, reason])
                        .inc();
                    continue;
                }
            }
            let dealer_share_indices = {
                let mgr = mpc_manager.read().unwrap();
                mgr.previous_share_ids_of(&dealer)?
            };
            let needs_retrieval = {
                let mgr = mpc_manager.read().unwrap();
                mgr.current_rotation_messages
                    .get_entry(&dealer)
                    .is_none_or(|entry| entry.hash() != message.messages_hash)
            };
            if needs_retrieval {
                tracing::info!(
                    "Rotation messages from dealer {:?} not available or hash mismatch, retrieving from signers",
                    dealer
                );
                let _timer = metrics
                    .mpc_message_retrieval_duration_seconds
                    .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                    .start_timer();
                Self::retrieve_rotation_messages(
                    mpc_manager,
                    message,
                    &rotation_cert,
                    p2p_channel,
                    metrics,
                )
                .await
                .map_err(|e| {
                    tracing::error!(
                        "Failed to retrieve rotation messages for dealer {:?}: {}",
                        dealer,
                        e
                    );
                    e
                })?;
                drop(_timer);
                // Delete stale outputs from the RPC handler so the party phase
                // reprocesses with the retrieved (certified) messages.
                {
                    let mut mgr = mpc_manager.write().unwrap();
                    for idx in &dealer_share_indices {
                        mgr.dealer_outputs
                            .remove(&DealerOutputsKey::Rotation(dealer, *idx));
                    }
                }
            }
            {
                let _timer = metrics
                    .mpc_message_process_duration_seconds
                    .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                    .start_timer();
                let mgr = Arc::clone(mpc_manager);
                let previous = previous.clone();
                let share_indices = dealer_share_indices.clone();
                spawn_blocking(move || {
                    let mut mgr = mgr.write().unwrap();
                    if share_indices.iter().any(|idx| {
                        !mgr.dealer_outputs
                            .contains_key(&DealerOutputsKey::Rotation(dealer, *idx))
                            && !mgr.complaints_to_process.contains_key(
                                &ComplaintsToProcessKey::Rotation {
                                    epoch: mgr.mpc_config.epoch,
                                    dealer,
                                    share_index: *idx,
                                },
                            )
                    }) {
                        mgr.process_certified_rotation_message(&dealer, &previous, &share_indices)?;
                    }
                    Ok::<_, MpcError>(())
                })
                .await?;
                drop(_timer);
            }
            let (signers, epoch, rotation_msgs) = {
                let mgr = mpc_manager.read().unwrap();
                let signers = mgr
                    .committee
                    .signers(rotation_cert.committee_signature())
                    .map_err(|e| {
                        MpcError::InvalidCertificate(format!("cert signers unavailable: {e}"))
                    })?;
                let msgs = mgr
                    .current_rotation_messages
                    .get_entry(&dealer)
                    .cloned()
                    .ok_or_else(|| {
                        MpcError::ProtocolFailed(format!(
                            "No rotation messages for dealer {:?}",
                            dealer
                        ))
                    })?;
                (signers, mgr.mpc_config.epoch, msgs)
            };
            let _timer = metrics
                .mpc_complaint_recovery_duration_seconds
                .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                .start_timer();
            let recovered = Self::recover_rotation_shares_via_complaints(
                mpc_manager,
                &dealer,
                &rotation_msgs,
                signers,
                p2p_channel,
                epoch,
                metrics,
            )
            .await?;
            {
                let mut mgr = mpc_manager.write().unwrap();
                for (share_index, output) in recovered {
                    mgr.dealer_outputs
                        .insert(DealerOutputsKey::Rotation(dealer, share_index), output);
                    mgr.complaints_to_process
                        .remove(&ComplaintsToProcessKey::Rotation {
                            epoch,
                            dealer,
                            share_index,
                        });
                }
            }
            drop(_timer);
            let selected = select_rotation_indices(
                &dealer_share_indices,
                &rotation_msgs,
                &certified_share_indices,
            );
            certified_share_indices.extend(selected.into_iter().map(|idx| (dealer, idx)));
            certified_dealers.insert(dealer);
            tracing::info!(
                "run_key_rotation_as_party: processed dealer {dealer}, \
                 certified_dealers={}, certified_shares={}",
                certified_dealers.len(),
                certified_share_indices.len(),
            );
        }
        tracing::info!("run_key_rotation_as_party: threshold met, calling complete_key_rotation",);
        let _timer = metrics
            .mpc_completion_duration_seconds
            .with_label_values(&[MPC_LABEL_KEY_ROTATION])
            .start_timer();
        let output = {
            let mgr = Arc::clone(mpc_manager);
            let previous = previous.clone();
            let onchain_mpc_key = onchain_mpc_key.to_vec();
            spawn_blocking(move || {
                let mut mgr = mgr.write().unwrap();
                mgr.complete_key_rotation(&previous, &certified_share_indices, &onchain_mpc_key)
            })
            .await?
        };
        drop(_timer);
        Ok(output)
    }

    fn create_dealer_message(
        &self,
        rng: &mut impl fastcrypto::traits::AllowedRng,
    ) -> avss::Message {
        let dealer_session_id = self.current_session_id().dealer_session_id(&self.address);
        let nodes = self.maybe_corrupt_nodes_for_testing(&self.mpc_config.nodes);
        let dealer = avss::Dealer::new(
            None,
            nodes,
            Parameters {
                t: self.mpc_config.threshold,
                f: self.mpc_config.max_faulty,
            },
            dealer_session_id.to_vec(),
            rng,
        )
        .expect("checked threshold above");
        dealer.create_message(rng)
    }

    fn persist_and_cache_dkg_message(
        &mut self,
        epoch: u64,
        dealer: Address,
        message: &avss::Message,
    ) -> MpcResult<()> {
        self.public_messages_store
            .store_dealer_message(epoch, &dealer, message)
            .map_err(|e| MpcError::StorageError(e.to_string()))?;
        if epoch == self.mpc_config.epoch {
            self.current_dkg_messages.insert(dealer, message.clone());
        }
        Ok(())
    }

    fn persist_and_cache_rotation_messages(
        &mut self,
        epoch: u64,
        dealer: Address,
        messages: &RotationMessages,
    ) -> MpcResult<()> {
        self.public_messages_store
            .store_rotation_messages(epoch, &dealer, messages)
            .map_err(|e| MpcError::StorageError(e.to_string()))?;
        if epoch == self.mpc_config.epoch {
            self.current_rotation_messages
                .insert(dealer, messages.clone());
        }
        Ok(())
    }

    fn persist_and_cache_dkg_entry(
        &mut self,
        dealer: Address,
        entry: Arc<Cached<avss::Message>>,
    ) -> MpcResult<()> {
        self.public_messages_store
            .store_dealer_message(self.mpc_config.epoch, &dealer, &entry)
            .map_err(|e| MpcError::StorageError(e.to_string()))?;
        self.current_dkg_messages.insert_entry(dealer, entry);
        Ok(())
    }

    fn persist_and_cache_rotation_entry(
        &mut self,
        dealer: Address,
        entry: Arc<Cached<RotationMessages>>,
    ) -> MpcResult<()> {
        self.public_messages_store
            .store_rotation_messages(self.mpc_config.epoch, &dealer, &entry)
            .map_err(|e| MpcError::StorageError(e.to_string()))?;
        self.current_rotation_messages.insert_entry(dealer, entry);
        Ok(())
    }

    fn persist_and_cache_avid_round_state(
        &mut self,
        epoch: u64,
        batch_index: u32,
        dealer: Address,
        state: AvidRoundState,
    ) -> MpcResult<()> {
        self.public_messages_store
            .store_avid_round_state(epoch, batch_index, &dealer, &state)
            .map_err(|e| MpcError::StorageError(e.to_string()))?;
        if epoch == self.mpc_config.epoch {
            self.current_avid_round_state
                .insert((batch_index, dealer), Arc::new(state));
        }
        Ok(())
    }

    fn persist_and_cache_avid_held_echoes(
        &mut self,
        batch_index: u32,
        dealer: Address,
        held: Arc<HeldAvidEchoes>,
    ) -> MpcResult<()> {
        self.public_messages_store
            .store_avid_held_echoes(self.mpc_config.epoch, batch_index, &dealer, &held)
            .map_err(|e| MpcError::StorageError(e.to_string()))?;
        self.avid_held_echoes.insert((batch_index, dealer), held);
        self.cap_avid_dealer_state(dealer, batch_index);
        Ok(())
    }

    fn try_get_avid_held_echoes(
        &self,
        batch_index: u32,
        dealer: &Address,
    ) -> MpcResult<Option<Arc<HeldAvidEchoes>>> {
        self.avid_held_echoes
            .get(&(batch_index, *dealer))
            .cloned()
            .map(|echoes| Ok(Some(echoes)))
            .unwrap_or_else(|| {
                Ok(self
                    .read_held_avid_echoes(batch_index, dealer)?
                    .map(Arc::new))
            })
    }

    fn try_sign_dkg_message(
        &mut self,
        dealer: Address,
        messages: &Messages,
    ) -> MpcResult<BLS12381Signature> {
        self.reject_kind_mismatch(dealer, messages.protocol_type())?;
        let message = match messages {
            Messages::Dkg(msg) => msg,
            Messages::Rotation(_)
            | Messages::NonceGenerationAvid(_)
            | Messages::AvidNonceRetrieval(_) => {
                panic!("try_sign_dkg_message called with non-DKG messages")
            }
        };
        self.sign_dkg_message(dealer, message, messages.compute_hash())
    }

    fn sign_dkg_message(
        &mut self,
        dealer: Address,
        message: &avss::Message,
        messages_hash: MessagesHash,
    ) -> MpcResult<BLS12381Signature> {
        Self::member_party_id(&self.committee, &dealer, "committee")?;
        let dealer_session_id = self.current_session_id().dealer_session_id(&dealer);
        let result = process_avss_message(
            self.encryption_key()?,
            self.mpc_config.nodes.clone(),
            self.party_id()?,
            Parameters {
                t: self.mpc_config.threshold,
                f: self.mpc_config.max_faulty,
            },
            &dealer_session_id,
            message,
            None, // commitment: None for initial DKG
        )?;
        match result {
            avss::ProcessedMessage::Valid(output) => {
                self.dealer_outputs
                    .insert(DealerOutputsKey::Dkg(dealer), output);
                let dkg_message = DealerMessagesHash {
                    dealer_address: dealer,
                    messages_hash,
                };
                let signature = self.signing_key()?.sign(
                    self.hashi_object_id,
                    self.mpc_config.epoch,
                    self.address,
                    &dkg_message,
                );
                Ok(signature.signature().clone())
            }
            avss::ProcessedMessage::Complaint(_) => Err(MpcError::InvalidMessage {
                sender: dealer,
                reason: "Invalid shares".to_string(),
            }),
        }
    }

    fn create_avid_nonce_receiver(
        &self,
        dealer: Address,
        batch_index: u32,
    ) -> MpcResult<batch_avss_avid::Receiver> {
        let dealer_party_id = Self::member_party_id(&self.committee, &dealer, "committee")?;
        let dealer_session_id = SessionId::nonce_dealer_session_id(
            &self.chain_id,
            self.mpc_config.epoch,
            batch_index,
            &dealer,
        );
        batch_avss_avid::Receiver::new(
            self.mpc_config.nodes.clone(),
            self.party_id()?,
            dealer_party_id,
            Parameters {
                t: self.mpc_config.threshold,
                f: self.mpc_config.max_faulty,
            },
            dealer_session_id.to_vec(),
            self.encryption_key()?.inner().clone(),
            self.batch_size_per_weight,
        )
        .map_err(|e| MpcError::CryptoError(e.to_string()))
    }

    fn create_avid_nonce_dealer_builder(
        &self,
        batch_index: u32,
        rng: &mut impl fastcrypto::traits::AllowedRng,
    ) -> MpcResult<batch_avss_avid::AvssMessageBuilder> {
        let dealer_sid = SessionId::nonce_dealer_session_id(
            &self.chain_id,
            self.mpc_config.epoch,
            batch_index,
            &self.address,
        );
        let nodes = self.maybe_corrupt_nodes_for_testing(&self.mpc_config.nodes);
        let dealer = batch_avss_avid::Dealer::new(
            nodes,
            self.party_id()?,
            Parameters {
                t: self.mpc_config.threshold,
                f: self.mpc_config.max_faulty,
            },
            dealer_sid.to_vec(),
            self.batch_size_per_weight,
        )
        .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        dealer
            .create_avss_messages(rng)
            .map_err(|e| MpcError::CryptoError(e.to_string()))
    }

    fn avid_nonce_optimistic_messages(
        &self,
        builder: &batch_avss_avid::AvssMessageBuilder,
        batch_index: u32,
    ) -> Vec<(Address, Messages)> {
        self.committee
            .members()
            .iter()
            .zip(builder.messages())
            .map(|(member, (_party_id, message))| {
                (
                    member.validator_address(),
                    Messages::NonceGenerationAvid(AvidNonceMessage {
                        batch_index,
                        kind: AvidNonceMessageKind::Optimistic(message),
                    }),
                )
            })
            .collect()
    }

    fn try_sign_avid_nonce_optimistic(
        &mut self,
        dealer: Address,
        batch_index: u32,
        message: &batch_avss_avid::AvssMessage,
    ) -> MpcResult<BLS12381Signature> {
        Self::member_party_id(&self.committee, &dealer, "committee")?;
        let common_hash = MessagesHash::from(message.common.hash().digest);
        let cert_digest = match self.dealer_avid_nonce_outputs.get(&(batch_index, dealer)) {
            Some(cached) if cached.common_hash == common_hash => cached.cert_digest,
            Some(_) => {
                return Err(MpcError::InvalidMessage {
                    sender: dealer,
                    reason: "this node already holds an output over a different common".into(),
                });
            }
            None => None,
        };
        let receiver = self.create_avid_nonce_receiver(dealer, batch_index)?;
        let (output, avss_vote, verified_common) = receiver
            .process_avss_message(message)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        let state = AvidRoundState {
            common: message.common.clone(),
            own_ciphertext: message.ciphertext.clone(),
        };
        self.persist_and_cache_avid_round_state(self.mpc_config.epoch, batch_index, dealer, state)?;
        self.dealer_avid_nonce_outputs.insert(
            (batch_index, dealer),
            TaggedAvidOutput {
                output,
                common_hash,
                cert_digest,
            },
        );
        self.current_avid_verified_common
            .insert((batch_index, dealer), verified_common);
        self.cap_avid_dealer_state(dealer, batch_index);
        let confirm = AvssVoteMessagesHash {
            dealer_address: dealer,
            messages_hash: MessagesHash::from(avss_vote.common_message_hash.digest),
            batch_index,
        };
        let signature = self.signing_key()?.sign(
            self.hashi_object_id,
            self.mpc_config.epoch,
            self.address,
            &confirm,
        );
        Ok(signature.signature().clone())
    }

    fn create_avid_nonce_dispersal_messages(
        &self,
        builder: &batch_avss_avid::AvssMessageBuilder,
        confirm_cert: AvidConfirmCertificate,
        batch_index: u32,
    ) -> MpcResult<Vec<(Address, Messages)>> {
        let dealer_sid = SessionId::nonce_dealer_session_id(
            &self.chain_id,
            self.mpc_config.epoch,
            batch_index,
            &self.address,
        );
        let nodes = self.maybe_corrupt_nodes_for_testing(&self.mpc_config.nodes);
        let dealer = batch_avss_avid::Dealer::new(
            nodes,
            self.party_id()?,
            Parameters {
                t: self.mpc_config.threshold,
                f: self.mpc_config.max_faulty,
            },
            dealer_sid.to_vec(),
            self.batch_size_per_weight,
        )
        .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        let avid_confirm = AvidCertificate::confirm(
            self.hashi_object_id,
            confirm_cert.clone(),
            Arc::new(self.committee.clone()),
        )?;
        let avid_builder = dealer
            .create_avid_messages(builder, avid_confirm)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        let signers = crate::mpc::types::resolve_signers(&confirm_cert, &self.committee)?;
        self.committee
            .members()
            .iter()
            .enumerate()
            .map(|(j, member)| {
                let message = avid_builder
                    .message_for(j as u16)
                    .map_err(|e| MpcError::CryptoError(e.to_string()))?;
                Ok((
                    member.validator_address(),
                    Messages::NonceGenerationAvid(AvidNonceMessage {
                        batch_index,
                        kind: AvidNonceMessageKind::Dispersal {
                            dispersal: message.dispersal,
                            confirm_cert: confirm_cert.clone(),
                            optimistic_message: (!signers.contains(&(j as u16)))
                                .then(|| builder.message_for(j as u16))
                                .flatten(),
                        },
                    }),
                ))
            })
            .collect()
    }

    fn avid_nonce_echo_and_vote(
        &mut self,
        dealer: Address,
        batch_index: u32,
        common: batch_avss_avid::AvssCommonMessage,
        dispersal: batch_avss_avid::Dispersal,
        confirm_cert: AvidConfirmCertificate,
    ) -> MpcResult<AvidEchoAndVote> {
        let own_common_hash = self
            .get_avid_round_state(batch_index, &dealer)?
            .map(|state| state.common.hash())
            .ok_or_else(|| {
                MpcError::NotReady("no verified common message for this AVID round".into())
            })?;
        if own_common_hash != common.hash() {
            return Err(MpcError::InvalidMessage {
                sender: dealer,
                reason: "dispersal common does not match this node's verified round state".into(),
            });
        }
        self.ensure_avid_nonce_output(
            dealer,
            batch_index,
            &MessagesHash::from(own_common_hash.digest),
        )?;
        let receiver = self.create_avid_nonce_receiver(dealer, batch_index)?;
        let verified_common = self.avid_round_verified_common(dealer, batch_index)?;
        let avid_confirm = AvidCertificate::confirm(
            self.hashi_object_id,
            confirm_cert,
            Arc::new(self.committee.clone()),
        )?;
        let avid_message = batch_avss_avid::AvidMessage {
            dispersal,
            avss_cert: avid_confirm,
        };
        let (echo_builder, avid_vote) = receiver
            .process_avid_message(&verified_common, avid_message)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        let target = AvidVoteMessagesHash {
            dealer_address: dealer,
            messages_hash: hash_avid_vote(&avid_vote),
            batch_index,
        };
        let vote = self
            .signing_key()?
            .sign(
                self.hashi_object_id,
                self.mpc_config.epoch,
                self.address,
                &target,
            )
            .signature()
            .clone();
        let echoes = avid_vote
            .vote
            .recipients
            .iter()
            .map(|&r| {
                let echo = echo_builder
                    .create_echo(r)
                    .map_err(|e| MpcError::CryptoError(e.to_string()))?;
                let addr = self
                    .committee
                    .members()
                    .get(r as usize)
                    .ok_or_else(|| {
                        MpcError::CryptoError(format!("echo recipient {r} not in committee"))
                    })?
                    .validator_address();
                Ok((
                    addr,
                    Messages::NonceGenerationAvid(AvidNonceMessage {
                        batch_index,
                        kind: AvidNonceMessageKind::Echo { dealer, echo },
                    }),
                ))
            })
            .collect::<MpcResult<Vec<_>>>()?;

        Ok((vote, avid_vote, echoes))
    }

    fn handle_avid_nonce_complaint_request(
        &mut self,
        caller: Address,
        request: &ComplainRequest,
    ) -> MpcResult<ComplaintResponse> {
        if request.epoch != self.mpc_config.epoch {
            return Err(MpcError::NotFound(
                "AVID complaints serve the current epoch only".into(),
            ));
        }
        let batch_index = request
            .batch_index
            .ok_or_else(|| MpcError::InvalidMessage {
                sender: caller,
                reason: "batch_index required for nonce complaint".into(),
            })?;
        let accuser_id =
            self.committee
                .index_of(&caller)
                .ok_or_else(|| MpcError::InvalidMessage {
                    sender: caller,
                    reason: "complainer not in committee".into(),
                })? as PartyId;
        let dealer = request.dealer;
        let mut rng = rand::thread_rng();
        let (response, state) = match &request.complaint {
            ProtocolComplaint::AvidReveal(complaint) => {
                let vote = self.held_avid_vote(batch_index, &dealer)?;
                let state = self.round_state_pinned_by(batch_index, &dealer, &vote)?;
                let receiver = self.create_avid_nonce_receiver(dealer, batch_index)?;
                let verified_common = self.avid_round_verified_common(dealer, batch_index)?;
                let response = receiver
                    .handle_avss_complaint(
                        complaint,
                        accuser_id,
                        &verified_common,
                        state.own_ciphertext.clone(),
                        &mut rng,
                    )
                    .map_err(|e| match e {
                        FastCryptoError::InvalidProof => self.flag_bad_complaint(
                            caller,
                            dealer,
                            batch_index,
                            BadComplaint::RevealInvalid,
                            e,
                        ),
                        e => MpcError::CryptoError(e.to_string()),
                    })?;
                (response, state)
            }
            ProtocolComplaint::AvidBlame {
                complaint,
                vote_cert,
            } => {
                let certified = vote_cert.message();
                if vote_cert.epoch() != self.mpc_config.epoch {
                    return Err(MpcError::ComplaintRefused(
                        ComplaintRefusal::CertificateEpoch,
                    ));
                }
                if certified.dealer_address != dealer || certified.batch_index != batch_index {
                    return Err(self.flag_bad_complaint(
                        caller,
                        dealer,
                        batch_index,
                        BadComplaint::CertificateMismatch,
                        format!(
                            "it names dealer {:?}, batch_index={}",
                            certified.dealer_address, certified.batch_index,
                        ),
                    ));
                }
                let vote = self.held_avid_vote(batch_index, &dealer)?;
                if hash_avid_vote(&vote) != certified.messages_hash {
                    return Err(MpcError::ComplaintRefused(
                        ComplaintRefusal::VoteNotCertified,
                    ));
                }
                let state = self.round_state_pinned_by(batch_index, &dealer, &vote)?;
                let cert = self.verified_avid_vote_cert(vote_cert, vote).map_err(|e| {
                    self.flag_bad_complaint(
                        caller,
                        dealer,
                        batch_index,
                        BadComplaint::CertificateInvalid,
                        e,
                    )
                })?;
                if !cert.payload().vote.recipients.contains(&accuser_id) {
                    return Err(self.flag_bad_complaint(
                        caller,
                        dealer,
                        batch_index,
                        BadComplaint::NotPendingRecipient,
                        format!("accuser {accuser_id}"),
                    ));
                }
                let receiver = self.create_avid_nonce_receiver(dealer, batch_index)?;
                let verified_common = self.avid_round_verified_common(dealer, batch_index)?;
                let response = receiver
                    .handle_avid_complaint(
                        complaint,
                        accuser_id,
                        &verified_common,
                        &cert,
                        state.own_ciphertext.clone(),
                        &mut rng,
                    )
                    .map_err(|e| {
                        self.flag_bad_complaint(
                            caller,
                            dealer,
                            batch_index,
                            BadComplaint::BlameInvalid,
                            e,
                        )
                    })?;
                (response, state)
            }
            ProtocolComplaint::Avss(_) => unreachable!("routed by the AVID complaint check"),
        };
        log_verified_complaint(caller, request, &state.common);
        tracing::info!(
            "AVID nonce complaint verified: accuser {:?}, dealer {:?}, batch_index={batch_index}, \
             kind {}",
            caller,
            request.dealer,
            match &request.complaint {
                ProtocolComplaint::AvidReveal(_) => "reveal",
                ProtocolComplaint::AvidBlame { .. } => "blame",
                _ => unreachable!("routed by the AVID complaint check"),
            }
        );
        Ok(ComplaintResponse::NonceGenerationAvid(response))
    }

    fn held_avid_vote(
        &self,
        batch_index: u32,
        dealer: &Address,
    ) -> MpcResult<batch_avss_avid::AvidVote> {
        self.try_get_avid_held_echoes(batch_index, dealer)?
            .map(|held| held.0.clone())
            .ok_or(MpcError::ComplaintRefused(ComplaintRefusal::NoHeldVote))
    }

    fn round_state_pinned_by(
        &self,
        batch_index: u32,
        dealer: &Address,
        vote: &batch_avss_avid::AvidVote,
    ) -> MpcResult<Arc<AvidRoundState>> {
        self.get_avid_round_state(batch_index, dealer)?
            .filter(|state| state.common.hash() == vote.common_message_hash)
            .ok_or(MpcError::ComplaintRefused(ComplaintRefusal::CommonNotHeld))
    }

    fn verified_avid_vote_cert(
        &self,
        vote_cert: &SignedMessage<AvidVoteMessagesHash>,
        vote: batch_avss_avid::AvidVote,
    ) -> MpcResult<VerifiedAvidVoteCert> {
        let nodes = &self.mpc_config.nodes;
        let weight = self
            .committee
            .reduced_signed_weight(vote_cert.committee_signature(), nodes)
            .map_err(|e| MpcError::InvalidCertificate(e.to_string()))?;
        let quorum = Self::avid_vote_quorum(nodes, self.mpc_config.max_faulty);
        if weight < quorum {
            return Err(MpcError::InvalidCertificate(format!(
                "reduced weight {weight} below the AvidVote bar {quorum}"
            )));
        }
        AvidCertificate::vote(
            self.hashi_object_id,
            vote_cert.clone(),
            vote,
            Arc::new(self.committee.clone()),
        )?
        .to_verified()
        .map_err(|e| MpcError::InvalidCertificate(e.to_string()))
    }

    fn flag_bad_complaint(
        &self,
        caller: Address,
        dealer: Address,
        batch_index: u32,
        reason: BadComplaint,
        detail: impl std::fmt::Display,
    ) -> MpcError {
        let epoch = self.mpc_config.epoch;
        self.identified_bad_nodes.insert(epoch, caller);
        tracing::warn!(
            "Flagged {caller:?} for epoch {epoch}: its complaint about dealer {dealer:?}, \
             batch_index={batch_index}, is provably bad: {reason}: {detail}"
        );
        MpcError::BadComplaint {
            reason,
            detail: detail.to_string(),
        }
    }

    fn ensure_avid_nonce_output(
        &mut self,
        dealer: Address,
        batch_index: u32,
        expected_common: &MessagesHash,
    ) -> MpcResult<()> {
        match self.dealer_avid_nonce_outputs.get(&(batch_index, dealer)) {
            Some(cached) if cached.common_hash == *expected_common => return Ok(()),
            Some(_) => {
                return Err(MpcError::InvalidMessage {
                    sender: dealer,
                    reason: "this node already holds an output over a different common".into(),
                });
            }
            None => {}
        }
        let state = self
            .get_avid_round_state(batch_index, &dealer)?
            .ok_or_else(|| {
                MpcError::NotReady("no verified common message for this AVID round".into())
            })?;
        if MessagesHash::from(state.common.hash().digest) != *expected_common {
            return Err(MpcError::InvalidMessage {
                sender: dealer,
                reason: "this node's AVID round state pins a different common than the \
                         certificate"
                    .into(),
            });
        }
        let message = batch_avss_avid::AvssMessage {
            common: state.common.clone(),
            ciphertext: state.own_ciphertext.clone(),
        };
        self.try_sign_avid_nonce_optimistic(dealer, batch_index, &message)?;
        tracing::info!(
            "AVID nonce output re-derived from persisted round state: dealer {:?}, \
             batch_index={batch_index}",
            dealer
        );
        Ok(())
    }

    fn get_avid_round_state(
        &self,
        batch_index: u32,
        dealer: &Address,
    ) -> MpcResult<Option<Arc<AvidRoundState>>> {
        self.current_avid_round_state
            .get(&(batch_index, *dealer))
            .cloned()
            .map(|s| Ok(Some(s)))
            .unwrap_or_else(|| {
                Ok(self
                    .read_avid_round_state(batch_index, dealer)?
                    .map(Arc::new))
            })
    }

    fn get_and_cache_avid_round_state(
        &mut self,
        batch_index: u32,
        dealer: &Address,
    ) -> MpcResult<Option<Arc<AvidRoundState>>> {
        let state = self.get_avid_round_state(batch_index, dealer)?;
        let key = (batch_index, *dealer);
        if let Some(state) = &state
            && !self.current_avid_round_state.contains_key(&key)
        {
            self.current_avid_round_state.insert(key, Arc::clone(state));
            self.cap_avid_dealer_state(*dealer, batch_index);
        }
        Ok(state)
    }

    fn avid_round_verified_common(
        &mut self,
        dealer: Address,
        batch_index: u32,
    ) -> MpcResult<batch_avss_avid::VerifiedAvssCommonMessage> {
        if let Some(verified) = self
            .current_avid_verified_common
            .get(&(batch_index, dealer))
        {
            return Ok(verified.clone());
        }
        let state = self
            .get_avid_round_state(batch_index, &dealer)?
            .ok_or_else(|| {
                MpcError::NotReady("no verified common message for this AVID round".into())
            })?;
        let receiver = self.create_avid_nonce_receiver(dealer, batch_index)?;
        let message = batch_avss_avid::AvssMessage {
            common: state.common.clone(),
            ciphertext: state.own_ciphertext.clone(),
        };
        let (_, _, verified_common) = receiver
            .process_avss_message(&message)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        self.current_avid_verified_common
            .insert((batch_index, dealer), verified_common.clone());
        self.cap_avid_dealer_state(dealer, batch_index);
        Ok(verified_common)
    }

    fn handle_avid_nonce_message(
        &mut self,
        sender: Address,
        message: &AvidNonceMessage,
    ) -> MpcResult<BLS12381Signature> {
        let batch_index = message.batch_index;
        if Self::dealer_deals_nothing(&self.committee, &self.mpc_config.nodes, &sender) {
            return Err(MpcError::InvalidMessage {
                sender,
                reason: "sender has zero reduced weight in this committee".into(),
            });
        }
        match &message.kind {
            AvidNonceMessageKind::Optimistic(msg) => {
                if let Some(state) = self.get_avid_round_state(batch_index, &sender)?
                    && state.common.hash() != msg.common.hash()
                {
                    return Err(MpcError::InvalidMessage {
                        sender,
                        reason: "Dealer sent different messages".to_string(),
                    });
                }
                self.try_sign_avid_nonce_optimistic(sender, batch_index, msg)
            }
            AvidNonceMessageKind::Dispersal {
                dispersal,
                confirm_cert,
                optimistic_message,
            } => {
                let signed = confirm_cert.message();
                if signed.dealer_address != sender || signed.batch_index != batch_index {
                    return Err(MpcError::InvalidMessage {
                        sender,
                        reason: "confirm cert was signed for a different dealer or batch".into(),
                    });
                }
                if let Some(msg) = optimistic_message
                    && MessagesHash::from(msg.common.hash().digest) != signed.messages_hash
                {
                    return Err(MpcError::InvalidMessage {
                        sender,
                        reason: "bundled round-1 message does not match the confirm cert".into(),
                    });
                }
                match (
                    self.get_and_cache_avid_round_state(batch_index, &sender)?,
                    optimistic_message,
                ) {
                    (None, Some(msg)) => {
                        let _ = self.try_sign_avid_nonce_optimistic(sender, batch_index, msg)?;
                        tracing::info!(
                            dealer = %sender,
                            batch_index,
                            "processed round-1 message bundled with an AVID dispersal"
                        );
                    }
                    (Some(state), Some(msg)) if state.common.hash() != msg.common.hash() => {
                        return Err(MpcError::InvalidMessage {
                            sender,
                            reason: "Dealer sent different messages".to_string(),
                        });
                    }
                    _ => {}
                }
                let common = self
                    .get_avid_round_state(batch_index, &sender)?
                    .map(|state| state.common.clone())
                    .ok_or_else(|| {
                        MpcError::NotReady("no verified common message for this AVID round".into())
                    })?;
                let (vote, avid_vote, echoes) = self.avid_nonce_echo_and_vote(
                    sender,
                    batch_index,
                    common,
                    dispersal.clone(),
                    confirm_cert.clone(),
                )?;
                let vote_hash = hash_avid_vote(&avid_vote);
                let stored = self.try_get_avid_held_echoes(batch_index, &sender)?;
                if stored
                    .as_ref()
                    .is_some_and(|held| hash_avid_vote(&held.0) != vote_hash)
                {
                    return Err(MpcError::InvalidMessage {
                        sender,
                        reason: "Dealer sent a different dispersal".to_string(),
                    });
                }
                let held =
                    stored.unwrap_or_else(|| Arc::new((avid_vote, echoes, confirm_cert.clone())));
                self.persist_and_cache_avid_held_echoes(batch_index, sender, held)?;
                Ok(vote)
            }
            AvidNonceMessageKind::Echo { .. } => Err(MpcError::InvalidMessage {
                sender,
                reason: "AVID echoes are pull-served, not pushed".into(),
            }),
        }
    }

    fn prepare_avid_nonce_dealer_flow(
        &mut self,
        batch_index: u32,
        rng: &mut impl fastcrypto::traits::AllowedRng,
    ) -> MpcResult<AvidDealerFlowData> {
        let epoch = self.mpc_config.epoch;
        let stored_builder = self
            .public_messages_store
            .get_avid_dealer_builder(epoch, batch_index)
            .map_err(|e| MpcError::StorageError(e.to_string()))?;
        let held = self.try_get_avid_held_echoes(batch_index, &self.address)?;
        if stored_builder.is_none() && held.is_some() {
            return Err(MpcError::ProtocolFailed(format!(
                "batch {batch_index} has stored AVID echoes but no builder to reproduce them"
            )));
        }
        let builder = match stored_builder {
            Some(builder) => builder,
            None => {
                let builder = self.create_avid_nonce_dealer_builder(batch_index, rng)?;
                self.public_messages_store
                    .store_avid_dealer_builder(epoch, batch_index, &builder)
                    .map_err(|e| MpcError::StorageError(e.to_string()))?;
                builder
            }
        };
        let mut messages = self.avid_nonce_optimistic_messages(&builder, batch_index);
        let own_index = messages
            .iter()
            .position(|(addr, _)| *addr == self.address)
            .ok_or_else(|| MpcError::ProtocolFailed("dealer not in committee".into()))?;
        let (_, own_message) = messages.remove(own_index);
        let Messages::NonceGenerationAvid(AvidNonceMessage {
            kind: AvidNonceMessageKind::Optimistic(own_avss),
            ..
        }) = own_message
        else {
            unreachable!("avid_nonce_optimistic_messages yields optimistic messages");
        };
        let signature =
            self.try_sign_avid_nonce_optimistic(self.address, batch_index, &own_avss)?;
        let my_signature = MemberSignature::new(epoch, self.address, signature);
        let confirm_target = AvssVoteMessagesHash {
            dealer_address: self.address,
            messages_hash: MessagesHash::from(own_avss.common.hash().digest),
            batch_index,
        };
        let total_reduced_weight = self.mpc_config.nodes.total_weight() as u32;
        let vote_quorum_weight =
            Self::avid_vote_quorum(&self.mpc_config.nodes, self.mpc_config.max_faulty);
        let stored_confirm_cert = held.map(|held| held.2.clone());
        Ok(AvidDealerFlowData {
            builder,
            confirm_target,
            my_signature,
            recipient_messages: messages,
            committee: self.committee.clone(),
            hashi_id: self.hashi_object_id,
            nodes: self.mpc_config.nodes.clone(),
            total_reduced_weight,
            vote_quorum_weight,
            stored_confirm_cert,
        })
    }

    async fn run_as_avid_nonce_dealer(
        mpc_manager: &Arc<FairRwLock<Self>>,
        batch_index: u32,
        p2p_channel: &impl P2PChannel,
        tob_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        metrics: &Metrics,
    ) -> MpcResult<()> {
        let _timer = metrics
            .mpc_dealer_crypto_duration_seconds
            .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
            .start_timer();
        let mut dealer_data = {
            let mgr = Arc::clone(mpc_manager);
            spawn_blocking(move || {
                let mut rng = rand::thread_rng();
                let mut mgr = mgr.write().unwrap();
                mgr.prepare_avid_nonce_dealer_flow(batch_index, &mut rng)
            })
            .await?
        };
        drop(_timer);
        let (max_faulty, min_confirm_weight, address) = {
            let mgr = mpc_manager.read().unwrap();
            (
                mgr.mpc_config.max_faulty as u32,
                mgr.mpc_config.threshold as u32 + mgr.mpc_config.max_faulty as u32,
                mgr.address,
            )
        };
        let confirm_cert = match dealer_data.stored_confirm_cert.take() {
            Some(cert) => cert,
            None => {
                let mut aggregator = dealer_data
                    .committee
                    .reduced_signature_aggregator(
                        dealer_data.hashi_id,
                        dealer_data.confirm_target.clone(),
                        &dealer_data.nodes,
                    )
                    .map_err(|e| MpcError::InvalidConfig(e.to_string()))?;
                aggregator
                    .add_signature(dealer_data.my_signature.clone())
                    .expect("own signature must always verify");
                let _timer = metrics
                    .mpc_p2p_broadcast_duration_seconds
                    .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
                    .start_timer();
                let requests: Vec<_> = std::mem::take(&mut dealer_data.recipient_messages)
                    .into_iter()
                    .map(|(addr, messages)| (addr, Arc::new(SendMessagesRequest { messages })))
                    .collect();
                let decided_weight = dealer_data.vote_quorum_weight.max(min_confirm_weight);
                collect_dealer_signatures(
                    &mut aggregator,
                    requests,
                    DealerStopRule {
                        threshold: decided_weight,
                        grace: BATCH_AVSS_VOTES_GRACE,
                    },
                    p2p_channel,
                    MPC_LABEL_NONCE_GENERATION,
                    metrics,
                )
                .await;
                drop(_timer);
                let confirmed = aggregator.reduced_weight() as u32;
                if confirmed >= dealer_data.total_reduced_weight {
                    let cert = aggregator
                        .finish()
                        .expect("signatures should always be valid");
                    return Self::publish_nonce_generation_cert(
                        tob_channel,
                        batch_index,
                        cert,
                        metrics,
                    )
                    .await;
                }
                let pending = dealer_data.total_reduced_weight - confirmed;
                if pending > max_faulty || confirmed < min_confirm_weight {
                    tracing::warn!(
                        "AVID nonce round abandoned: confirmed weight {confirmed} < required \
                         {decided_weight} (W={}, f={max_faulty}, t+f={min_confirm_weight}, \
                         batch_index={batch_index})",
                        dealer_data.total_reduced_weight
                    );
                    metrics
                        .mpc_dealer_cert_shortfall_total
                        .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
                        .inc();
                    return Err(MpcError::NotEnoughApprovals {
                        needed: decided_weight as usize,
                        got: confirmed as usize,
                    });
                }
                tracing::info!(
                    "AVID nonce round entered the pessimistic path: dealer {address:?}, \
                     batch_index={batch_index}, confirmed weight {confirmed}, pending weight \
                     {pending}"
                );
                aggregator
                    .finish()
                    .expect("signatures should always be valid")
            }
        };
        let _timer = metrics
            .mpc_dealer_crypto_duration_seconds
            .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
            .start_timer();
        let builder = dealer_data.builder;
        let (vote_target, my_vote, recipient_dispersals) = {
            let mgr = Arc::clone(mpc_manager);
            spawn_blocking(move || -> MpcResult<_> {
                let mut mgr = mgr.write().unwrap();
                let mut dispersals =
                    mgr.create_avid_nonce_dispersal_messages(&builder, confirm_cert, batch_index)?;
                let own_index = dispersals
                    .iter()
                    .position(|(addr, _)| *addr == mgr.address)
                    .ok_or_else(|| MpcError::ProtocolFailed("dealer not in committee".into()))?;
                let (_, own_dispersal) = dispersals.remove(own_index);
                let Messages::NonceGenerationAvid(own_avid) = &own_dispersal else {
                    unreachable!("create_avid_nonce_dispersal_messages yields AVID messages");
                };
                let own_address = mgr.address;
                let signature = mgr.handle_avid_nonce_message(own_address, own_avid)?;
                let vote_hash = hash_avid_vote(
                    &mgr.avid_held_echoes
                        .get(&(batch_index, mgr.address))
                        .expect("own dispersal was just processed")
                        .0,
                );
                let vote_target = AvidVoteMessagesHash {
                    dealer_address: mgr.address,
                    messages_hash: vote_hash,
                    batch_index,
                };
                let my_vote = MemberSignature::new(mgr.mpc_config.epoch, mgr.address, signature);
                Ok((vote_target, my_vote, dispersals))
            })
            .await?
        };
        drop(_timer);
        let mut vote_aggregator = dealer_data
            .committee
            .reduced_signature_aggregator(dealer_data.hashi_id, vote_target, &dealer_data.nodes)
            // Not a crypto failure: the local `nodes` do not match the committee
            // they are being aggregated against.
            .map_err(|e| MpcError::InvalidConfig(e.to_string()))?;
        vote_aggregator
            .add_signature(my_vote)
            .expect("own signature must always verify");
        let _timer = metrics
            .mpc_p2p_broadcast_duration_seconds
            .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
            .start_timer();
        let requests: Vec<_> = recipient_dispersals
            .into_iter()
            .map(|(addr, messages)| (addr, Arc::new(SendMessagesRequest { messages })))
            .collect();
        collect_dealer_signatures(
            &mut vote_aggregator,
            requests,
            DealerStopRule {
                threshold: dealer_data.vote_quorum_weight,
                grace: Duration::ZERO,
            },
            p2p_channel,
            MPC_LABEL_NONCE_GENERATION,
            metrics,
        )
        .await;
        drop(_timer);
        if vote_aggregator.reduced_weight_reached(dealer_data.vote_quorum_weight) {
            tracing::info!(
                "AVID nonce Vote quorum reached: dealer {address:?}, batch_index={batch_index}, \
                 weight {} >= {}",
                vote_aggregator.reduced_weight(),
                dealer_data.vote_quorum_weight
            );
            let cert = vote_aggregator
                .finish()
                .expect("signatures should always be valid");
            return Self::publish_nonce_generation_cert(tob_channel, batch_index, cert, metrics)
                .await;
        }
        tracing::warn!(
            "AVID Vote quorum not reached: {} < {} (batch_index={batch_index})",
            vote_aggregator.reduced_weight(),
            dealer_data.vote_quorum_weight
        );
        metrics
            .mpc_dealer_cert_shortfall_total
            .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
            .inc();
        Err(MpcError::NotEnoughApprovals {
            needed: dealer_data.vote_quorum_weight as usize,
            got: vote_aggregator.reduced_weight() as usize,
        })
    }

    fn reduced_weight_of_cert(&self, cert: &DealerCertificate) -> MpcResult<u32> {
        self.committee
            .reduced_signed_weight(cert.committee_signature(), &self.mpc_config.nodes)
            .map_err(|e| MpcError::InvalidCertificate(e.to_string()))
    }

    fn cert_verification_context(
        &self,
        epoch: u64,
    ) -> MpcResult<(
        &RuntimeCommittee,
        &Nodes<EncryptionGroupElement>,
        Parameters,
    )> {
        if epoch == self.mpc_config.epoch {
            return Ok((
                &self.committee,
                &self.mpc_config.nodes,
                Parameters {
                    t: self.mpc_config.threshold,
                    f: self.mpc_config.max_faulty,
                },
            ));
        }
        if epoch != self.previous_epoch {
            return Err(MpcError::InvalidCertificate(format!(
                "certificate epoch {epoch} is neither current ({}) nor previous ({})",
                self.mpc_config.epoch, self.previous_epoch,
            )));
        }
        let committee = self.previous_committee.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("No previous committee for certificate verification".into())
        })?;
        let nodes = self.previous_nodes.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("No previous nodes for certificate verification".into())
        })?;
        let t = self.previous_reconfig_output_threshold.ok_or_else(|| {
            MpcError::InvalidConfig("No previous threshold for certificate verification".into())
        })?;
        let f = self.previous_reconfig_output_max_faulty.ok_or_else(|| {
            MpcError::InvalidConfig("No previous max_faulty for certificate verification".into())
        })?;
        Ok((committee, nodes, Parameters { t, f }))
    }

    fn verify_dealer_certificate(
        &self,
        cert: &DealerCertificate,
        required_reduced_weight: u32,
    ) -> MpcResult<u32> {
        let (committee, nodes, _) = self.cert_verification_context(cert.epoch())?;
        committee
            .verify_signature_and_reduced_weight(
                self.hashi_object_id,
                cert,
                nodes,
                required_reduced_weight,
            )
            .map_err(|e| MpcError::InvalidCertificate(e.to_string()))
    }

    fn dealer_cert_quorum(params: Parameters) -> u32 {
        params.t as u32 + params.f as u32
    }

    fn required_cert_weight(nodes: &Nodes<EncryptionGroupElement>, f: u16, kind: CertKind) -> u32 {
        match kind {
            CertKind::AvssVote => nodes.total_weight() as u32,
            CertKind::AvidVote => Self::avid_vote_quorum(nodes, f),
        }
    }

    fn avid_vote_quorum(nodes: &Nodes<EncryptionGroupElement>, f: u16) -> u32 {
        Self::fail_closed_sub(nodes.total_weight() as u32, f as u32)
    }

    fn fail_closed_sub(w: u32, f: u32) -> u32 {
        if f >= w { u32::MAX } else { w - f }
    }

    fn dealer_deals_nothing(
        committee: &RuntimeCommittee,
        nodes: &Nodes<EncryptionGroupElement>,
        dealer: &Address,
    ) -> bool {
        Self::certified_dealer_party_id(committee, dealer)
            .ok()
            .and_then(|id| nodes.weight_of(id).ok())
            .is_some_and(|weight| weight == 0)
    }

    pub(crate) fn has_current_output(&self) -> bool {
        self.current_output().is_some()
    }

    pub(crate) fn recovery_output_for_epoch(&self, epoch: u64) -> Option<&MpcOutput> {
        self.current_output()
            .filter(|output| self.mpc_config.epoch == epoch && !output.key_shares.shares.is_empty())
    }

    pub(crate) fn ensure_manager_epoch(&self, epoch: u64) -> MpcResult<()> {
        if self.mpc_config.epoch != epoch {
            return Err(MpcError::InvalidConfig(format!(
                "MPC manager is for epoch {} but presigning is running for epoch {epoch}",
                self.mpc_config.epoch,
            )));
        }
        Ok(())
    }

    pub(crate) fn this_node_deals_nothing(&self) -> bool {
        let Ok(party_id) = self.party_id() else {
            return true;
        };
        self.mpc_config
            .nodes
            .weight_of(party_id)
            .is_ok_and(|weight| weight == 0)
    }

    fn member_party_id(
        committee: &RuntimeCommittee,
        dealer: &Address,
        scope: &str,
    ) -> MpcResult<PartyId> {
        committee
            .index_of(dealer)
            .map(|i| i as PartyId)
            .ok_or_else(|| MpcError::InvalidMessage {
                sender: *dealer,
                reason: format!("Dealer not in {scope}"),
            })
    }

    fn reject_kind_mismatch(&self, sender: Address, kind: ProtocolTypeIndicator) -> MpcResult<()> {
        match (&self.protocol_type, kind) {
            (ProtocolType::Dkg, ProtocolTypeIndicator::Dkg)
            | (ProtocolType::KeyRotation, ProtocolTypeIndicator::KeyRotation) => Ok(()),
            (_, ProtocolTypeIndicator::Dkg | ProtocolTypeIndicator::KeyRotation) => {
                Err(MpcError::InvalidMessage {
                    sender,
                    reason: format!(
                        "{kind:?} message rejected: this epoch runs {:?}",
                        self.protocol_type
                    ),
                })
            }
            _ => Ok(()),
        }
    }

    fn certified_dealer_party_id(
        committee: &RuntimeCommittee,
        dealer: &Address,
    ) -> MpcResult<PartyId> {
        committee
            .index_of(dealer)
            .map(|i| i as PartyId)
            .ok_or_else(|| {
                MpcError::InvalidCertificate(format!(
                    "Certified dealer {dealer:?} is not in the committee"
                ))
            })
    }

    fn key_generation_cert_quorum(&self, epoch: u64) -> MpcResult<u32> {
        let (_, _, params) = self.cert_verification_context(epoch)?;
        Ok(Self::dealer_cert_quorum(params))
    }

    fn current_dealer_cert_quorum(&self) -> u32 {
        Self::dealer_cert_quorum(Parameters {
            t: self.mpc_config.threshold,
            f: self.mpc_config.max_faulty,
        })
    }

    fn avid_cert_kind(
        hashi_id: Address,
        committee: &RuntimeCommittee,
        cert: &UnclassifiedNonceCert,
    ) -> MpcResult<CertKind> {
        if committee
            .verify_signature_any_weight(hashi_id, &cert.as_avss_vote()?)
            .is_ok()
        {
            return Ok(CertKind::AvssVote);
        }
        committee
            .verify_signature_any_weight(hashi_id, &cert.as_avid_vote()?)
            .map(|_| CertKind::AvidVote)
            .map_err(|e| MpcError::InvalidCertificate(e.to_string()))
    }

    fn nonce_cert_required_weight(&self, cert: &UnclassifiedNonceCert) -> MpcResult<u32> {
        let (committee, nodes, params) = self.cert_verification_context(cert.epoch())?;
        Ok(Self::required_cert_weight(
            nodes,
            params.f,
            Self::avid_cert_kind(self.hashi_object_id, committee, cert)
                .unwrap_or(CertKind::AvidVote),
        ))
    }

    pub(crate) fn verify_and_classify_nonce_cert(
        &self,
        cert: &UnclassifiedNonceCert,
    ) -> MpcResult<(Option<CertKind>, u32)> {
        let (committee, nodes, params) = self.cert_verification_context(cert.epoch())?;
        let weight = committee
            .reduced_signed_weight(cert.as_avss_vote()?.committee_signature(), nodes)
            .map_err(|e| MpcError::InvalidCertificate(e.to_string()))?;
        let kind = Self::avid_cert_kind(self.hashi_object_id, committee, cert)?;
        let required = Self::required_cert_weight(nodes, params.f, kind);
        if weight < required {
            return Err(MpcError::InvalidCertificate(format!(
                "nonce cert reduced weight {weight} below the {kind:?} bar {required}"
            )));
        }
        Ok((Some(kind), weight))
    }

    async fn verified_dealer_weight_blocking(
        mpc_manager: &Arc<FairRwLock<Self>>,
        certified: Vec<(Address, CertificateV1)>,
        metrics: &Metrics,
    ) -> BTreeMap<Address, u32> {
        let mgr = Arc::clone(mpc_manager);
        let (verified, rejected) = spawn_blocking(move || {
            let mgr = mgr.read().unwrap();
            mgr.verified_dealer_weight(&certified)
        })
        .await;
        for (protocol, reason) in rejected {
            metrics
                .mpc_certs_rejected_total
                .with_label_values(&[protocol, reason])
                .inc();
        }
        verified
    }

    pub(crate) fn verified_dealer_weight(
        &self,
        certified: &[(Address, CertificateV1)],
    ) -> (BTreeMap<Address, u32>, Vec<(&'static str, &'static str)>) {
        let mut weights = BTreeMap::new();
        let mut rejected = Vec::new();
        for (table_dealer, cert) in certified {
            let dealer = cert.dealer_address();
            if &dealer != table_dealer {
                tracing::warn!(
                    "Cert served under table key {table_dealer:?} but signed for \
                     {dealer:?}; crediting the signed dealer"
                );
            }
            if let Err(e) = self.verify_certificate(cert.clone()) {
                tracing::warn!("Excluding unverifiable cert from {dealer:?}: {e}");
                rejected.push((
                    cert.protocol_label(),
                    self.certificate_rejection_reason(cert),
                ));
                continue;
            }
            let weight = self
                .cert_verification_context(cert.epoch())
                .ok()
                .and_then(|(committee, nodes, _)| {
                    let party_id = committee.index_of(&dealer)? as u16;
                    nodes.weight_of(party_id).ok().map(u32::from)
                })
                .unwrap_or(0);
            weights.insert(dealer, weight);
        }
        (weights, rejected)
    }

    pub(crate) fn rejection_reason(
        &self,
        cert: &DealerCertificate,
        required: MpcResult<u32>,
    ) -> &'static str {
        let required = match required {
            Ok(required) => required,
            Err(MpcError::InvalidConfig(_)) => return "config",
            Err(_) => return "epoch",
        };
        let (committee, nodes, _) = match self.cert_verification_context(cert.epoch()) {
            Ok(context) => context,
            Err(MpcError::InvalidConfig(_)) => return "config",
            Err(_) => return "epoch",
        };
        match committee.reduced_signed_weight(cert.committee_signature(), nodes) {
            Err(_) => "provenance",
            Ok(weight) if weight < required => "weight",
            Ok(_) => "signature",
        }
    }

    pub(crate) fn certificate_rejection_reason(&self, cert: &CertificateV1) -> &'static str {
        match cert {
            CertificateV1::Dkg(c) | CertificateV1::Rotation(c) => {
                self.rejection_reason(c, self.key_generation_cert_quorum(c.epoch()))
            }
            CertificateV1::NonceGeneration {
                cert: c,
                batch_index,
                ..
            } => {
                let unclassified = UnclassifiedNonceCert::from_dealer_certificate(c, *batch_index);
                self.rejection_reason(c, self.nonce_cert_required_weight(&unclassified))
            }
        }
    }

    pub fn verify_certificate(&self, cert: CertificateV1) -> MpcResult<VerifiedCertificateV1> {
        match &cert {
            CertificateV1::Dkg(dealer_cert) | CertificateV1::Rotation(dealer_cert) => {
                let required = self.key_generation_cert_quorum(dealer_cert.epoch())?;
                self.verify_dealer_certificate(dealer_cert, required)?;
            }
            CertificateV1::NonceGeneration {
                cert: dealer_cert,
                batch_index,
                ..
            } => {
                let unclassified =
                    UnclassifiedNonceCert::from_dealer_certificate(dealer_cert, *batch_index);
                self.verify_and_classify_nonce_cert(&unclassified)?;
            }
        }
        Ok(VerifiedCertificateV1::new_unchecked(cert))
    }

    fn avid_local_material(
        &self,
        batch_index: u32,
        dealer: &Address,
        kind: CertKind,
        digest: &MessagesHash,
    ) -> LocalMaterial {
        let read = match kind {
            CertKind::AvssVote => self.get_avid_round_state(batch_index, dealer).map(|s| {
                s.map(|state| {
                    let common = MessagesHash::from(state.common.hash().digest);
                    (common, common)
                })
            }),
            CertKind::AvidVote => self.try_get_avid_held_echoes(batch_index, dealer).map(|e| {
                e.map(|held| {
                    (
                        hash_avid_vote(&held.0),
                        MessagesHash::from(held.0.common_message_hash.digest),
                    )
                })
            }),
        };
        match read {
            Err(e) => LocalMaterial::Unreadable(e.to_string()),
            Ok(None) => LocalMaterial::Absent,
            Ok(Some((pins, expected_common))) if pins == *digest => {
                LocalMaterial::Matches { expected_common }
            }
            Ok(Some(_)) => LocalMaterial::Mismatches,
        }
    }

    async fn avid_local_material_retrying(
        mpc_manager: &Arc<FairRwLock<Self>>,
        batch_index: u32,
        dealer: &Address,
        kind: CertKind,
        digest: &MessagesHash,
    ) -> LocalMaterial {
        let read = || {
            mpc_manager
                .read()
                .unwrap()
                .avid_local_material(batch_index, dealer, kind, digest)
        };
        let mut material = read();
        for _ in 1..AVID_LOCAL_READ_ATTEMPTS {
            if kind != CertKind::AvssVote || !matches!(material, LocalMaterial::Unreadable(_)) {
                break;
            }
            tokio::time::sleep(AVID_LOCAL_READ_RETRY_DELAY).await;
            material = read();
        }
        material
    }

    async fn pull_and_resolve_avid_cert(
        mpc_manager: &Arc<FairRwLock<Self>>,
        dealer: Address,
        batch_index: u32,
        nonce_cert: &DealerCertificate,
        p2p_channel: &impl P2PChannel,
        complaint_tries: ComplaintTries,
        metrics: &Metrics,
    ) -> MpcResult<(CertKind, MessagesHash, Option<LocalSkipReason>)> {
        let (request, signers, shape, dealer_party) = {
            let mgr = mpc_manager.read().unwrap();
            let request = RetrieveMessagesRequest {
                dealer,
                protocol_type: ProtocolTypeIndicator::NonceGeneration,
                epoch: mgr.mpc_config.epoch,
                batch_index: Some(batch_index),
            };
            let signers: Vec<Address> = mgr
                .committee
                .signers(nonce_cert.committee_signature())
                .map_err(|e| MpcError::InvalidCertificate(e.to_string()))?
                .into_iter()
                .filter(|addr| *addr != mgr.address)
                .collect();
            let shape = mgr.shape_params();
            let dealer_party = shape.current().party_of(&dealer).ok_or_else(|| {
                MpcError::InvalidCertificate(format!("dealer {dealer} is not in the committee"))
            })?;
            (request, signers, shape, dealer_party)
        };
        let complaint_signers = signers.clone();
        let request = &request;
        let results = futures::future::join_all(signers.into_iter().map(|addr| async move {
            let result = with_timeout_and_retry_budget(
                || p2p_channel.retrieve_messages(&addr, request),
                AVID_RETRIEVAL_CALL_TIMEOUT,
                AVID_RETRIEVAL_CALL_RETRIES,
            )
            .await;
            (addr, result)
        }))
        .await;
        let mgr = Arc::clone(mpc_manager);
        let cert_epoch = nonce_cert.epoch();
        let nonce_cert = nonce_cert.clone();
        let refusals = metrics.refusal_counters();
        let outcome = spawn_blocking(move || {
            let mut refused = Vec::new();
            let bundles: Vec<(Address, AvidNonceRetrievalMessage)> = results
                .into_iter()
                .filter_map(|(addr, result)| match result {
                    Ok(response) => {
                        response_checks::avid_bundle(addr, &shape, dealer_party, &response)
                            .map(|bundle| (addr, bundle))
                            .inspect_err(|reason| {
                                refusals.response(
                                    &addr,
                                    "retrieve_messages",
                                    MPC_LABEL_NONCE_GENERATION,
                                    reason.label(),
                                );
                                refused.push(format!("{addr:?}: {reason}"))
                            })
                            .ok()
                    }
                    Err(e) => {
                        count_response_too_large(
                            &refusals,
                            &addr,
                            "retrieve_messages",
                            MPC_LABEL_NONCE_GENERATION,
                            &e,
                        );
                        tracing::info!("AVID retrieval from {:?} failed: {}", addr, e);
                        None
                    }
                })
                .collect();
            if !refused.is_empty() {
                tracing::warn!(
                    "AVID pull for {dealer:?} batch {batch_index} refused {} response(s): {}",
                    refused.len(),
                    refused.join("; ")
                );
            }
            let mut mgr = mgr.write().unwrap();
            let digest = nonce_cert.message().messages_hash;
            let avid_vote = bundles.iter().find_map(|(_, b)| {
                b.avid_vote
                    .as_ref()
                    .filter(|v| hash_avid_vote(v) == digest)
                    .cloned()
            });
            let Some(avid_vote) = avid_vote else {
                let common_pins = bundles.iter().any(|(_, b)| {
                    b.common
                        .as_ref()
                        .is_some_and(|c| MessagesHash::from(c.hash().digest) == digest)
                });
                return if common_pins {
                    Ok((CertKind::AvssVote, digest, AvidPullEnd::Resolved))
                } else {
                    Err(MpcError::NotFound(
                        "no pulled artifact pins to the certified digest".into(),
                    ))
                };
            };
            let expected_common_hash = avid_vote.common_message_hash;
            let expected = MessagesHash::from(expected_common_hash.digest);
            match mgr.ensure_avid_nonce_output(dealer, batch_index, &expected) {
                Ok(()) => return Ok((CertKind::AvidVote, expected, AvidPullEnd::Resolved)),
                Err(MpcError::NotReady(_)) => {}
                Err(e @ MpcError::InvalidMessage { .. }) => tracing::warn!(
                    "AVID material held for {:?} batch {batch_index} pins a different common \
                     than the certified vote; decoding instead: {e}",
                    dealer
                ),
                Err(e) => tracing::debug!(
                    "AVID material for {:?} batch {batch_index} unavailable before decode: {e}",
                    dealer
                ),
            }
            let common = bundles
                .iter()
                .find_map(|(_, b)| {
                    b.common
                        .as_ref()
                        .filter(|c| c.hash() == expected_common_hash)
                        .cloned()
                })
                .ok_or_else(|| {
                    MpcError::NotFound("no common message pins to the certified vote".into())
                })?;
            let typed_vote_cert =
                UnclassifiedNonceCert::from_dealer_certificate(&nonce_cert, batch_index)
                    .as_avid_vote()?;
            let vote_cert = AvidCertificate::vote(
                mgr.hashi_object_id,
                typed_vote_cert.clone(),
                avid_vote,
                Arc::new(mgr.committee.clone()),
            )?
            .to_verified()
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
            let receiver = mgr.create_avid_nonce_receiver(dealer, batch_index)?;
            let mut verified_echoes = Vec::new();
            for (addr, bundle) in &bundles {
                let Some(echo) = bundle.echo.clone() else {
                    continue;
                };
                let Some(sender) = mgr.committee.index_of(addr).map(|i| i as PartyId) else {
                    continue;
                };
                match Self::verify_avid_nonce_echo(&receiver, sender, echo, &vote_cert) {
                    Ok(verified) => verified_echoes.push(verified),
                    Err(e) => tracing::info!("Echo from {:?} failed to verify: {}", addr, e),
                }
            }
            let mut rng = rand::thread_rng();
            match mgr.decode_avid_nonce_share(
                &receiver,
                dealer,
                batch_index,
                common.clone(),
                &verified_echoes,
                &vote_cert,
                &mut rng,
            ) {
                Ok((batch_avss_avid::DecodeAndDecryptOutcome::Valid(..), _)) => {
                    tracing::info!(
                        "AVID laggard decode completed: dealer {:?}, batch_index={batch_index}",
                        dealer
                    );
                }
                Ok((
                    batch_avss_avid::DecodeAndDecryptOutcome::InvalidDecryption(complaint),
                    verified_common,
                )) => {
                    return Ok((
                        CertKind::AvidVote,
                        expected,
                        AvidPullEnd::Complaint {
                            complaint: Box::new(ProtocolComplaint::AvidReveal(complaint)),
                            verified_common: Box::new(verified_common),
                            public_keys: mgr.dealt_nonce_public_keys(&dealer)?,
                        },
                    ));
                }
                Ok((
                    batch_avss_avid::DecodeAndDecryptOutcome::InvalidDispersal(complaint),
                    verified_common,
                )) => {
                    return Ok((
                        CertKind::AvidVote,
                        expected,
                        AvidPullEnd::Complaint {
                            complaint: Box::new(ProtocolComplaint::AvidBlame {
                                complaint,
                                vote_cert: typed_vote_cert,
                            }),
                            verified_common: Box::new(verified_common),
                            public_keys: mgr.dealt_nonce_public_keys(&dealer)?,
                        },
                    ));
                }
                Err(e) => {
                    tracing::warn!("AVID decode for dealer {:?} failed: {}", dealer, e);
                    return Ok((CertKind::AvidVote, expected, AvidPullEnd::DecodeFailed));
                }
            }
            Ok((CertKind::AvidVote, expected, AvidPullEnd::Resolved))
        })
        .await?;
        let (kind, expected, end) = outcome;
        let shortfall = match end {
            AvidPullEnd::Resolved => None,
            AvidPullEnd::DecodeFailed => Some(LocalSkipReason::DecodeFailed),
            AvidPullEnd::Complaint {
                complaint,
                verified_common,
                public_keys,
            } => Self::recover_avid_nonce_shares_via_complaint(
                mpc_manager,
                dealer,
                cert_epoch,
                batch_index,
                *verified_common,
                public_keys,
                *complaint,
                expected,
                complaint_signers,
                p2p_channel,
                complaint_tries,
                metrics,
            )
            .await
            .err(),
        };
        Ok((kind, expected, shortfall))
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_avid_nonce_shares_via_complaint(
        mpc_manager: &Arc<FairRwLock<Self>>,
        dealer: Address,
        epoch: u64,
        batch_index: u32,
        verified_common: batch_avss_avid::VerifiedAvssCommonMessage,
        verified_public_keys: usize,
        complaint: ProtocolComplaint,
        expected_common: MessagesHash,
        signers: Vec<Address>,
        p2p_channel: &impl P2PChannel,
        tries: ComplaintTries,
        metrics: &Metrics,
    ) -> Result<(), LocalSkipReason> {
        let request = ComplainRequest {
            dealer,
            share_index: None,
            batch_index: Some(batch_index),
            complaint,
            protocol_type: ProtocolTypeIndicator::NonceGeneration,
            epoch,
        };
        let receiver = {
            let mgr = Arc::clone(mpc_manager);
            spawn_blocking(move || {
                mgr.read()
                    .unwrap()
                    .create_avid_nonce_receiver(dealer, batch_index)
            })
            .await
            .map(Arc::new)
            .map_err(|e| {
                tracing::warn!(
                    "AVID complaint recovery for dealer {:?} failed: {}",
                    dealer,
                    e
                );
                LocalSkipReason::ComplaintNotRecovered
            })?
        };
        let verified_common = Arc::new(verified_common);
        let mut verified: Vec<batch_avss_avid::VerifiedComplaintResponse> = Vec::new();
        let asked = signers.len();
        let mut withheld = 0usize;
        let calls = signers.into_iter().map(|signer| (signer, None)).collect();
        let mut futures = fan_out_complaints(calls, p2p_channel, &request, tries);
        while let Some(ComplaintReply {
            signer,
            result,
            withheld_on_some_try,
        }) = futures.next().await
        {
            let response = match result {
                Ok(response) => response,
                Err(e) => {
                    count_response_too_large(
                        &metrics.refusal_counters(),
                        &signer,
                        "complain",
                        MPC_LABEL_NONCE_GENERATION,
                        &e,
                    );
                    withheld += usize::from(withheld_on_some_try);
                    tracing::info!("AVID complaint to {:?} failed: {}", signer, e);
                    continue;
                }
            };
            let responder_id = {
                let mgr = mpc_manager.read().unwrap();
                match mgr.committee.index_of(&signer) {
                    Some(index) => index as PartyId,
                    None => continue,
                }
            };
            let result = {
                let receiver = Arc::clone(&receiver);
                let verified_common = Arc::clone(&verified_common);
                let verified_so_far = verified.clone();
                let refusals = metrics.refusal_counters();
                spawn_blocking(move || {
                    let response = response_checks::avid_complaint_response(&response)
                        .map_err(|reason| {
                            refusals.response(
                                &signer,
                                "complain",
                                MPC_LABEL_NONCE_GENERATION,
                                reason.label(),
                            );
                            tracing::warn!(
                                "AVID complaint response from {signer:?} for dealer {dealer:?} \
                                 batch {batch_index} refused: {reason}"
                            )
                        })
                        .ok()?;
                    let response = receiver
                        .verify_complaint_response(responder_id, response, &verified_common)
                        .map_err(|e| {
                            tracing::info!(
                                "Complaint response from {:?} failed to verify: {}",
                                signer,
                                e
                            );
                        })
                        .ok()?;
                    let mut attempt = verified_so_far;
                    attempt.push(response.clone());
                    Some((response, receiver.recover(&verified_common, attempt).ok()))
                })
                .await
            };
            let Some((response, output)) = result else {
                withheld += usize::from(withheld_on_some_try);
                continue;
            };
            verified.push(response);
            if let Some(output) = output {
                let mut mgr = mpc_manager.write().unwrap();
                mgr.dealer_avid_nonce_outputs.insert(
                    (batch_index, dealer),
                    TaggedAvidOutput {
                        output,
                        common_hash: expected_common,
                        cert_digest: None,
                    },
                );
                mgr.cap_avid_dealer_state(dealer, batch_index);
                tracing::info!(
                    "AVID nonce shares recovered via complaint: dealer {:?}, \
                     batch_index={batch_index}, responses used {}",
                    dealer,
                    verified.len()
                );
                metrics.mpc_avid_complaints_recovered_total.inc();
                return Ok(());
            }
        }
        tracing::warn!(
            "AVID complaint recovery for dealer {:?} batch {batch_index} did not reach the \
             response quorum: {} valid response(s) from {asked} signer(s), {withheld} withheld",
            dealer,
            verified.len()
        );
        Err(if withheld > 0 {
            LocalSkipReason::ComplaintWithheld {
                verified_public_keys,
            }
        } else {
            LocalSkipReason::ComplaintNotRecovered
        })
    }

    async fn run_as_avid_nonce_party(
        mpc_manager: &Arc<FairRwLock<Self>>,
        batch_index: u32,
        p2p_channel: &impl P2PChannel,
        admitted: &AdmittedNonceDealers,
        watch: Option<NoncePartyWatch<'_>>,
        metrics: &Metrics,
    ) -> MpcResult<NoncePartyAdmission> {
        let mut certified_dealers = HashSet::new();
        let mut local_skips = Vec::new();
        let complaint_tries = NoncePartyWatch::complaint_tries(&watch);
        for entry in &admitted.dealers {
            Self::bail_if_avid_phase_superseded(&watch)?;
            Self::give_way_if_asked(&watch)?;
            let dealer = entry.dealer;
            let kind = entry.kind;
            let mut skip = |reason| local_skips.push(LocalSkip { dealer, reason });
            let deals_nothing = {
                let mgr = mpc_manager.read().unwrap();
                Self::dealer_deals_nothing(&mgr.committee, &mgr.mpc_config.nodes, &dealer)
            };
            if deals_nothing {
                tracing::warn!(
                    "Decided AVID dealer {:?} has zero reduced weight under this manager; the \
                     decided set did not come from its sizing walk",
                    dealer
                );
                skip(LocalSkipReason::ZeroWeightDealer);
                continue;
            }
            let CertificateV1::NonceGeneration {
                cert: nonce_cert, ..
            } = &entry.cert
            else {
                tracing::warn!("Decided AVID dealer {:?} carries a non-nonce cert", dealer);
                skip(LocalSkipReason::NotANonceCert);
                continue;
            };
            let digest = nonce_cert.message().messages_hash;
            let validated_common = {
                let mgr = mpc_manager.read().unwrap();
                mgr.dealer_avid_nonce_outputs
                    .get(&(batch_index, dealer))
                    .filter(|cached| cached.cert_digest == Some(digest))
                    .map(|cached| cached.common_hash)
            };
            let (expected_common, pull_shortfall) = match validated_common {
                Some(expected_common) => (expected_common, None),
                None => {
                    let material = Self::avid_local_material_retrying(
                        mpc_manager,
                        batch_index,
                        &dealer,
                        kind,
                        &digest,
                    )
                    .await;
                    match material {
                        LocalMaterial::Matches { expected_common } => (expected_common, None),
                        material if kind == CertKind::AvssVote => {
                            let own_confirm_in_cert = {
                                let mgr = mpc_manager.read().unwrap();
                                !mgr.this_node_deals_nothing()
                            };
                            let cause = match (&material, own_confirm_in_cert) {
                                (_, false) => "this node's confirm was not needed for that cert",
                                (LocalMaterial::Absent, true) => {
                                    "this node's confirm was part of that cert, yet its round \
                                     state is missing"
                                }
                                (LocalMaterial::Mismatches, true) => {
                                    "this node's confirm was part of that cert, yet its round \
                                     state pins a different common"
                                }
                                (_, true) => {
                                    "this node's confirm was part of that cert, and its round \
                                     state could not be read"
                                }
                            };
                            tracing::warn!(
                                "Skipping AVID dealer {:?} for batch {batch_index}: local \
                                 material for its full-weight confirm cert is {material:?}; \
                                 {cause}",
                                dealer
                            );
                            skip(LocalSkipReason::NoUsableRoundState);
                            continue;
                        }
                        material => {
                            if let LocalMaterial::Unreadable(e) = &material {
                                tracing::warn!(
                                    "AVID local material for {:?} batch {batch_index} \
                                     unreadable, pulling instead: {e}",
                                    dealer
                                );
                            }
                            let _timer = metrics
                                .mpc_message_retrieval_duration_seconds
                                .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
                                .start_timer();
                            let repaired = Self::pull_and_resolve_avid_cert(
                                mpc_manager,
                                dealer,
                                batch_index,
                                nonce_cert,
                                p2p_channel,
                                complaint_tries,
                                metrics,
                            )
                            .await;
                            drop(_timer);
                            match repaired {
                                Ok((repaired_kind, expected_common, shortfall))
                                    if repaired_kind == kind =>
                                {
                                    (expected_common, shortfall)
                                }
                                Ok((other, ..)) => {
                                    tracing::warn!(
                                        "AVID retrieval for {:?} pinned {:?} against a cert \
                                         signed as {:?}; refusing.",
                                        dealer,
                                        other,
                                        kind
                                    );
                                    skip(LocalSkipReason::CertKindMismatch);
                                    continue;
                                }
                                Err(e) => {
                                    tracing::warn!("AVID retrieval failed for {:?}: {}", dealer, e);
                                    skip(LocalSkipReason::RetrievalFailed);
                                    continue;
                                }
                            }
                        }
                    }
                }
            };
            {
                let mut mgr = mpc_manager.write().unwrap();
                if let Err(e) = mgr.ensure_avid_nonce_output(dealer, batch_index, &expected_common)
                {
                    tracing::warn!(
                        "No AVID nonce output for {:?} after processing: {}",
                        dealer,
                        e
                    );
                    skip(
                        pull_shortfall
                            .filter(|_| matches!(e, MpcError::NotReady(_)))
                            .unwrap_or(LocalSkipReason::NoOutput),
                    );
                    continue;
                }
                let Some(cached) = mgr
                    .dealer_avid_nonce_outputs
                    .get_mut(&(batch_index, dealer))
                else {
                    tracing::warn!(
                        "No AVID nonce output for {:?} after it was ensured; skipping",
                        dealer
                    );
                    skip(LocalSkipReason::NoOutput);
                    continue;
                };
                cached.cert_digest = Some(digest);
            }
            tracing::info!(
                "AVID nonce round consumed: dealer {:?}, batch_index={batch_index}, kind {:?}",
                dealer,
                kind
            );
            metrics
                .mpc_avid_rounds_total
                .with_label_values(&[match kind {
                    CertKind::AvssVote => "confirm",
                    CertKind::AvidVote => "vote",
                }])
                .inc();
            certified_dealers.insert(dealer);
        }
        Self::bail_if_avid_phase_superseded(&watch)?;
        Ok(NoncePartyAdmission {
            certified: certified_dealers,
            local_skips,
        })
    }

    fn bail_if_avid_phase_superseded(watch: &Option<NoncePartyWatch<'_>>) -> MpcResult<()> {
        let Some(NoncePartyWatch {
            chain: Some((onchain_state, epoch)),
            ..
        }) = watch
        else {
            return Ok(());
        };
        let (onchain_epoch, pending) = {
            let state = onchain_state.state();
            let committees = &state.hashi().committees;
            (committees.epoch(), committees.pending_epoch_change())
        };
        if tob_wait_superseded(
            hashi_types::move_types::ProtocolType::NonceGeneration,
            *epoch,
            onchain_epoch,
            pending,
        ) {
            return Err(MpcError::ProtocolFailed(format!(
                "AVID nonce party phase for epoch {epoch} superseded (onchain epoch \
                 {onchain_epoch}, pending epoch change {pending:?})"
            )));
        }
        Ok(())
    }

    fn give_way_if_asked(watch: &Option<NoncePartyWatch<'_>>) -> MpcResult<()> {
        match watch {
            Some(NoncePartyWatch {
                caller:
                    NoncePartyCaller::SkippedBatchRetry {
                        gives_way_between_dealers,
                    },
                ..
            }) if gives_way_between_dealers() => Err(MpcError::ProtocolFailed(
                "AVID nonce party phase gave way between dealers".into(),
            )),
            _ => Ok(()),
        }
    }

    async fn publish_nonce_generation_cert<T: crate::mpc::types::NonceCertPayload>(
        tob_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
        batch_index: u32,
        cert: SignedMessage<T>,
        metrics: &Metrics,
    ) -> MpcResult<()> {
        let cert =
            UnclassifiedNonceCert::from_signed(&cert, batch_index).as_dealer_messages_hash()?;
        let cert = CertificateV1::NonceGeneration {
            batch_index,
            cert,
            timestamp_ms: 0,
        };
        publish_dealer_cert(tob_channel, cert, MPC_LABEL_NONCE_GENERATION, metrics).await
    }

    fn dealt_nonce_public_keys(&self, dealer: &Address) -> MpcResult<usize> {
        let dealer_party_id = Self::member_party_id(&self.committee, dealer, "committee")?;
        let weight = self
            .mpc_config
            .nodes
            .weight_of(dealer_party_id)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        Ok(usize::from(weight) * usize::from(self.batch_size_per_weight))
    }

    fn verify_avid_nonce_echo(
        receiver: &batch_avss_avid::Receiver,
        sender: PartyId,
        echo: batch_avss_avid::Echo,
        vote_cert: &VerifiedAvidVoteCert,
    ) -> MpcResult<batch_avss_avid::VerifiedEcho> {
        receiver
            .verify_avid_echo_message(echo, sender, vote_cert)
            .map_err(|e| MpcError::CryptoError(e.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_avid_nonce_share(
        &mut self,
        receiver: &batch_avss_avid::Receiver,
        dealer: Address,
        batch_index: u32,
        common: batch_avss_avid::AvssCommonMessage,
        echoes: &[batch_avss_avid::VerifiedEcho],
        vote_cert: &VerifiedAvidVoteCert,
        rng: &mut impl fastcrypto::traits::AllowedRng,
    ) -> MpcResult<(
        batch_avss_avid::DecodeAndDecryptOutcome,
        batch_avss_avid::VerifiedAvssCommonMessage,
    )> {
        let common_hash = MessagesHash::from(common.hash().digest);
        let verified_common = receiver
            .verify_common_message(vote_cert, common)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        let outcome = receiver
            .decode_and_decrypt(echoes, &verified_common, rng)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
        if let batch_avss_avid::DecodeAndDecryptOutcome::Valid(output) = &outcome {
            self.dealer_avid_nonce_outputs.insert(
                (batch_index, dealer),
                TaggedAvidOutput {
                    output: output.clone(),
                    common_hash,
                    cert_digest: None,
                },
            );
            self.cap_avid_dealer_state(dealer, batch_index);
        }
        Ok((outcome, verified_common))
    }

    fn prune_nonce_state(mpc_manager: &Arc<FairRwLock<Self>>, batch_index: u32) {
        let cutoff = batch_index.saturating_sub(PRUNE_KEEP_RECENT_BATCHES - 1);
        if cutoff == 0 {
            return;
        }
        let mut mgr = mpc_manager.write().unwrap();
        mgr.current_avid_round_state
            .retain(|(b, _), _| *b >= cutoff);
        mgr.current_avid_verified_common
            .retain(|(b, _), _| *b >= cutoff);
        mgr.dealer_avid_nonce_outputs
            .retain(|(b, _), _| *b >= cutoff);
        mgr.avid_held_echoes.retain(|(b, _), _| *b >= cutoff);
        mgr.complaint_responses.retain(|k, _| match k {
            ComplaintResponsesKey::NonceGeneration { batch_index: b, .. } => *b >= cutoff,
            _ => true,
        });
    }

    fn begin_avid_party_phase(&mut self, batch_index: u32) {
        *self.avid_party_phases.entry(batch_index).or_default() += 1;
    }

    fn end_avid_party_phase(&mut self, batch_index: u32) {
        let remaining = self.avid_party_phases.get_mut(&batch_index).map(|running| {
            *running -= 1;
            *running
        });
        if remaining == Some(0) {
            self.avid_party_phases.remove(&batch_index);
        }
    }

    fn cap_avid_dealer_state(&mut self, dealer: Address, inserted: u32) {
        let mut unprotected: BTreeSet<u32> = self
            .current_avid_round_state
            .keys()
            .chain(self.current_avid_verified_common.keys())
            .chain(self.dealer_avid_nonce_outputs.keys())
            .chain(self.avid_held_echoes.keys())
            .filter(|(_, entry_dealer)| *entry_dealer == dealer)
            .map(|(batch_index, _)| *batch_index)
            .chain(self.complaint_responses.keys().filter_map(|key| match key {
                ComplaintResponsesKey::NonceGeneration {
                    batch_index,
                    dealer: entry_dealer,
                } if *entry_dealer == dealer => Some(*batch_index),
                _ => None,
            }))
            .collect();
        unprotected.retain(|&batch_index| !self.avid_index_protected(batch_index, &dealer));
        let excess = unprotected
            .len()
            .saturating_sub(AVID_UNPROTECTED_INDICES_PER_DEALER);
        unprotected.remove(&inserted);
        for evicted in unprotected.into_iter().take(excess) {
            self.evict_avid_index(evicted, dealer);
        }
    }

    fn avid_index_protected(&self, batch_index: u32, dealer: &Address) -> bool {
        self.avid_party_phases.contains_key(&batch_index)
            || self
                .dealer_avid_nonce_outputs
                .get(&(batch_index, *dealer))
                .is_some_and(|output| output.cert_digest.is_some())
    }

    fn evict_avid_index(&mut self, batch_index: u32, dealer: Address) {
        let key = (batch_index, dealer);
        self.current_avid_round_state.remove(&key);
        self.current_avid_verified_common.remove(&key);
        self.dealer_avid_nonce_outputs.remove(&key);
        self.avid_held_echoes.remove(&key);
        self.complaint_responses
            .remove(&ComplaintResponsesKey::NonceGeneration {
                batch_index,
                dealer,
            });
    }

    fn process_certified_dkg_message(&mut self, dealer: Address) -> MpcResult<()> {
        let output_key = DealerOutputsKey::Dkg(dealer);
        let complaint_key = ComplaintsToProcessKey::Dkg(dealer);
        let message = self
            .current_dkg_messages
            .get_entry(&dealer)
            .cloned()
            .ok_or_else(|| MpcError::NotFound("No DKG message for dealer".into()))?;
        let session_id = self.current_session_id().dealer_session_id(&dealer);
        self.process_and_store_message(
            self.mpc_config.nodes.clone(),
            self.party_id()?,
            self.mpc_config.threshold,
            &session_id,
            &message,
            None,
            output_key,
            complaint_key,
        )
    }

    fn process_certified_rotation_message(
        &mut self,
        dealer: &Address,
        previous_dkg_output: &MpcOutput,
        dealer_previous_share_indices: &[ShareIndex],
    ) -> MpcResult<()> {
        let rotation_messages = self
            .current_rotation_messages
            .get_entry(dealer)
            .cloned()
            .ok_or_else(|| MpcError::ProtocolFailed("No rotation messages for dealer".into()))?;
        let base_sid = self.current_session_id();
        let mut unowned = Vec::new();
        for (&share_index, message) in rotation_messages.iter() {
            if !dealer_previous_share_indices.contains(&share_index) {
                unowned.push(share_index);
                continue;
            }
            let output_key = DealerOutputsKey::Rotation(*dealer, share_index);
            let complaint_key = ComplaintsToProcessKey::Rotation {
                epoch: self.mpc_config.epoch,
                dealer: *dealer,
                share_index,
            };
            if self.dealer_outputs.contains_key(&output_key)
                || self.complaints_to_process.contains_key(&complaint_key)
            {
                continue;
            }
            let session_id = base_sid.rotation_session_id(dealer, share_index);
            let commitment = Some(required_previous_commitment(
                previous_dkg_output,
                dealer,
                share_index,
            )?);
            self.process_and_store_message(
                self.mpc_config.nodes.clone(),
                self.party_id()?,
                self.mpc_config.threshold,
                &session_id,
                message,
                commitment,
                output_key,
                complaint_key,
            )
            .map_err(|e| {
                tracing::error!(
                    "process_certified_rotation_message failed: dealer={dealer}, \
                     share_index={share_index}, err={e}"
                );
                e
            })?;
        }
        if !unowned.is_empty() {
            tracing::warn!(
                "process_certified_rotation_message: dealer {dealer} claims {} share indices it \
                 does not own; skipped {unowned:?}",
                unowned.len(),
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn process_and_store_message(
        &mut self,
        nodes: Nodes<EncryptionGroupElement>,
        party_id: u16,
        threshold: u16,
        session_id: &SessionId,
        message: &avss::Message,
        commitment: Option<G>,
        output_key: DealerOutputsKey,
        complaint_key: ComplaintsToProcessKey,
    ) -> MpcResult<()> {
        match process_avss_message(
            self.encryption_key()?,
            nodes,
            party_id,
            Parameters {
                t: threshold,
                f: self.mpc_config.max_faulty,
            },
            session_id,
            message,
            commitment,
        )? {
            avss::ProcessedMessage::Valid(output) => {
                self.dealer_outputs.insert(output_key, output);
            }
            avss::ProcessedMessage::Complaint(complaint) => {
                self.complaints_to_process
                    .insert(complaint_key, ProtocolComplaint::Avss(complaint));
            }
        }
        Ok(())
    }

    fn complete_dkg(
        &self,
        certified_dealers: impl Iterator<Item = Address>,
    ) -> MpcResult<MpcOutput> {
        let threshold = self.mpc_config.threshold;
        let certified_dealers: Vec<Address> = certified_dealers.collect();
        tracing::info!(
            "complete_dkg: epoch={}, {} certified dealers={:?}, dealer_outputs has {} entries",
            self.mpc_config.epoch,
            certified_dealers.len(),
            certified_dealers,
            self.dealer_outputs.len(),
        );
        let outputs: HashMap<PartyId, avss::AvssOutput> = certified_dealers
            .into_iter()
            .map(|dealer| {
                let dealer_party_id = Self::certified_dealer_party_id(&self.committee, &dealer)?;
                let output = self
                    .dealer_outputs
                    .get(&DealerOutputsKey::Dkg(dealer))
                    .ok_or_else(|| {
                        MpcError::ProtocolFailed(format!(
                            "No dealer output found for dealer: {:?}.",
                            dealer
                        ))
                    })?
                    .clone();
                Ok((dealer_party_id, output))
            })
            .collect::<Result<_, MpcError>>()?;
        let share_counts = outputs
            .values()
            .map(|o| o.my_shares.weight())
            .collect::<Vec<_>>();
        let dealers = outputs.len();
        let dealer_weight = self
            .mpc_config
            .nodes
            .total_weight_of(outputs.keys())
            .unwrap_or(0);
        let combined_output =
            avss::DkOutput::complete_dkg(threshold, &self.mpc_config.nodes, outputs).map_err(
                |e| match e {
                    FastCryptoError::NotEnoughWeight(needed) => MpcError::NotEnoughApprovals {
                        needed,
                        got: dealer_weight as usize,
                    },
                    e => MpcError::ProtocolFailed(format!(
                        "complete_dkg failed (threshold={threshold}, dealers={dealers}, \
                         dealer weight={dealer_weight}, share counts={share_counts:?}): {e}"
                    )),
                },
            )?;
        tracing::info!(
            "complete_dkg: epoch={}, result vk={}",
            self.mpc_config.epoch,
            hex::encode(combined_output.vk.to_byte_array())
        );
        Ok(MpcOutput {
            public_key: combined_output.vk,
            key_shares: combined_output.my_shares,
            commitments: combined_output
                .commitments
                .into_iter()
                .map(|c| (c.index, c.value))
                .collect(),
            threshold,
        })
    }

    async fn retrieve_dealer_message(
        mpc_manager: &Arc<FairRwLock<Self>>,
        message: &DealerMessagesHash,
        certificate: &DealerCertificate,
        p2p_channel: &impl P2PChannel,
        metrics: &Metrics,
    ) -> MpcResult<()> {
        let (request, signers) = {
            let mgr = mpc_manager.read().unwrap();
            if mgr
                .committee
                .is_signer(certificate.committee_signature(), &mgr.address)
                .map_err(|e| MpcError::CryptoError(e.to_string()))?
            {
                tracing::warn!(
                    "Self in certificate signers but DKG message for dealer {:?} is missing or \
                     unusable locally — retrieving from other signers",
                    message.dealer_address
                );
            }
            let request = RetrieveMessagesRequest {
                dealer: message.dealer_address,
                protocol_type: ProtocolTypeIndicator::Dkg,
                epoch: mgr.mpc_config.epoch,
                batch_index: None,
            };
            let signers = mgr
                .committee
                .signers(certificate.committee_signature())
                .map_err(|e| MpcError::InvalidCertificate(e.to_string()))?;
            (request, signers)
        };
        let prepared = hedged_retrieve(
            signers,
            p2p_channel,
            &request,
            message.messages_hash,
            metrics,
        )
        .await
        .ok_or_else(|| {
            MpcError::PairwiseCommunicationError(format!(
                "Could not retrieve message for dealer {:?} from any signer",
                message.dealer_address
            ))
        })?;
        let PreparedMessages::Dkg(entry) = prepared else {
            unreachable!("a DKG retrieval accepts only a DKG response")
        };
        let mut mgr = mpc_manager.write().unwrap();
        mgr.persist_and_cache_dkg_entry(message.dealer_address, entry)?;
        Ok(())
    }

    fn prepare_dkg_dealer_flow(
        &mut self,
        rng: &mut impl fastcrypto::traits::AllowedRng,
    ) -> MpcResult<DealerFlowData> {
        let messages = match self.current_dkg_messages.get(&self.address) {
            Some(msg) => Messages::Dkg(msg.clone()),
            None => match self.read_dkg_message(self.mpc_config.epoch, &self.address)? {
                Some(msg) => {
                    self.current_dkg_messages.insert(self.address, msg.clone());
                    Messages::Dkg(msg)
                }
                None => {
                    let msg = self.create_dealer_message(rng);
                    self.persist_and_cache_dkg_message(self.mpc_config.epoch, self.address, &msg)?;
                    Messages::Dkg(msg)
                }
            },
        };
        let signature = self.try_sign_dkg_message(self.address, &messages)?;
        Ok(self.build_dealer_flow_data(messages, Some(signature)))
    }

    fn prepare_rotation_dealer_flow(
        &mut self,
        previous: &MpcOutput,
        rng: &mut impl fastcrypto::traits::AllowedRng,
    ) -> MpcResult<DealerFlowData> {
        let messages = match self.current_rotation_messages.get(&self.address) {
            Some(msgs) => Messages::Rotation(msgs.clone()),
            None => match self.read_rotation_messages(self.mpc_config.epoch, &self.address)? {
                Some(msgs) => {
                    self.current_rotation_messages
                        .insert(self.address, msgs.clone());
                    Messages::Rotation(msgs)
                }
                None => {
                    let msgs = self.create_rotation_messages(previous, rng);
                    self.persist_and_cache_rotation_messages(
                        self.mpc_config.epoch,
                        self.address,
                        &msgs,
                    )?;
                    Messages::Rotation(msgs)
                }
            },
        };
        let signature = self
            .is_committee_member()
            .then(|| self.try_sign_rotation_messages(previous, self.address, &messages))
            .transpose()?;
        Ok(self.build_dealer_flow_data(messages, signature))
    }

    fn build_dealer_flow_data(
        &self,
        messages: Messages,
        signature: Option<BLS12381Signature>,
    ) -> DealerFlowData {
        let my_signature =
            signature.map(|s| MemberSignature::new(self.mpc_config.epoch, self.address, s));
        let messages_hash = DealerMessagesHash {
            dealer_address: self.address,
            messages_hash: messages.compute_hash(),
        };
        let recipients: Vec<_> = self
            .committee
            .members()
            .iter()
            .map(|m| m.validator_address())
            .filter(|addr| *addr != self.address)
            .collect();
        let required_reduced_weight = self.current_dealer_cert_quorum();
        let request = SendMessagesRequest { messages };
        DealerFlowData {
            request,
            recipients,
            messages_hash,
            my_signature,
            required_reduced_weight,
            committee: self.committee.clone(),
            hashi_id: self.hashi_object_id,
            nodes: self.mpc_config.nodes.clone(),
        }
    }

    async fn retrieve_rotation_messages(
        mpc_manager: &Arc<FairRwLock<Self>>,
        message: &DealerMessagesHash,
        certificate: &DealerCertificate,
        p2p_channel: &impl P2PChannel,
        metrics: &Metrics,
    ) -> MpcResult<()> {
        let (request, signers) = {
            let mgr = mpc_manager.read().unwrap();
            if mgr
                .committee
                .is_signer(certificate.committee_signature(), &mgr.address)
                .map_err(|e| MpcError::CryptoError(e.to_string()))?
            {
                tracing::warn!(
                    "Self in certificate signers but rotation message for dealer {:?} is missing or \
                     unusable locally — retrieving from other signers",
                    message.dealer_address
                );
            }
            let request = RetrieveMessagesRequest {
                dealer: message.dealer_address,
                protocol_type: ProtocolTypeIndicator::KeyRotation,
                epoch: mgr.mpc_config.epoch,
                batch_index: None,
            };
            let signers = mgr
                .committee
                .signers(certificate.committee_signature())
                .map_err(|_| {
                    MpcError::ProtocolFailed(
                        "Certificate does not match the current epoch or committee".to_string(),
                    )
                })?;
            (request, signers)
        };
        let prepared = hedged_retrieve(
            signers,
            p2p_channel,
            &request,
            message.messages_hash,
            metrics,
        )
        .await
        .ok_or_else(|| {
            MpcError::PairwiseCommunicationError(
                "Failed to retrieve rotation messages from any signer".to_string(),
            )
        })?;
        let PreparedMessages::Rotation(entry) = prepared else {
            unreachable!("a rotation retrieval accepts only a rotation response")
        };
        let mut mgr = mpc_manager.write().unwrap();
        mgr.persist_and_cache_rotation_entry(message.dealer_address, entry)?;
        Ok(())
    }

    async fn recover_dkg_shares_via_complaint(
        mpc_manager: &Arc<FairRwLock<Self>>,
        dealer: &Address,
        message: &avss::Message,
        signers: Vec<Address>,
        p2p_channel: &impl P2PChannel,
        epoch: u64,
        metrics: &Metrics,
    ) -> MpcResult<avss::AvssOutput> {
        let (complaint_request, receiver, committee, weights) = {
            let mgr = mpc_manager.read().unwrap();
            let complaint = mgr
                .complaints_to_process
                .get(&ComplaintsToProcessKey::Dkg(*dealer))
                .ok_or_else(|| MpcError::ProtocolFailed("No complaint for dealer".into()))?;
            let (nodes, party_id, params) = mgr.config_for_epoch(epoch)?;
            let committee = mgr.committee_for_epoch(epoch)?.clone();
            let weights = responder_weights(&mgr.shape_params(), epoch, &signers)?;
            let complaint_request = ComplainRequest {
                dealer: *dealer,
                share_index: None,
                batch_index: None,
                complaint: complaint.clone(),
                protocol_type: ProtocolTypeIndicator::Dkg,
                epoch,
            };
            let dealer_session_id = mgr
                .base_session_id_for_epoch(epoch, &ProtocolType::Dkg)
                .dealer_session_id(dealer);
            let receiver = avss::Receiver::new(
                nodes,
                party_id,
                params,
                dealer_session_id.to_vec(),
                None,
                mgr.encryption_key_for_epoch(epoch)?.inner().clone(),
            )?;
            (complaint_request, receiver, committee, weights)
        };
        let receiver = Arc::new(receiver);
        let mut responses = Vec::new();
        let calls = avss_complaint_calls(&signers, &weights);
        let mut futures = fan_out_complaints(
            calls,
            p2p_channel,
            &complaint_request,
            ComplaintTries::WithRetries,
        );
        while let Some(ComplaintReply { signer, result, .. }) = futures.next().await {
            let response = match result {
                Ok(r) => r,
                Err(e) => {
                    count_response_too_large(
                        &metrics.refusal_counters(),
                        &signer,
                        "complain",
                        MPC_LABEL_DKG,
                        &e,
                    );
                    tracing::info!("Complaint to {:?} failed: {}", signer, e);
                    continue;
                }
            };
            let weight = weights.get(&signer).copied();
            let checked = spawn_blocking(move || {
                response_checks::avss_complaint_response(
                    ProtocolTypeIndicator::Dkg,
                    weight,
                    &response,
                )
            })
            .await;
            let complaint_response = match checked {
                Ok(resp) => resp,
                Err(reason) => {
                    metrics.refusal_counters().response(
                        &signer,
                        "complain",
                        MPC_LABEL_DKG,
                        reason.label(),
                    );
                    tracing::warn!(
                        "DKG complaint response from {signer:?} for dealer {dealer:?} refused: \
                         {reason}"
                    );
                    continue;
                }
            };
            let Some(verified) = verify_complaint_response_from_signer(
                &receiver,
                &committee,
                message,
                &signer,
                complaint_response,
            ) else {
                continue;
            };
            responses.push(verified);
            let result = {
                let receiver = Arc::clone(&receiver);
                let message = message.clone();
                let responses = responses.clone();
                spawn_blocking(move || receiver.recover(&message, responses)).await
            };
            match result {
                Ok(partial_output) => {
                    return Ok(partial_output);
                }
                Err(FastCryptoError::InputTooShort(_)) => {
                    continue;
                }
                Err(e) => {
                    let error_msg = format!("Share recovery failed for dealer {:?}: {}", dealer, e);
                    tracing::error!("{}", error_msg);
                    return Err(MpcError::CryptoError(error_msg));
                }
            }
        }
        Err(MpcError::ProtocolFailed(format!(
            "Not enough valid complaint responses for dealer {:?}",
            dealer
        )))
    }

    async fn recover_rotation_shares_via_complaints(
        mpc_manager: &Arc<FairRwLock<Self>>,
        dealer: &Address,
        rotation_messages: &RotationMessages,
        signers: Vec<Address>,
        p2p_channel: &impl P2PChannel,
        epoch: u64,
        metrics: &Metrics,
    ) -> MpcResult<HashMap<ShareIndex, avss::AvssOutput>> {
        let (recovery_contexts, committee, weights) = {
            let mgr = mpc_manager.read().unwrap();
            let contexts =
                mgr.prepare_rotation_complain_requests(dealer, rotation_messages, epoch)?;
            let committee = mgr.committee_for_epoch(epoch)?.clone();
            if contexts.is_empty() {
                return Ok(HashMap::new());
            }
            let weights = responder_weights(&mgr.shape_params(), epoch, &signers)?;
            (contexts, committee, weights)
        };
        tracing::info!(
            "Rotation complaint detected for dealer {:?} ({} share(s)), recovering via Complain RPC",
            dealer,
            recovery_contexts.len()
        );
        let calls = avss_complaint_calls(&signers, &weights);
        let weights = &weights;
        let per_share = recovery_contexts.into_iter().map(|ctx| {
            let calls = calls.clone();
            let committee = committee.clone();
            async move {
                let share_index = ctx.share_index();
                let receiver = Arc::new(ctx.receiver);
                let message = ctx.message;
                let mut responses: Vec<avss::VerifiedComplaintResponse> = Vec::new();
                let mut futures = fan_out_complaints(
                    calls,
                    p2p_channel,
                    &ctx.request,
                    ComplaintTries::WithRetries,
                );
                while let Some(ComplaintReply { signer, result, .. }) = futures.next().await {
                    let response = match result {
                        Ok(response) => response,
                        Err(e) => {
                            count_response_too_large(
                                &metrics.refusal_counters(),
                                &signer,
                                "complain",
                                MPC_LABEL_KEY_ROTATION,
                                &e,
                            );
                            tracing::info!(
                                "Failed to get rotation complaint response from {}: {}",
                                signer,
                                e
                            );
                            continue;
                        }
                    };
                    let weight = weights.get(&signer).copied();
                    let checked = spawn_blocking(move || {
                        response_checks::avss_complaint_response(
                            ProtocolTypeIndicator::KeyRotation,
                            weight,
                            &response,
                        )
                    })
                    .await;
                    let resp = match checked {
                        Ok(resp) => resp,
                        Err(reason) => {
                            metrics.refusal_counters().response(
                                &signer,
                                "complain",
                                MPC_LABEL_KEY_ROTATION,
                                reason.label(),
                            );
                            tracing::warn!(
                                "Rotation complaint response from {signer:?} for dealer \
                                 {dealer:?} share {share_index} refused: {reason}"
                            );
                            continue;
                        }
                    };
                    let Some(verified) = verify_complaint_response_from_signer(
                        &receiver, &committee, &message, &signer, resp,
                    ) else {
                        continue;
                    };
                    responses.push(verified);
                    let try_recover = {
                        let receiver = Arc::clone(&receiver);
                        let message = message.clone();
                        let responses = responses.clone();
                        spawn_blocking(move || receiver.recover(&message, responses)).await
                    };
                    match try_recover {
                        Ok(output) => return Ok((share_index, output)),
                        Err(FastCryptoError::InputTooShort(_)) => continue,
                        Err(e) => {
                            let error_msg = format!(
                                "Share recovery failed for dealer {:?} with share {}: {}",
                                dealer, share_index, e
                            );
                            tracing::error!("{}", error_msg);
                            return Err(MpcError::CryptoError(error_msg));
                        }
                    }
                }
                Err(MpcError::ProtocolFailed(format!(
                    "Not enough valid complaint responses for dealer {:?} share {} at epoch {}",
                    dealer, share_index, epoch
                )))
            }
        });
        let results: Vec<(ShareIndex, avss::AvssOutput)> =
            futures::future::try_join_all(per_share).await?;
        Ok(results.into_iter().collect())
    }

    fn load_stored_messages(&mut self, metrics: &Metrics) -> MpcResult<()> {
        let epoch = self.mpc_config.epoch;
        let shape = self.shape_params();
        for (dealer, bytes) in self
            .public_messages_store
            .list_all_dealer_messages()
            .map_err(|e| MpcError::StorageError(e.to_string()))?
        {
            self.stored_row_hashes.insert(
                (ProtocolTypeIndicator::Dkg, dealer),
                stored_rows::dkg_message_hash(&bytes),
            );
            match stored_rows::dkg_message(&shape, epoch, &dealer, &bytes) {
                Ok(message) => {
                    self.current_dkg_messages.insert(dealer, message);
                }
                Err(e) => {
                    tracing::warn!("Skipping a stored DKG message: {e}");
                    self.skipped_rows
                        .insert((ProtocolTypeIndicator::Dkg, dealer));
                    metrics
                        .stored_row_refusals()
                        .record(MPC_LABEL_DKG, STORED_ROW_LOAD);
                }
            }
        }
        self.load_stored_rotation_messages(metrics)
    }

    fn load_stored_rotation_messages(&mut self, metrics: &Metrics) -> MpcResult<()> {
        let epoch = self.mpc_config.epoch;
        let shape = self.shape_params();
        for (dealer, bytes) in self
            .public_messages_store
            .list_all_rotation_messages()
            .map_err(|e| MpcError::StorageError(e.to_string()))?
        {
            self.stored_row_hashes.insert(
                (ProtocolTypeIndicator::KeyRotation, dealer),
                stored_rows::rotation_messages_hash(&bytes),
            );
            match stored_rows::rotation_messages(&shape, epoch, &dealer, &bytes) {
                Ok(messages) => {
                    self.current_rotation_messages.insert(dealer, messages);
                }
                Err(e) => {
                    tracing::warn!("Skipping stored rotation messages: {e}");
                    self.skipped_rows
                        .insert((ProtocolTypeIndicator::KeyRotation, dealer));
                    metrics
                        .stored_row_refusals()
                        .record(MPC_LABEL_KEY_ROTATION, STORED_ROW_LOAD);
                }
            }
        }
        Ok(())
    }

    fn prepare_rotation_complain_requests(
        &self,
        dealer: &Address,
        rotation_messages: &RotationMessages,
        epoch: u64,
    ) -> MpcResult<Vec<RotationComplainContext>> {
        let complained_shares: Vec<(ShareIndex, ProtocolComplaint)> = self
            .complaints_to_process
            .iter()
            .filter_map(|(key, complaint)| match key {
                ComplaintsToProcessKey::Rotation {
                    epoch: key_epoch,
                    dealer: d,
                    share_index,
                } if *key_epoch == epoch && d == dealer => Some((*share_index, complaint.clone())),
                _ => None,
            })
            .collect();
        if complained_shares.is_empty() {
            return Ok(Vec::new());
        }
        let (nodes, party_id, params) = self.config_for_epoch(epoch)?;
        let base_sid = self.base_session_id_for_epoch(epoch, &ProtocolType::KeyRotation);
        complained_shares
            .into_iter()
            .map(|(share_index, complaint)| {
                let message = rotation_messages
                    .get(&share_index)
                    .ok_or_else(|| {
                        MpcError::ProtocolFailed(format!(
                            "No rotation message for dealer {:?} share index {} at epoch {}",
                            dealer, share_index, epoch
                        ))
                    })?
                    .clone();
                let session_id = base_sid.rotation_session_id(dealer, share_index);
                let receiver = avss::Receiver::new(
                    nodes.clone(),
                    party_id,
                    params,
                    session_id.to_vec(),
                    None,
                    self.encryption_key_for_epoch(epoch)?.inner().clone(),
                )?;
                Ok(RotationComplainContext {
                    request: ComplainRequest {
                        dealer: *dealer,
                        share_index: Some(share_index),
                        batch_index: None,
                        complaint,
                        protocol_type: ProtocolTypeIndicator::KeyRotation,
                        epoch,
                    },
                    receiver,
                    message,
                })
            })
            .collect()
    }

    fn create_rotation_messages(
        &self,
        previous_dkg_output: &MpcOutput,
        rng: &mut impl fastcrypto::traits::AllowedRng,
    ) -> RotationMessages {
        let base_sid = self.current_session_id();
        previous_dkg_output
            .key_shares
            .shares
            .iter()
            .map(|share| {
                let sid = base_sid.rotation_session_id(&self.address, share.index);
                let nodes = self.maybe_corrupt_nodes_for_testing(&self.mpc_config.nodes);
                let dealer = avss::Dealer::new(
                    Some(share.value),
                    nodes,
                    Parameters {
                        t: self.mpc_config.threshold,
                        f: self.mpc_config.max_faulty,
                    },
                    sid.to_vec(),
                    rng,
                )
                .expect(EXPECT_THRESHOLD_VALIDATED);
                let message = dealer.create_message(rng);
                (share.index, message)
            })
            .collect()
    }

    fn try_sign_rotation_messages(
        &mut self,
        previous_dkg_output: &MpcOutput,
        dealer: Address,
        messages: &Messages,
    ) -> MpcResult<BLS12381Signature> {
        self.reject_kind_mismatch(dealer, messages.protocol_type())?;
        let rotation_messages = match messages {
            Messages::Rotation(msgs) => msgs,
            Messages::Dkg(_)
            | Messages::NonceGenerationAvid(_)
            | Messages::AvidNonceRetrieval(_) => {
                panic!("try_sign_rotation_messages called with non-rotation messages")
            }
        };
        self.sign_rotation_messages(
            previous_dkg_output,
            dealer,
            rotation_messages,
            messages.compute_hash(),
        )
    }

    fn sign_rotation_messages(
        &mut self,
        previous_dkg_output: &MpcOutput,
        dealer: Address,
        rotation_messages: &RotationMessages,
        messages_hash: MessagesHash,
    ) -> MpcResult<BLS12381Signature> {
        let previous_committee = self.previous_committee.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("Key rotation requires previous committee".into())
        })?;
        Self::member_party_id(previous_committee, &dealer, "previous committee")?;
        if let Some((acked_hash, ack)) = self.rotation_ack_signatures.get(&dealer) {
            if *acked_hash == messages_hash {
                tracing::info!("re-acking identical rotation batch from dealer {dealer}");
                return Ok(ack.clone());
            }
            tracing::warn!(
                "dealer {dealer} sent a rotation batch differing from the one already acked this \
                 epoch (acked {}, got {}); rejecting — equivocation or lost persisted messages",
                hex::encode(<MessagesHash as AsRef<[u8; 32]>>::as_ref(acked_hash)),
                hex::encode(<MessagesHash as AsRef<[u8; 32]>>::as_ref(&messages_hash)),
            );
            return Err(MpcError::InvalidMessage {
                sender: dealer,
                reason: "Rotation batch differs from the previously acked batch".into(),
            });
        }
        self.reject_unowned_rotation_indices(dealer, rotation_messages)?;
        let mut outputs = Vec::with_capacity(rotation_messages.len());
        let base_sid = self.current_session_id();
        for (&share_index, message) in rotation_messages {
            if self
                .dealer_outputs
                .contains_key(&DealerOutputsKey::Rotation(dealer, share_index))
            {
                return Err(MpcError::InvalidMessage {
                    sender: dealer,
                    reason: format!("Share index {} already processed", share_index),
                });
            }
            let session_id = base_sid.rotation_session_id(&dealer, share_index);
            let commitment = Some(required_previous_commitment(
                previous_dkg_output,
                &dealer,
                share_index,
            )?);
            match process_avss_message(
                self.encryption_key()?,
                self.mpc_config.nodes.clone(),
                self.party_id()?,
                Parameters {
                    t: self.mpc_config.threshold,
                    f: self.mpc_config.max_faulty,
                },
                &session_id,
                message,
                commitment,
            )? {
                avss::ProcessedMessage::Valid(output) => {
                    outputs.push((DealerOutputsKey::Rotation(dealer, share_index), output));
                }
                avss::ProcessedMessage::Complaint(_) => {
                    return Err(MpcError::InvalidMessage {
                        sender: dealer,
                        reason: format!("Invalid rotation share for index {}", share_index),
                    });
                }
            }
        }
        self.dealer_outputs.extend(outputs);
        let rotation_message = DealerMessagesHash {
            dealer_address: dealer,
            messages_hash,
        };
        let signature = self
            .signing_key()?
            .sign(
                self.hashi_object_id,
                self.mpc_config.epoch,
                self.address,
                &rotation_message,
            )
            .signature()
            .clone();
        self.rotation_ack_signatures
            .insert(dealer, (messages_hash, signature.clone()));
        Ok(signature)
    }

    fn complete_key_rotation(
        &mut self,
        previous_dkg_output: &MpcOutput,
        certified_share_indices: &[(Address, ShareIndex)],
        onchain_mpc_key: &[u8],
    ) -> MpcResult<MpcOutput> {
        let threshold = previous_dkg_output.threshold;
        tracing::info!(
            "complete_key_rotation: epoch={}, {} certified_share_indices={:?}, \
             previous_vk={}, threshold={threshold}",
            self.mpc_config.epoch,
            certified_share_indices.len(),
            certified_share_indices
                .iter()
                .map(|(_, i)| *i)
                .collect::<Vec<ShareIndex>>(),
            hex::encode(previous_dkg_output.public_key.to_byte_array()),
        );
        let indexed_outputs: Vec<IndexedValue<avss::AvssOutput>> = certified_share_indices
            .iter()
            .take(threshold as usize)
            .map(|&(dealer, share_index)| {
                let output = self
                    .dealer_outputs
                    .get(&DealerOutputsKey::Rotation(dealer, share_index))
                    .ok_or_else(|| {
                        MpcError::ProtocolFailed(format!(
                            "No rotation output found for dealer {dealer} share index: {share_index}"
                        ))
                    })?;
                Ok(IndexedValue {
                    index: share_index,
                    value: output.clone(),
                })
            })
            .collect::<Result<_, MpcError>>()?;
        let combined = avss::DkOutput::complete_key_rotation(
            threshold,
            self.party_id()?,
            &self.mpc_config.nodes,
            &indexed_outputs,
        )
        .map_err(|e| match e {
            FastCryptoError::InputLengthWrong(needed) if indexed_outputs.len() < needed => {
                MpcError::NotEnoughApprovals {
                    needed,
                    got: indexed_outputs.len(),
                }
            }
            e => {
                let indices = indexed_outputs.iter().map(|o| o.index).collect::<Vec<_>>();
                MpcError::ProtocolFailed(format!(
                    "complete_key_rotation failed (threshold={threshold}, outputs={}, \
                     indices={indices:?}): {e}",
                    indexed_outputs.len(),
                ))
            }
        })?;
        tracing::info!(
            "complete_key_rotation: epoch={}, result vk={}, matches_previous={}",
            self.mpc_config.epoch,
            hex::encode(combined.vk.to_byte_array()),
            combined.vk == previous_dkg_output.public_key,
        );
        if combined.vk != previous_dkg_output.public_key {
            return Err(MpcError::ProtocolFailed(
                "Key rotation produced different public key".into(),
            ));
        }
        if contradicts_onchain_key(&combined.vk, onchain_mpc_key) {
            return Err(MpcError::ProtocolFailed(
                "Key rotation produced a key that does not match the on-chain key".into(),
            ));
        }
        Ok(MpcOutput {
            public_key: combined.vk,
            key_shares: combined.my_shares,
            commitments: combined
                .commitments
                .into_iter()
                .map(|c| (c.index, c.value))
                .collect(),
            threshold: self.mpc_config.threshold,
        })
    }

    pub fn reconstruct_previous_output(
        &self,
        certificates: &[VerifiedCertificateV1],
        complaint_cache: &HashMap<DealerOutputsKey, avss::AvssOutput>,
    ) -> MpcResult<ReconstructionOutcome> {
        match self.previous_reconstruction(certificates)? {
            PreviousReconstruction::Dkg(context) => {
                self.reconstruct_dkg_output_locally(&context, certificates, complaint_cache)
            }
            PreviousReconstruction::Rotation(context) => {
                self.reconstruct_rotation_output_locally(&context, certificates, complaint_cache)
            }
        }
    }

    fn previous_reconstruction(
        &self,
        certificates: &[VerifiedCertificateV1],
    ) -> MpcResult<PreviousReconstruction<'_>> {
        match certificates.first().map(VerifiedCertificateV1::inner) {
            Some(CertificateV1::Dkg(_)) | None => {
                Ok(PreviousReconstruction::Dkg(self.previous_dkg_context()?))
            }
            Some(CertificateV1::Rotation(_)) => Ok(PreviousReconstruction::Rotation(
                self.previous_rotation_context()?,
            )),
            Some(CertificateV1::NonceGeneration { .. }) => Err(MpcError::InvalidCertificate(
                "Nonce generation certificates cannot appear as previous certificates for key \
                 rotation"
                    .into(),
            )),
        }
    }

    fn previous_dkg_context(&self) -> MpcResult<DkgReconstructionContext<'_>> {
        let committee = self.previous_committee.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("DKG reconstruction requires previous committee".into())
        })?;
        let nodes = self.previous_nodes.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("DKG reconstruction requires previous nodes".into())
        })?;
        let output_threshold = self.previous_reconfig_output_threshold.ok_or_else(|| {
            MpcError::InvalidConfig(
                "DKG reconstruction requires previous reconfig's output threshold".into(),
            )
        })?;
        let output_max_faulty = self.previous_reconfig_output_max_faulty.ok_or_else(|| {
            MpcError::InvalidConfig(
                "DKG reconstruction requires previous reconfig's output max_faulty".into(),
            )
        })?;
        let party_id = self.own_party_id(committee)?;
        let encryption_key = self.previous_encryption_key.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("DKG reconstruction requires previous encryption key".into())
        })?;
        Ok(DkgReconstructionContext {
            committee,
            nodes,
            party_id,
            encryption_key,
            output_threshold,
            output_max_faulty,
            epoch: self.previous_epoch,
        })
    }

    pub fn reconstruct_current_dkg_output(
        mpc_manager: &Arc<FairRwLock<Self>>,
        certificates: &[VerifiedCertificateV1],
        onchain_mpc_key: &[u8],
    ) -> MpcOutputRecoveryOutcome {
        if onchain_mpc_key.is_empty() {
            return MpcOutputRecoveryOutcome::NotApplicable;
        }
        let candidate = {
            let mgr = mpc_manager.read().unwrap();
            // Not `Suspicious`: a non-member has no current share to rebuild, which contradicts
            // nothing on chain.
            let Ok(identity) = mgr.identity() else {
                return MpcOutputRecoveryOutcome::NotApplicable;
            };
            let context = DkgReconstructionContext {
                committee: &mgr.committee,
                nodes: &mgr.mpc_config.nodes,
                party_id: identity.party_id,
                encryption_key: &identity.encryption_key,
                output_threshold: mgr.mpc_config.threshold,
                output_max_faulty: mgr.mpc_config.max_faulty,
                epoch: mgr.mpc_config.epoch,
            };
            match Self::classify_reconstruction(mgr.reconstruct_dkg_output_locally(
                &context,
                certificates,
                &HashMap::new(),
            )) {
                Ok(output) => output,
                Err(outcome) => return outcome,
            }
        };
        let candidate_key =
            bcs::to_bytes(&candidate.public_key).expect(EXPECT_SERIALIZATION_SUCCESS);
        if candidate_key != onchain_mpc_key {
            return MpcOutputRecoveryOutcome::Suspicious(
                "reconstructed key does not match the on-chain key".into(),
            );
        }
        mpc_manager
            .write()
            .unwrap()
            .set_current_output(candidate.clone());
        MpcOutputRecoveryOutcome::Recovered(candidate)
    }

    pub fn reconstruct_current_rotation_output(
        mpc_manager: &Arc<FairRwLock<Self>>,
        current_certificates: &[VerifiedCertificateV1],
        previous_certificates: &[VerifiedCertificateV1],
        onchain_mpc_key: &[u8],
    ) -> MpcOutputRecoveryOutcome {
        if onchain_mpc_key.is_empty() {
            return MpcOutputRecoveryOutcome::NotApplicable;
        }
        let (current, previous) = {
            let mgr = mpc_manager.read().unwrap();
            let Some(input_threshold) = mgr.previous_reconfig_output_threshold else {
                return MpcOutputRecoveryOutcome::NotApplicable;
            };
            // Not `Suspicious`: a non-member has no current share to rebuild, which contradicts
            // nothing on chain.
            let Ok(identity) = mgr.identity() else {
                return MpcOutputRecoveryOutcome::NotApplicable;
            };
            let current_context = RotationReconstructionContext {
                nodes: &mgr.mpc_config.nodes,
                party_id: identity.party_id,
                encryption_key: &identity.encryption_key,
                output_threshold: mgr.mpc_config.threshold,
                output_max_faulty: mgr.mpc_config.max_faulty,
                input_threshold,
                epoch: mgr.mpc_config.epoch,
            };
            let current =
                match Self::classify_reconstruction(mgr.reconstruct_rotation_output_locally(
                    &current_context,
                    current_certificates,
                    &HashMap::new(),
                )) {
                    Ok(output) => output,
                    Err(outcome) => return outcome,
                };
            let previous = match Self::classify_reconstruction(
                mgr.reconstruct_previous_output(previous_certificates, &HashMap::new()),
            ) {
                Ok(output) => output,
                Err(outcome) => return outcome,
            };
            (current, previous)
        };
        let current_key = bcs::to_bytes(&current.public_key).expect(EXPECT_SERIALIZATION_SUCCESS);
        if current_key != onchain_mpc_key {
            return MpcOutputRecoveryOutcome::Suspicious(
                "reconstructed current key does not match the on-chain key".into(),
            );
        }
        let previous_key = bcs::to_bytes(&previous.public_key).expect(EXPECT_SERIALIZATION_SUCCESS);
        if previous_key != onchain_mpc_key {
            return MpcOutputRecoveryOutcome::Suspicious(
                "reconstructed previous key does not match the on-chain key".into(),
            );
        }
        {
            let mut mgr = mpc_manager.write().unwrap();
            mgr.set_current_output(current.clone());
            mgr.set_previous_output(previous);
        }
        MpcOutputRecoveryOutcome::Recovered(current)
    }

    #[allow(clippy::result_large_err)]
    fn classify_reconstruction(
        result: MpcResult<ReconstructionOutcome>,
    ) -> Result<MpcOutput, MpcOutputRecoveryOutcome> {
        match result {
            Ok(ReconstructionOutcome::Success(output)) => Ok(output),
            Ok(ReconstructionOutcome::NeedsDkgComplaintRecovery { .. })
            | Ok(ReconstructionOutcome::NeedsRotationComplaintRecovery { .. }) => {
                Err(MpcOutputRecoveryOutcome::NotApplicable)
            }
            Err(MpcError::StorageError(_)) | Err(MpcError::NotEnoughApprovals { .. }) => {
                Err(MpcOutputRecoveryOutcome::NotApplicable)
            }
            Err(MpcError::StoredMessageDiverged { .. }) => {
                Err(MpcOutputRecoveryOutcome::NotApplicable)
            }
            Err(MpcError::ProtocolFailed(msg)) => Err(MpcOutputRecoveryOutcome::Suspicious(msg)),
            Err(_) => Err(MpcOutputRecoveryOutcome::NotApplicable),
        }
    }

    fn reconstruct_dkg_output_locally(
        &self,
        context: &DkgReconstructionContext<'_>,
        certificates: &[VerifiedCertificateV1],
        complaint_cache: &HashMap<DealerOutputsKey, avss::AvssOutput>,
    ) -> MpcResult<ReconstructionOutcome> {
        let source_session_id = self.base_session_id_for_epoch(context.epoch, &ProtocolType::Dkg);
        let mut outputs: HashMap<PartyId, avss::AvssOutput> = HashMap::new();
        let mut selection = context.selection();
        for cert in certificates {
            if selection.is_complete() {
                break;
            }
            let CertificateV1::Dkg(dkg_cert) = cert.inner() else {
                return Err(MpcError::InvalidCertificate(
                    "Mixed certificate types: expected all DKG certificates".into(),
                ));
            };
            let msg = dkg_cert.message();
            let dealer_address = msg.dealer_address;
            let message = self
                .read_dkg_message(context.epoch, &dealer_address)
                .map_err(warn_if_refused)?
                .ok_or_else(|| {
                    MpcError::StorageError(format!(
                        "DKG message not found for dealer: {:?}",
                        dealer_address
                    ))
                })?;
            let messages = Messages::Dkg(message.clone());
            let actual_hash = messages.compute_hash();
            if actual_hash != msg.messages_hash {
                tracing::warn!(
                    "Stored DKG message for dealer {:?} does not match its \
                     certificate; not usable for reconstruction",
                    dealer_address,
                );
                return Err(MpcError::StoredMessageDiverged {
                    dealer: dealer_address,
                });
            }
            let Some(dealer_party_id) =
                selection.take(context.committee, context.nodes, &dealer_address)?
            else {
                tracing::warn!(
                    "Skipping certified dealer {dealer_address:?} during reconstruction: not in \
                     the committee"
                );
                continue;
            };
            let session_id = source_session_id.dealer_session_id(&dealer_address);
            if let Some(output) = complaint_cache.get(&DealerOutputsKey::Dkg(dealer_address)) {
                outputs.insert(dealer_party_id, output.clone());
                continue;
            }
            match process_avss_message(
                context.encryption_key,
                context.nodes.clone(),
                context.party_id,
                Parameters {
                    t: context.output_threshold,
                    f: context.output_max_faulty,
                },
                &session_id,
                &message,
                None,
            )? {
                avss::ProcessedMessage::Valid(output) => {
                    outputs.insert(dealer_party_id, output);
                }
                avss::ProcessedMessage::Complaint(complaint) => {
                    return Ok(ReconstructionOutcome::NeedsDkgComplaintRecovery {
                        dealer_address,
                        complaint,
                        message,
                    });
                }
            }
        }
        let dealer_weight_sum = selection.weight();
        if !selection.is_complete() {
            return Err(MpcError::NotEnoughApprovals {
                needed: context.output_threshold as usize,
                got: dealer_weight_sum as usize,
            });
        }
        let dealer_ids: Vec<_> = outputs.keys().copied().collect();
        tracing::info!(
            "reconstruct_dkg (epoch={}): {} dealers (party_ids={:?}), \
             dealer_weight_sum={dealer_weight_sum}, threshold={}",
            context.epoch,
            dealer_ids.len(),
            dealer_ids,
            context.output_threshold,
        );
        let share_counts = outputs
            .values()
            .map(|o| o.my_shares.weight())
            .collect::<Vec<_>>();
        let dealers = outputs.len();
        let combined_output =
            avss::DkOutput::complete_dkg(context.output_threshold, context.nodes, outputs)
                .map_err(|e| match e {
                    FastCryptoError::NotEnoughWeight(needed) => MpcError::NotEnoughApprovals {
                        needed,
                        got: dealer_weight_sum as usize,
                    },
                    e => MpcError::ProtocolFailed(format!(
                        "complete_dkg failed (threshold={}, dealers={dealers}, \
                         dealer weight={dealer_weight_sum}, share counts={share_counts:?}): {e}",
                        context.output_threshold,
                    )),
                })?;
        tracing::info!(
            "reconstruct_dkg: result vk={}",
            hex::encode(combined_output.vk.to_byte_array()),
        );
        Ok(ReconstructionOutcome::Success(MpcOutput {
            public_key: combined_output.vk,
            key_shares: combined_output.my_shares,
            commitments: combined_output
                .commitments
                .into_iter()
                .map(|c| (c.index, c.value))
                .collect(),
            threshold: context.output_threshold,
        }))
    }

    fn previous_rotation_context(&self) -> MpcResult<RotationReconstructionContext<'_>> {
        let nodes = self.previous_nodes.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("Rotation reconstruction requires previous nodes".into())
        })?;
        let committee = self.previous_committee.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("Rotation reconstruction requires previous committee".into())
        })?;
        let party_id = self.own_party_id(committee)?;
        let output_threshold = self.previous_reconfig_output_threshold.ok_or_else(|| {
            MpcError::InvalidConfig(
                "Rotation reconstruction requires previous reconfig's output threshold".into(),
            )
        })?;
        let output_max_faulty = self.previous_reconfig_output_max_faulty.ok_or_else(|| {
            MpcError::InvalidConfig(
                "Rotation reconstruction requires previous reconfig's output max_faulty".into(),
            )
        })?;
        let input_threshold = self.previous_reconfig_input_threshold.ok_or_else(|| {
            MpcError::InvalidConfig(
                "Rotation reconstruction requires previous reconfig's input threshold \
                 (no committee at previous_epoch - 1, or its parameters were underivable)"
                    .into(),
            )
        })?;
        let encryption_key = self.previous_encryption_key.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig(
                "Rotation reconstruction requires previous encryption key".into(),
            )
        })?;
        Ok(RotationReconstructionContext {
            nodes,
            party_id,
            encryption_key,
            output_threshold,
            output_max_faulty,
            input_threshold,
            epoch: self.previous_epoch,
        })
    }

    /// Makes no peer calls, but `complaint_cache` may hold outputs recovered from peers.
    fn reconstruct_rotation_output_locally(
        &self,
        context: &RotationReconstructionContext<'_>,
        certificates: &[VerifiedCertificateV1],
        complaint_cache: &HashMap<DealerOutputsKey, avss::AvssOutput>,
    ) -> MpcResult<ReconstructionOutcome> {
        let source_session_id =
            self.base_session_id_for_epoch(context.epoch, &ProtocolType::KeyRotation);
        // Share indices are unique across certified dealers, and match what `select_rotation_indices`
        // picks in `run_key_rotation_as_party`: every honest signer of a rotation cert rejects
        // unowned indices at ack time.
        let mut local_outputs: HashMap<ShareIndex, avss::AvssOutput> = HashMap::new();
        let mut selection = context.selection();
        for cert in certificates {
            if selection.is_complete() {
                break;
            }
            let CertificateV1::Rotation(rotation_cert) = cert.inner() else {
                return Err(MpcError::InvalidCertificate(
                    "Mixed certificate types: expected all Rotation certificates".into(),
                ));
            };
            let msg = rotation_cert.message();
            let dealer_address = msg.dealer_address;
            let rotation_msgs = self
                .read_rotation_messages(context.epoch, &dealer_address)
                .map_err(warn_if_refused)?
                .ok_or_else(|| {
                    MpcError::StorageError(format!(
                        "Rotation messages not found for dealer: {:?}",
                        dealer_address
                    ))
                })?;
            let messages = Messages::Rotation(rotation_msgs.clone());
            let actual_hash = messages.compute_hash();
            if actual_hash != msg.messages_hash {
                tracing::warn!(
                    "Stored rotation message for dealer {:?} does not match its \
                     certificate; not usable for reconstruction",
                    dealer_address,
                );
                return Err(MpcError::StoredMessageDiverged {
                    dealer: dealer_address,
                });
            }
            for share_index in rotation_msgs
                .keys()
                .filter(|index| selection.claimed().contains(*index))
            {
                tracing::warn!(
                    "reconstruct_rotation: share_index={share_index} was already claimed \
                     earlier in this certificate set; skipping it for dealer {:?}",
                    dealer_address,
                );
            }
            let taken = selection.take(&rotation_msgs);
            for (share_index, message) in rotation_msgs
                .into_iter()
                .filter(|(share_index, _)| taken.contains(share_index))
            {
                if let Some(output) =
                    complaint_cache.get(&DealerOutputsKey::Rotation(dealer_address, share_index))
                {
                    tracing::info!(
                        "reconstruct_rotation: complaint cache hit for \
                         dealer {:?} share_index={share_index}",
                        dealer_address,
                    );
                    local_outputs.insert(share_index, output.clone());
                    continue;
                }
                let session_id =
                    source_session_id.rotation_session_id(&dealer_address, share_index);
                match process_avss_message(
                    context.encryption_key,
                    context.nodes.clone(),
                    context.party_id,
                    Parameters {
                        t: context.output_threshold,
                        f: context.output_max_faulty,
                    },
                    &session_id,
                    &message,
                    None,
                )? {
                    avss::ProcessedMessage::Valid(output) => {
                        local_outputs.insert(share_index, output);
                    }
                    avss::ProcessedMessage::Complaint(complaint) => {
                        return Ok(ReconstructionOutcome::NeedsRotationComplaintRecovery {
                            dealer_address,
                            share_index,
                            complaint,
                            message,
                        });
                    }
                }
            }
        }
        if !selection.is_complete() {
            return Err(MpcError::NotEnoughApprovals {
                needed: context.input_threshold as usize,
                got: selection.claimed().len(),
            });
        }
        let certified_share_indices = selection.into_claimed();
        let indexed_outputs: Vec<IndexedValue<avss::AvssOutput>> = certified_share_indices
            .iter()
            .take(context.input_threshold as usize)
            .map(|&share_index| {
                let output = local_outputs.get(&share_index).ok_or_else(|| {
                    MpcError::ProtocolFailed(format!(
                        "No rotation output found for share index: {}",
                        share_index
                    ))
                })?;
                Ok(IndexedValue {
                    index: share_index,
                    value: output.clone(),
                })
            })
            .collect::<Result<_, MpcError>>()?;
        let used_indices: Vec<_> = indexed_outputs.iter().map(|o| o.index).collect();
        tracing::info!(
            "reconstruct_rotation (epoch={}): {} share_indices={:?}, \
             output_threshold={}, input_threshold={}",
            context.epoch,
            used_indices.len(),
            used_indices,
            context.output_threshold,
            context.input_threshold,
        );
        let combined = avss::DkOutput::complete_key_rotation(
            context.input_threshold,
            context.party_id,
            context.nodes,
            &indexed_outputs,
        )
        .map_err(|e| match e {
            FastCryptoError::InputLengthWrong(needed) if indexed_outputs.len() < needed => {
                MpcError::NotEnoughApprovals {
                    needed,
                    got: indexed_outputs.len(),
                }
            }
            e => MpcError::ProtocolFailed(format!(
                "complete_key_rotation failed (threshold={}, outputs={}, \
                 indices={used_indices:?}): {e}",
                context.input_threshold,
                indexed_outputs.len(),
            )),
        })?;
        tracing::info!(
            "reconstruct_rotation: result vk={}",
            hex::encode(combined.vk.to_byte_array()),
        );
        Ok(ReconstructionOutcome::Success(MpcOutput {
            public_key: combined.vk,
            key_shares: combined.my_shares,
            commitments: combined
                .commitments
                .into_iter()
                .map(|c| (c.index, c.value))
                .collect(),
            threshold: context.output_threshold,
        }))
    }

    pub async fn fetch_public_mpc_output_from_quorum(
        mpc_manager: &Arc<FairRwLock<Self>>,
        p2p_channel: &impl P2PChannel,
        previous_committee_threshold: u64,
        onchain_mpc_key: &[u8],
        metrics: &Metrics,
    ) -> MpcResult<PublicMpcOutput> {
        let (previous_committee, previous_nodes, epoch) = {
            let mgr = mpc_manager.read().unwrap();
            let previous_committee = mgr
                .previous_committee
                .clone()
                .expect("key rotation requires previous committee");
            let previous_nodes = mgr.previous_nodes.clone().ok_or_else(|| {
                MpcError::InvalidConfig("previous_nodes required for public-output quorum".into())
            })?;
            (previous_committee, previous_nodes, mgr.previous_epoch)
        };
        let total_weight = previous_nodes.total_weight();
        let response_limit = public_output_response_limit(total_weight);
        let request = GetPublicMpcOutputRequest { epoch };
        let mut futures: FuturesUnordered<_> = previous_committee
            .members()
            .iter()
            .enumerate()
            .map(|(party_id, member)| {
                let addr = member.validator_address();
                let weight = previous_nodes
                    .share_ids_of(party_id as u16)
                    .map(|ids| ids.len() as u64)
                    .unwrap_or(0);
                let req = request.clone();
                async move {
                    let result = with_timeout_and_retry_budget(
                        || p2p_channel.get_public_mpc_output(&addr, &req, response_limit),
                        PUBLIC_OUTPUT_CALL_TIMEOUT,
                        PUBLIC_OUTPUT_CALL_RETRIES,
                    )
                    .await;
                    (addr, weight, result)
                }
            })
            .collect();
        let refusals = metrics.refusal_counters();
        let mut responses: HashMap<[u8; 32], (PublicMpcOutput, u64)> = HashMap::new();
        let mut contradicting: Vec<Address> = Vec::new();
        let mut contradicting_weight = 0u64;
        let mut agreed = None;
        while let Some((addr, weight, result)) = futures.next().await {
            let checked = match result {
                Ok(response) => {
                    spawn_blocking(move || response_checks::public_output(&response, total_weight))
                        .await
                }
                Err(e) => {
                    count_response_too_large(
                        &refusals,
                        &addr,
                        "get_public_mpc_output",
                        MPC_LABEL_KEY_ROTATION,
                        &e,
                    );
                    tracing::info!("Failed to get public MPC output from {}: {}", addr, e);
                    continue;
                }
            };
            match checked {
                Err(reason) => {
                    refusals.response(
                        &addr,
                        "get_public_mpc_output",
                        MPC_LABEL_KEY_ROTATION,
                        reason.label(),
                    );
                    tracing::warn!("Public MPC output from {addr:?} refused: {reason}");
                }
                Ok(response)
                    if contradicts_onchain_key(&response.output.public_key, onchain_mpc_key) =>
                {
                    contradicting.push(addr);
                    contradicting_weight += weight;
                }
                Ok(response) => {
                    let hash = hash_public_mpc_output(&response.output);
                    let (output, weight_sum) = responses
                        .entry(hash)
                        .or_insert((response.output.clone(), 0));
                    *weight_sum += weight;
                    if *weight_sum >= previous_committee_threshold {
                        agreed = Some(output.clone());
                        break;
                    }
                }
            }
        }
        if !contradicting.is_empty() {
            tracing::warn!(
                "Ignored public MPC output whose key does not match the on-chain key, from \
                 {contradicting:?} (weight {contradicting_weight})"
            );
        }
        agreed.ok_or_else(|| {
            let max_weight = responses.values().map(|(_, w)| *w).max().unwrap_or(0);
            MpcError::NotEnoughApprovals {
                needed: previous_committee_threshold as usize,
                got: max_weight as usize,
            }
        })
    }

    async fn prepare_previous_output(
        mpc_manager: &Arc<FairRwLock<Self>>,
        previous_certificates: &[VerifiedCertificateV1],
        onchain_mpc_key: &[u8],
        p2p_channel: &impl P2PChannel,
        metrics: &Metrics,
        role: RotationRole,
    ) -> MpcResult<(MpcOutput, bool)> {
        let (is_member_of_previous_committee, has_previous_key, threshold_opt) = {
            let mgr = mpc_manager.read().unwrap();
            let is_member = mgr
                .previous_committee
                .as_ref()
                .and_then(|c| c.index_of(&mgr.address))
                .is_some();
            (
                is_member,
                mgr.previous_encryption_key.is_some(),
                mgr.previous_reconfig_output_threshold,
            )
        };
        let previous = if is_member_of_previous_committee && has_previous_key {
            let reconstruction_result = async {
                let _retrieve_timer = metrics
                    .mpc_prepare_previous_retrieve_duration_seconds
                    .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                    .start_timer();
                Self::retrieve_missing_previous_messages(
                    mpc_manager,
                    previous_certificates,
                    p2p_channel,
                    metrics,
                )
                .await;
                drop(_retrieve_timer);
                Self::reconstruct_with_complaint_recovery(
                    mpc_manager,
                    previous_certificates,
                    p2p_channel,
                    metrics,
                )
                .await
            }
            .await
            .and_then(|output| {
                if contradicts_onchain_key(&output.public_key, onchain_mpc_key) {
                    tracing::error!(
                        "prepare_previous_output: reconstructed previous key {} does not match \
                         the on-chain key {}",
                        hex::encode(output.public_key.to_byte_array()),
                        hex::encode(onchain_mpc_key),
                    );
                    return Err(MpcError::ProtocolFailed(
                        "reconstructed previous key does not match the on-chain key".into(),
                    ));
                }
                Ok(output)
            });
            match reconstruction_result {
                Ok(output) => output,
                Err(e) => {
                    if role == RotationRole::DealerOnly {
                        return Err(e);
                    }
                    tracing::info!("Reconstruction failed ({e}), falling back to new-member path");
                    let _fetch_timer = metrics
                        .mpc_prepare_previous_fetch_public_output_duration_seconds
                        .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                        .start_timer();
                    Self::fetch_and_build_public_output(
                        mpc_manager,
                        p2p_channel,
                        threshold_opt,
                        onchain_mpc_key,
                        metrics,
                    )
                    .await?
                }
            }
        } else {
            let _fetch_timer = metrics
                .mpc_prepare_previous_fetch_public_output_duration_seconds
                .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                .start_timer();
            Self::fetch_and_build_public_output(
                mpc_manager,
                p2p_channel,
                threshold_opt,
                onchain_mpc_key,
                metrics,
            )
            .await?
        };
        tracing::info!(
            "prepare_previous_output: is_member_of_previous_committee={is_member_of_previous_committee}, \
             previous_vk={}",
            hex::encode(previous.public_key.to_byte_array()),
        );
        Ok((previous, is_member_of_previous_committee))
    }

    async fn fetch_and_build_public_output(
        mpc_manager: &Arc<FairRwLock<Self>>,
        p2p_channel: &impl P2PChannel,
        threshold_opt: Option<u16>,
        onchain_mpc_key: &[u8],
        metrics: &Metrics,
    ) -> MpcResult<MpcOutput> {
        let threshold = threshold_opt.ok_or_else(|| {
            MpcError::InvalidConfig("Key rotation requires previous threshold".into())
        })?;
        let public_output = Self::fetch_public_mpc_output_from_quorum(
            mpc_manager,
            p2p_channel,
            threshold as u64,
            onchain_mpc_key,
            metrics,
        )
        .await?;
        Ok(MpcOutput {
            public_key: public_output.public_key,
            key_shares: avss::SharesForNode { shares: vec![] },
            commitments: public_output.commitments,
            threshold,
        })
    }

    /// Reconstruct the previous epoch's output, recovering via Complain RPCs
    /// if cheating dealers' corrupted messages are encountered in DB.
    async fn reconstruct_with_complaint_recovery(
        mpc_manager: &Arc<FairRwLock<Self>>,
        previous_certificates: &[VerifiedCertificateV1],
        p2p_channel: &impl P2PChannel,
        metrics: &Metrics,
    ) -> MpcResult<MpcOutput> {
        let mut complaint_cache: HashMap<DealerOutputsKey, avss::AvssOutput> = HashMap::new();
        loop {
            let mgr = Arc::clone(mpc_manager);
            let certs = previous_certificates.to_vec();
            let cache_snapshot = complaint_cache.clone();
            let _reconstruct_timer = metrics
                .mpc_prepare_previous_reconstruct_duration_seconds
                .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                .start_timer();
            let outcome = spawn_blocking(move || {
                let mgr = mgr.read().unwrap();
                mgr.reconstruct_previous_output(&certs, &cache_snapshot)
            })
            .await?;
            drop(_reconstruct_timer);
            match outcome {
                ReconstructionOutcome::Success(output) => return Ok(output),
                ReconstructionOutcome::NeedsDkgComplaintRecovery {
                    dealer_address,
                    complaint,
                    message,
                } => {
                    tracing::info!(
                        "Complaint during DKG reconstruction for dealer {:?}, recovering via Complain RPC",
                        dealer_address
                    );
                    let signers = {
                        let mut mgr = mpc_manager.write().unwrap();
                        mgr.complaints_to_process.insert(
                            ComplaintsToProcessKey::Dkg(dealer_address),
                            ProtocolComplaint::Avss(complaint),
                        );
                        Self::collect_signers_for_dealer(
                            &mgr,
                            previous_certificates,
                            &dealer_address,
                        )
                    };
                    let previous_epoch = mpc_manager.read().unwrap().previous_epoch;
                    metrics
                        .mpc_prepare_previous_complaint_recovery_total
                        .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                        .inc();
                    let _recovery_timer = metrics
                        .mpc_prepare_previous_complaint_recovery_duration_seconds
                        .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                        .start_timer();
                    let recovered = Self::recover_dkg_shares_via_complaint(
                        mpc_manager,
                        &dealer_address,
                        &message,
                        signers,
                        p2p_channel,
                        previous_epoch,
                        metrics,
                    )
                    .await?;
                    drop(_recovery_timer);
                    complaint_cache.insert(DealerOutputsKey::Dkg(dealer_address), recovered);
                    mpc_manager
                        .write()
                        .unwrap()
                        .complaints_to_process
                        .remove(&ComplaintsToProcessKey::Dkg(dealer_address));
                }
                ReconstructionOutcome::NeedsRotationComplaintRecovery {
                    dealer_address,
                    share_index: complained_share_index,
                    complaint,
                    message: _message,
                } => {
                    tracing::info!(
                        "Complaint during rotation reconstruction for dealer {:?} share {}, recovering via Complain RPC",
                        dealer_address,
                        complained_share_index,
                    );
                    let (previous_epoch, rotation_msgs) = {
                        let mgr = mpc_manager.read().unwrap();
                        let previous_epoch = mgr.previous_epoch;
                        let msgs = mgr
                            .read_rotation_messages(previous_epoch, &dealer_address)?
                            .ok_or_else(|| {
                                MpcError::NotFound(format!(
                                    "Rotation messages not found for dealer {:?}",
                                    dealer_address
                                ))
                            })?;
                        (previous_epoch, msgs)
                    };
                    let signers = {
                        let mut mgr = mpc_manager.write().unwrap();
                        mgr.complaints_to_process.insert(
                            ComplaintsToProcessKey::Rotation {
                                epoch: previous_epoch,
                                dealer: dealer_address,
                                share_index: complained_share_index,
                            },
                            ProtocolComplaint::Avss(complaint),
                        );
                        Self::collect_signers_for_dealer(
                            &mgr,
                            previous_certificates,
                            &dealer_address,
                        )
                    };
                    metrics
                        .mpc_prepare_previous_complaint_recovery_total
                        .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                        .inc();
                    let _recovery_timer = metrics
                        .mpc_prepare_previous_complaint_recovery_duration_seconds
                        .with_label_values(&[MPC_LABEL_KEY_ROTATION])
                        .start_timer();
                    let recovered = Self::recover_rotation_shares_via_complaints(
                        mpc_manager,
                        &dealer_address,
                        &rotation_msgs,
                        signers,
                        p2p_channel,
                        previous_epoch,
                        metrics,
                    )
                    .await?;
                    drop(_recovery_timer);
                    let mut mgr = mpc_manager.write().unwrap();
                    for (share_index, output) in recovered {
                        complaint_cache.insert(
                            DealerOutputsKey::Rotation(dealer_address, share_index),
                            output,
                        );
                        mgr.complaints_to_process
                            .remove(&ComplaintsToProcessKey::Rotation {
                                epoch: previous_epoch,
                                dealer: dealer_address,
                                share_index,
                            });
                    }
                }
            }
        }
    }

    fn collect_signers_for_dealer(
        mgr: &Self,
        previous_certificates: &[VerifiedCertificateV1],
        dealer_address: &Address,
    ) -> Vec<Address> {
        let previous_committee = mgr
            .previous_committee
            .as_ref()
            .expect("previous_committee must be set");
        previous_certificates
            .iter()
            .filter_map(|c| {
                let msg = match c.inner() {
                    CertificateV1::Dkg(dc) => dc.message(),
                    CertificateV1::Rotation(rc) => rc.message(),
                    _ => return None,
                };
                if msg.dealer_address == *dealer_address {
                    c.inner().signers(previous_committee).ok()
                } else {
                    None
                }
            })
            .next()
            .unwrap_or_default()
    }

    async fn retrieve_missing_previous_messages(
        mpc_manager: &Arc<FairRwLock<Self>>,
        previous_certificates: &[VerifiedCertificateV1],
        p2p_channel: &impl P2PChannel,
        metrics: &Metrics,
    ) {
        let (previous_epoch, selection) = {
            let mgr = mpc_manager.read().unwrap();
            (
                mgr.previous_epoch,
                mgr.previous_reconstruction(previous_certificates)
                    .map(|reconstruction| PreviousSelection::new(&reconstruction)),
            )
        };
        let mut selection = match selection {
            Ok(selection) => selection,
            Err(e) => {
                tracing::warn!("Not repairing previous epoch {previous_epoch} messages: {e}");
                return;
            }
        };
        for cert in previous_certificates {
            if selection.is_complete() {
                break;
            }
            let (msg, certificate, protocol_type, stored) = match (cert.inner(), &selection) {
                (CertificateV1::Dkg(dkg_cert), PreviousSelection::Dkg { .. }) => {
                    let msg = dkg_cert.message();
                    let stored = {
                        let mgr = mpc_manager.read().unwrap();
                        mgr.read_dkg_message(previous_epoch, &msg.dealer_address)
                            .map(|m| m.map(Messages::Dkg))
                    };
                    (
                        msg,
                        dkg_cert as &DealerCertificate,
                        ProtocolTypeIndicator::Dkg,
                        stored,
                    )
                }
                (CertificateV1::Rotation(rotation_cert), PreviousSelection::Rotation(_)) => {
                    let msg = rotation_cert.message();
                    let stored = {
                        let mgr = mpc_manager.read().unwrap();
                        mgr.read_rotation_messages(previous_epoch, &msg.dealer_address)
                            .map(|m| m.map(Messages::Rotation))
                    };
                    (
                        msg,
                        rotation_cert as &DealerCertificate,
                        ProtocolTypeIndicator::KeyRotation,
                        stored,
                    )
                }
                _ => return,
            };
            let stored_hash = stored
                .as_ref()
                .ok()
                .and_then(|m| m.as_ref())
                .map(Messages::compute_hash);
            let messages = match stored {
                Ok(Some(messages)) if stored_hash.as_ref() == Some(&msg.messages_hash) => messages,
                stored => {
                    Self::log_unusable_previous_message(
                        cert,
                        previous_epoch,
                        protocol_type,
                        msg,
                        stored.as_ref().err(),
                        stored_hash.as_ref(),
                        metrics,
                    );
                    let repair = Self::retrieve_message_using_previous_committee(
                        mpc_manager,
                        msg,
                        certificate,
                        protocol_type,
                        p2p_channel,
                        metrics,
                    );
                    match tokio::time::timeout(PREVIOUS_MESSAGE_REPAIR_ATTEMPT_TIMEOUT, repair)
                        .await
                    {
                        Ok(Ok(messages)) => messages,
                        Ok(Err(e)) => {
                            tracing::warn!(
                                "Could not repair previous epoch {previous_epoch} \
                                 {protocol_type:?} message for dealer {:?}: {e}; reconstruction \
                                 reads it, so later messages are not repaired",
                                msg.dealer_address,
                            );
                            return;
                        }
                        Err(_) => {
                            tracing::warn!(
                                "Repair of previous epoch {previous_epoch} {protocol_type:?} \
                                 message for dealer {:?} timed out after \
                                 {PREVIOUS_MESSAGE_REPAIR_ATTEMPT_TIMEOUT:?}; reconstruction \
                                 reads it, so later messages are not repaired",
                                msg.dealer_address,
                            );
                            return;
                        }
                    }
                }
            };
            if let Err(e) = selection.take(&msg.dealer_address, &messages) {
                tracing::warn!(
                    "Stopped repairing previous epoch {previous_epoch} messages at dealer {:?}: \
                     {e}",
                    msg.dealer_address,
                );
                return;
            }
        }
    }

    fn log_unusable_previous_message(
        cert: &VerifiedCertificateV1,
        previous_epoch: u64,
        protocol_type: ProtocolTypeIndicator,
        msg: &DealerMessagesHash,
        read_error: Option<&MpcError>,
        stored_hash: Option<&MessagesHash>,
        metrics: &Metrics,
    ) {
        match (read_error, stored_hash) {
            (Some(e), _) => {
                metrics
                    .mpc_previous_message_unusable_total
                    .with_label_values(&[cert.inner().protocol_label()])
                    .inc();
                if matches!(e, MpcError::StoredRowRefused { .. }) {
                    metrics
                        .stored_row_refusals()
                        .record(protocol_type.label(), STORED_ROW_READ);
                }
                tracing::warn!(
                    "Previous epoch {previous_epoch} {protocol_type:?} message for dealer {:?} \
                     could not be read ({e})",
                    msg.dealer_address,
                )
            }
            (None, None) => tracing::info!(
                "Previous epoch {previous_epoch} {protocol_type:?} message for dealer {:?} not in \
                 DB",
                msg.dealer_address,
            ),
            (None, Some(stored_digest)) => {
                metrics
                    .mpc_previous_message_unusable_total
                    .with_label_values(&[cert.inner().protocol_label()])
                    .inc();
                tracing::warn!(
                    "Previous epoch {previous_epoch} {protocol_type:?} message for dealer {:?} \
                     diverges from its certificate (stored {stored_digest}, certified {})",
                    msg.dealer_address,
                    msg.messages_hash,
                )
            }
        }
    }

    async fn retrieve_message_using_previous_committee(
        mpc_manager: &Arc<FairRwLock<Self>>,
        message: &DealerMessagesHash,
        certificate: &DealerCertificate,
        protocol_type: ProtocolTypeIndicator,
        p2p_channel: &impl P2PChannel,
        metrics: &Metrics,
    ) -> MpcResult<Messages> {
        let (request, signers) = {
            let mgr = mpc_manager.read().unwrap();
            let previous_committee = mgr.previous_committee.as_ref().ok_or_else(|| {
                MpcError::InvalidConfig("Previous committee required for message retrieval".into())
            })?;
            let request = RetrieveMessagesRequest {
                dealer: message.dealer_address,
                protocol_type,
                epoch: mgr.previous_epoch,
                batch_index: None,
            };
            let signers = previous_committee
                .signers(certificate.committee_signature())
                .map_err(|_| {
                    MpcError::ProtocolFailed(
                        "Certificate does not match the previous committee".to_string(),
                    )
                })?;
            (request, signers)
        };
        let prepared = hedged_retrieve(
            signers,
            p2p_channel,
            &request,
            message.messages_hash,
            metrics,
        )
        .await
        .ok_or_else(|| {
            MpcError::PairwiseCommunicationError(format!(
                "Could not retrieve previous epoch message for dealer {:?} from any signer",
                message.dealer_address
            ))
        })?;
        let mut mgr = mpc_manager.write().unwrap();
        let previous_epoch = mgr.previous_epoch;
        match prepared {
            PreparedMessages::Dkg(entry) => {
                mgr.persist_and_cache_dkg_message(previous_epoch, message.dealer_address, &entry)?;
                Ok(Messages::Dkg(entry.into_value()))
            }
            PreparedMessages::Rotation(entry) => {
                mgr.persist_and_cache_rotation_messages(
                    previous_epoch,
                    message.dealer_address,
                    &entry,
                )?;
                Ok(Messages::Rotation(entry.into_value()))
            }
            PreparedMessages::NonceGenerationAvid(_) | PreparedMessages::AvidNonceRetrieval => {
                Err(MpcError::ProtocolFailed(format!(
                    "Retrieved non-key-generation message for dealer {:?} during previous-epoch \
                     repair",
                    message.dealer_address,
                )))
            }
        }
    }

    fn current_session_id(&self) -> SessionId {
        self.base_session_id_for_epoch(self.mpc_config.epoch, &self.protocol_type)
    }

    fn base_session_id_for_epoch(&self, epoch: u64, protocol_type: &ProtocolType) -> SessionId {
        SessionId::new(&self.chain_id, epoch, protocol_type)
    }

    fn config_for_epoch(
        &self,
        epoch: u64,
    ) -> MpcResult<(Nodes<EncryptionGroupElement>, u16, Parameters)> {
        if epoch == self.mpc_config.epoch {
            Ok((
                self.mpc_config.nodes.clone(),
                self.party_id()?,
                Parameters {
                    t: self.mpc_config.threshold,
                    f: self.mpc_config.max_faulty,
                },
            ))
        } else if epoch == self.previous_epoch {
            let committee = self.previous_committee.as_ref().ok_or_else(|| {
                MpcError::InvalidConfig("No previous committee for cross-epoch complaint".into())
            })?;
            let nodes = self.previous_nodes.as_ref().ok_or_else(|| {
                MpcError::InvalidConfig("No previous nodes for cross-epoch complaint".into())
            })?;
            let t = self.previous_reconfig_output_threshold.ok_or_else(|| {
                MpcError::InvalidConfig("No previous threshold for cross-epoch complaint".into())
            })?;
            let f = self.previous_reconfig_output_max_faulty.ok_or_else(|| {
                MpcError::InvalidConfig("No previous max_faulty for cross-epoch complaint".into())
            })?;
            let party_id = self.own_party_id(committee)?;
            Ok((nodes.clone(), party_id, Parameters { t, f }))
        } else {
            Err(MpcError::InvalidConfig(format!(
                "config_for_epoch({epoch}): not current ({}) or previous ({})",
                self.mpc_config.epoch, self.previous_epoch,
            )))
        }
    }

    fn committee_for_epoch(&self, epoch: u64) -> MpcResult<&RuntimeCommittee> {
        if epoch == self.mpc_config.epoch {
            Ok(&self.committee)
        } else if epoch == self.previous_epoch {
            self.previous_committee.as_ref().ok_or_else(|| {
                MpcError::InvalidConfig("No previous committee for cross-epoch complaint".into())
            })
        } else {
            Err(MpcError::InvalidConfig(format!(
                "committee_for_epoch({epoch}): not current ({}) or previous ({})",
                self.mpc_config.epoch, self.previous_epoch,
            )))
        }
    }

    /// The owner of each reduced-domain share index for `epoch`, keyed by
    /// share index and valued by validator address (party ids are
    /// committee-member indices). Signing accepts a partial signature for a
    /// share index only from that index's owner, which is what makes
    /// bad-share attribution authoritative — a peer cannot claim (or
    /// poison) another peer's shares.
    pub fn share_owners_for_epoch(&self, epoch: u64) -> MpcResult<HashMap<ShareIndex, Address>> {
        let (nodes, _, _) = self.config_for_epoch(epoch)?;
        let committee = self.committee_for_epoch(epoch)?;
        let mut owners = HashMap::new();
        for (index, member) in committee.members().iter().enumerate() {
            let share_ids = nodes.share_ids_of(index as PartyId).map_err(|e| {
                MpcError::InvalidConfig(format!(
                    "no share ids for committee member {index} in epoch {epoch}: {e}"
                ))
            })?;
            for share_id in share_ids {
                owners.insert(share_id, member.validator_address());
            }
        }
        Ok(owners)
    }

    fn reject_unowned_rotation_indices(
        &self,
        dealer: Address,
        messages: &RotationMessages,
    ) -> MpcResult<()> {
        let owned: HashSet<_> = self.previous_share_ids_of(&dealer)?.into_iter().collect();
        if let Some(foreign) = messages.keys().copied().find(|i| !owned.contains(i)) {
            return Err(MpcError::InvalidMessage {
                sender: dealer,
                reason: format!("Share index {foreign} does not belong to dealer"),
            });
        }
        Ok(())
    }

    fn previous_share_ids_of(&self, dealer: &Address) -> MpcResult<Vec<ShareIndex>> {
        let previous_committee = self.previous_committee.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("Key rotation requires previous committee".into())
        })?;
        let previous_nodes = self.previous_nodes.as_ref().ok_or_else(|| {
            MpcError::InvalidConfig("Key rotation requires previous nodes".into())
        })?;
        let party_id = Self::member_party_id(previous_committee, dealer, "previous committee")?;
        previous_nodes
            .share_ids_of(party_id)
            .map_err(|_| MpcError::InvalidMessage {
                sender: *dealer,
                reason: "Dealer has no shares in previous committee".into(),
            })
    }

    fn accuser_party_id(&self, epoch: u64, caller: &Address) -> MpcResult<PartyId> {
        self.committee_for_epoch(epoch)?
            .index_of(caller)
            .map(|i| i as PartyId)
            .ok_or_else(|| MpcError::InvalidMessage {
                sender: *caller,
                reason: "complaint accuser is not a member of the epoch committee".into(),
            })
    }

    fn own_party_id(&self, committee: &RuntimeCommittee) -> MpcResult<PartyId> {
        committee
            .index_of(&self.address)
            .map(|i| i as PartyId)
            .ok_or_else(|| MpcError::InvalidConfig("This node is not in the committee".into()))
    }

    fn encryption_key_for_epoch(&self, epoch: u64) -> MpcResult<&EncryptionPrivateKey> {
        if epoch == self.mpc_config.epoch {
            Ok(self.encryption_key()?)
        } else if epoch == self.previous_epoch {
            self.previous_encryption_key.as_ref().ok_or_else(|| {
                MpcError::InvalidConfig(
                    "previous_encryption_key required for previous epoch".into(),
                )
            })
        } else {
            Err(MpcError::InvalidConfig(format!(
                "encryption_key_for_epoch({epoch}): not current ({}) or previous ({})",
                self.mpc_config.epoch, self.previous_epoch,
            )))
        }
    }

    fn get_or_derive_dkg_output(
        &self,
        dealer: &Address,
        message: &avss::Message,
        ciphertexts: &AvssCiphertexts,
        epoch: u64,
        session_id: &SessionId,
    ) -> MpcResult<avss::AvssOutput> {
        if let Some(output) = self.dealer_outputs.get(&DealerOutputsKey::Dkg(*dealer)) {
            return Ok(output.clone());
        }
        // Cross-epoch fallback: re-derive from message
        let (nodes, party_id, params) = self.config_for_epoch(epoch)?;
        let encryption_key = self.encryption_key_for_epoch(epoch)?;
        refuse_wrong_length_own_ciphertext(&nodes, party_id, ciphertexts)?;
        match process_avss_message(
            encryption_key,
            nodes,
            party_id,
            params,
            session_id,
            message,
            None,
        )? {
            avss::ProcessedMessage::Valid(output) => Ok(output),
            avss::ProcessedMessage::Complaint(_) => Err(MpcError::NotFound(
                "Peer is also a victim of this dealer — cannot help with complaint".into(),
            )),
        }
    }

    fn get_or_derive_rotation_output(
        &self,
        dealer: &Address,
        share_index: ShareIndex,
        message: &avss::Message,
        ciphertexts: &AvssCiphertexts,
        epoch: u64,
        session_id: &SessionId,
    ) -> MpcResult<avss::AvssOutput> {
        if epoch == self.mpc_config.epoch
            && let Some(output) = self
                .dealer_outputs
                .get(&DealerOutputsKey::Rotation(*dealer, share_index))
        {
            return Ok(output.clone());
        }
        let (nodes, party_id, params) = self.config_for_epoch(epoch)?;
        let encryption_key = self.encryption_key_for_epoch(epoch)?;
        refuse_wrong_length_own_ciphertext(&nodes, party_id, ciphertexts)?;
        match process_avss_message(
            encryption_key,
            nodes,
            party_id,
            params,
            session_id,
            message,
            None,
        )? {
            avss::ProcessedMessage::Valid(output) => Ok(output),
            avss::ProcessedMessage::Complaint(_) => Err(MpcError::NotFound(
                "Peer is also a victim of this dealer — cannot help with rotation complaint".into(),
            )),
        }
    }

    fn accepted_messages_hash(
        &mut self,
        protocol_type: ProtocolTypeIndicator,
        dealer: &Address,
    ) -> MpcResult<Option<MessagesHash>> {
        let cached = match protocol_type {
            ProtocolTypeIndicator::Dkg => self
                .current_dkg_messages
                .get_entry(dealer)
                .map(|e| e.hash()),
            ProtocolTypeIndicator::KeyRotation => self
                .current_rotation_messages
                .get_entry(dealer)
                .map(|e| e.hash()),
            ProtocolTypeIndicator::NonceGeneration => None,
        };
        if let Some(hash) = cached.or_else(|| {
            self.stored_row_hashes
                .get(&(protocol_type, *dealer))
                .copied()
        }) {
            return Ok(Some(hash));
        }
        let epoch = self.mpc_config.epoch;
        let stored = match protocol_type {
            ProtocolTypeIndicator::Dkg => self
                .public_messages_store
                .get_dealer_message(epoch, dealer)
                .map_err(|e| MpcError::StorageError(e.to_string()))?
                .map(|bytes| stored_rows::dkg_message_hash(&bytes)),
            ProtocolTypeIndicator::KeyRotation => self
                .public_messages_store
                .get_rotation_messages(epoch, dealer)
                .map_err(|e| MpcError::StorageError(e.to_string()))?
                .map(|bytes| stored_rows::rotation_messages_hash(&bytes)),
            ProtocolTypeIndicator::NonceGeneration => None,
        };
        if let Some(hash) = stored {
            self.stored_row_hashes
                .insert((protocol_type, *dealer), hash);
        }
        Ok(stored)
    }

    fn read_dkg_message(&self, epoch: u64, dealer: &Address) -> MpcResult<Option<avss::Message>> {
        self.public_messages_store
            .get_dealer_message(epoch, dealer)
            .map_err(|e| MpcError::StorageError(e.to_string()))?
            .map(|bytes| stored_rows::dkg_message(&self.shape_params(), epoch, dealer, &bytes))
            .transpose()
    }

    fn read_rotation_messages(
        &self,
        epoch: u64,
        dealer: &Address,
    ) -> MpcResult<Option<RotationMessages>> {
        self.public_messages_store
            .get_rotation_messages(epoch, dealer)
            .map_err(|e| MpcError::StorageError(e.to_string()))?
            .map(|bytes| {
                stored_rows::rotation_messages(&self.shape_params(), epoch, dealer, &bytes)
            })
            .transpose()
    }

    fn read_avid_round_state(
        &self,
        batch_index: u32,
        dealer: &Address,
    ) -> MpcResult<Option<AvidRoundState>> {
        let epoch = self.mpc_config.epoch;
        self.public_messages_store
            .get_avid_round_state(epoch, batch_index, dealer)
            .map_err(|e| MpcError::StorageError(e.to_string()))?
            .map(|bytes| stored_rows::avid_round_state(&self.shape_params(), epoch, dealer, &bytes))
            .transpose()
    }

    fn read_held_avid_echoes(
        &self,
        batch_index: u32,
        dealer: &Address,
    ) -> MpcResult<Option<HeldAvidEchoes>> {
        let epoch = self.mpc_config.epoch;
        self.public_messages_store
            .get_avid_held_echoes(epoch, batch_index, dealer)
            .map_err(|e| MpcError::StorageError(e.to_string()))?
            .map(|bytes| stored_rows::held_avid_echoes(&self.shape_params(), epoch, dealer, &bytes))
            .transpose()
    }

    pub(crate) fn required_nonce_weight(&self) -> u32 {
        Self::fail_closed_sub(
            self.mpc_config.nodes.total_weight() as u32,
            self.mpc_config.max_faulty as u32,
        )
    }

    fn nonce_collection_window(&self) -> NonceCollectionWindow {
        NonceCollectionWindow::new(
            self.required_nonce_weight(),
            self.mpc_config.nonce_accumulation_window_ms,
        )
    }

    fn maybe_corrupt_nodes_for_testing(
        &self,
        nodes: &Nodes<EncryptionGroupElement>,
    ) -> Nodes<EncryptionGroupElement> {
        if let Some(target) = self.test_corrupt_shares_for
            && let Some(party_id) = self.committee.index_of(&target)
        {
            let mut node_list: Vec<Node<EncryptionGroupElement>> = nodes.iter().cloned().collect();
            let random_key = PrivateKey::new(&mut rand::thread_rng());
            node_list[party_id].pk = PublicKey::from_private_key(&random_key);
            tracing::info!(
                "Test: corrupted encryption key for party {party_id} ({})",
                target
            );
            return Nodes::new(node_list).unwrap();
        }
        nodes.clone()
    }

    fn current_output(&self) -> Option<&MpcOutput> {
        self.outputs.current()
    }

    fn previous_output(&self) -> Option<&MpcOutput> {
        self.outputs.previous()
    }

    fn set_current_output(&mut self, output: MpcOutput) {
        self.outputs.set_current(self.mpc_config.epoch, output);
    }

    fn set_previous_output(&mut self, output: MpcOutput) {
        self.outputs
            .set_previous(self.published_previous_epoch(), output);
    }

    fn published_previous_epoch(&self) -> Option<u64> {
        (self.previous_committee.is_some() && self.previous_epoch != self.mpc_config.epoch)
            .then_some(self.previous_epoch)
    }

    pub(crate) fn adopt_public_outputs(&mut self, public: &Arc<PublicOutputs>) {
        let previous_epoch = self.published_previous_epoch();
        self.outputs
            .adopt(public, self.mpc_config.epoch, previous_epoch);
    }

    pub(crate) fn adopt_identified_bad_nodes(&mut self, identified: &Arc<IdentifiedBadNodes>) {
        self.identified_bad_nodes = Arc::clone(identified);
    }
}

fn verify_complaint_response_from_signer(
    receiver: &avss::Receiver,
    committee: &RuntimeCommittee,
    message: &avss::Message,
    signer: &Address,
    response: avss::ComplaintResponse,
) -> Option<avss::VerifiedComplaintResponse> {
    let Some(responder_id) = committee.index_of(signer).map(|i| i as PartyId) else {
        tracing::warn!(
            "Complaint responder {:?} not in committee; skipping",
            signer
        );
        return None;
    };
    match receiver.verify_complaint_response(message, responder_id, response) {
        Ok(verified) => Some(verified),
        Err(e) => {
            tracing::warn!(
                "Invalid complaint response from {:?}: {}; skipping",
                signer,
                e
            );
            None
        }
    }
}

struct DealerStopRule {
    threshold: u32,
    grace: Duration,
}

async fn collect_dealer_signatures<P: P2PChannel, M: hashi_types::intent::IntentMessage + Clone>(
    aggregator: &mut BlsSignatureAggregator<'_, M, ReducedWeight<'_>>,
    requests: Vec<(Address, Arc<SendMessagesRequest>)>,
    stop: DealerStopRule,
    p2p_channel: &P,
    protocol: &'static str,
    metrics: &Metrics,
) {
    let mut in_flight: FuturesUnordered<_> = requests
        .into_iter()
        .map(|(addr, request)| async move {
            let result =
                with_timeout_and_retry(|| p2p_channel.send_messages(&addr, &request)).await;
            (addr, result)
        })
        .collect();
    let ceiling = tokio::time::Instant::now() + DEALER_COLLECTION_CEILING;
    let mut grace_deadline = aggregator
        .reduced_weight_reached(stop.threshold)
        .then(|| tokio::time::Instant::now() + stop.grace);
    let stop_reason = loop {
        let deadline = grace_deadline.map_or(ceiling, |grace| grace.min(ceiling));
        let (addr, result) = match tokio::time::timeout_at(deadline, in_flight.next()).await {
            Ok(Some(next)) => next,
            Ok(None) => break "drained",
            Err(_) => {
                break if deadline == ceiling {
                    "ceiling"
                } else {
                    "grace"
                };
            }
        };
        match result {
            Ok(response) => {
                if let Err(e) = aggregator.add_signature_from(addr, response.signature) {
                    tracing::info!("Invalid signature from {:?} ({protocol}): {}", addr, e)
                }
            }
            Err(e) => {
                count_response_too_large(
                    &metrics.refusal_counters(),
                    &addr,
                    "send_messages",
                    protocol,
                    &e,
                );
                tracing::info!("Failed to send message to {:?} ({protocol}): {}", addr, e)
            }
        }
        if grace_deadline.is_none() && aggregator.reduced_weight_reached(stop.threshold) {
            grace_deadline = Some(tokio::time::Instant::now() + stop.grace);
        }
    };
    metrics
        .mpc_dealer_collection_stops_total
        .with_label_values(&[protocol, stop_reason])
        .inc();
    let collected = u32::from(aggregator.reduced_weight());
    if collected >= stop.threshold {
        metrics
            .mpc_dealer_collected_margin_weight
            .with_label_values(&[protocol])
            .observe(f64::from(collected - stop.threshold));
    }
}

fn log_verified_complaint(
    caller: Address,
    request: &ComplainRequest,
    dealer_message: &impl serde::Serialize,
) {
    log_verified_complaint_bcs(caller, request, || {
        bcs::to_bytes(dealer_message).expect(EXPECT_SERIALIZATION_SUCCESS)
    });
}

fn log_verified_messages_complaint(
    caller: Address,
    request: &ComplainRequest,
    variant: u8,
    payload: &[u8],
) {
    log_verified_complaint_bcs(caller, request, || [&[variant][..], payload].concat());
}

fn log_verified_complaint_bcs(
    caller: Address,
    request: &ComplainRequest,
    dealer_message_bcs: impl Fn() -> Vec<u8>,
) {
    tracing::debug!(
        "Verified complaint from {caller:?}: dealer {:?}, epoch {}, protocol {:?}, \
         request (bcs) {}, dealer message (bcs) {}",
        request.dealer,
        request.epoch,
        request.protocol_type,
        hex::encode(bcs::to_bytes(request).expect(EXPECT_SERIALIZATION_SUCCESS)),
        hex::encode(dealer_message_bcs()),
    );
}

struct ComplaintReply {
    signer: Address,
    result: ChannelResult<proto::ComplainResponse>,
    withheld_on_some_try: bool,
}

fn fan_out_complaints<'a, P: P2PChannel + 'a>(
    signers: Vec<(Address, Option<usize>)>,
    p2p_channel: &'a P,
    request: &'a ComplainRequest,
    tries: ComplaintTries,
) -> FuturesUnordered<impl Future<Output = ComplaintReply> + 'a> {
    signers
        .into_iter()
        .map(move |(signer, response_limit)| async move {
            let (result, withheld_on_some_try) = retry_noting_a_withheld_reply(
                || p2p_channel.complain(&signer, request, response_limit),
                tries,
            )
            .await;
            ComplaintReply {
                signer,
                result,
                withheld_on_some_try,
            }
        })
        .collect()
}

async fn retry_noting_a_withheld_reply<T, Fut>(
    mut call: impl FnMut() -> Fut,
    tries: ComplaintTries,
) -> (ChannelResult<T>, bool)
where
    Fut: Future<Output = ChannelResult<T>>,
{
    let withheld = AtomicBool::new(false);
    let result = with_timeout_and_retry_budget(
        || {
            let attempt = call();
            let withheld = &withheld;
            async move {
                attempt.await.inspect_err(|e| {
                    if matches!(e, ChannelError::ComplaintWithheld(_)) {
                        withheld.store(true, Ordering::Relaxed);
                    }
                })
            }
        },
        CALL_TIMEOUT,
        match tries {
            ComplaintTries::WithRetries => MAX_RETRIES,
            ComplaintTries::Once => 0,
        },
    )
    .await;
    (result, withheld.into_inner())
}

fn count_response_too_large(
    refusals: &RefusalCounters,
    peer: &Address,
    handler: &str,
    protocol: &str,
    e: &ChannelError,
) {
    if matches!(e, ChannelError::ResponseTooLarge(_)) {
        refusals.response(peer, handler, protocol, "limit");
    }
}

fn responder_weights(
    shape: &ShapeParams,
    epoch: u64,
    signers: &[Address],
) -> MpcResult<HashMap<Address, u16>> {
    let committee = shape
        .committee_for_epoch(epoch)
        .ok_or_else(|| MpcError::InvalidConfig(format!("no committee known for epoch {epoch}")))?;
    Ok(signers
        .iter()
        .filter_map(|signer| {
            committee
                .party_of(signer)
                .map(|party| (*signer, committee.weight_of(party)))
        })
        .collect())
}

fn avss_complaint_calls(
    signers: &[Address],
    weights: &HashMap<Address, u16>,
) -> Vec<(Address, Option<usize>)> {
    signers
        .iter()
        .map(|signer| {
            let weight = weights.get(signer).copied().unwrap_or(0);
            (
                *signer,
                Some(response_checks::complaint_response_limit(weight)),
            )
        })
        .collect()
}

async fn hedged_retrieve<'a, P: P2PChannel + 'a>(
    mut signers: Vec<Address>,
    p2p_channel: &'a P,
    request: &'a RetrieveMessagesRequest,
    expected_hash: MessagesHash,
    metrics: &Metrics,
) -> Option<PreparedMessages> {
    let protocol = request.protocol_type.label();
    signers.shuffle(&mut rand::thread_rng());
    let mut remaining = signers.into_iter();
    let mut in_flight: FuturesUnordered<_> = FuturesUnordered::new();
    let mut round_size = HEDGED_RETRIEVE_INITIAL_ROUND_SIZE;
    loop {
        for _ in 0..round_size {
            if let Some(signer) = remaining.next() {
                in_flight.push(async move {
                    let result =
                        with_timeout_and_retry(|| p2p_channel.retrieve_messages(&signer, request))
                            .await;
                    (signer, result)
                });
            }
        }
        if in_flight.is_empty() {
            return None;
        }
        let timeout = tokio::time::sleep(HEDGED_RETRIEVE_ROUND_TIMEOUT);
        tokio::pin!(timeout);
        loop {
            tokio::select! {
                biased;
                Some((signer, result)) = in_flight.next() => match result {
                    Ok(response) => {
                        let protocol_type = request.protocol_type;
                        match spawn_blocking(move || {
                            response_checks::certified_retrieval(
                                protocol_type,
                                response,
                                expected_hash,
                            )
                        })
                        .await
                        {
                            Ok(prepared) => return Some(prepared),
                            Err(reason) => {
                                metrics.refusal_counters().response(
                                    &signer,
                                    "retrieve_messages",
                                    protocol,
                                    reason.label(),
                                );
                                tracing::warn!(
                                    "{:?} retrieval response from {signer:?} for dealer {:?} \
                                     refused: {reason}",
                                    request.protocol_type,
                                    request.dealer,
                                )
                            }
                        }
                    }
                    Err(e) => {
                        count_response_too_large(
                            &metrics.refusal_counters(),
                            &signer,
                            "retrieve_messages",
                            protocol,
                            &e,
                        );
                        tracing::info!("Retrieve from signer {:?} failed: {}", signer, e)
                    }
                },
                _ = &mut timeout => break,
            }
            if in_flight.is_empty() {
                break;
            }
        }
        round_size = round_size.saturating_mul(HEDGED_RETRIEVE_ROUND_GROWTH_FACTOR);
    }
}

fn select_rotation_indices(
    owned: &[ShareIndex],
    msgs: &RotationMessages,
    already: &[(Address, ShareIndex)],
) -> Vec<ShareIndex> {
    msgs.keys()
        .copied()
        .filter(|idx| owned.contains(idx) && !already.iter().any(|(_, i)| i == idx))
        .collect()
}

fn required_previous_commitment(
    previous_dkg_output: &MpcOutput,
    dealer: &Address,
    share_index: ShareIndex,
) -> MpcResult<G> {
    previous_dkg_output
        .commitments
        .get(&share_index)
        .copied()
        .ok_or_else(|| {
            MpcError::InvalidConfig(format!(
                "local previous-epoch output has no commitment for share index {share_index} \
                 (owned by dealer {dealer}); cannot verify the dealt share reshares the existing key"
            ))
        })
}

const WRONG_LENGTH_OWN_CIPHERTEXT: &str =
    "Peer is also a victim of this dealer: its ciphertext for this node has the wrong length";
const WRONG_LENGTH_ACCUSER_CIPHERTEXT: &str =
    "the accuser's ciphertext has the wrong length, and its recovery proof is invalid";
const WRONG_LENGTH_OUTPUT_FOR_ANOTHER_DEALING: &str =
    "the accuser's ciphertext has the wrong length, and this node's output is for another dealing";

fn has_honest_ciphertext_length(
    nodes: &Nodes<EncryptionGroupElement>,
    party_id: PartyId,
    ciphertexts: &AvssCiphertexts,
) -> MpcResult<bool> {
    let honest = count_check::avss_complaint_response_size(nodes.weight_of(party_id)?);
    let length = ciphertexts
        .length(party_id)
        .ok_or(FastCryptoError::InvalidInput)?;
    Ok(length == honest)
}

fn refuse_wrong_length_own_ciphertext(
    nodes: &Nodes<EncryptionGroupElement>,
    party_id: PartyId,
    ciphertexts: &AvssCiphertexts,
) -> MpcResult<()> {
    has_honest_ciphertext_length(nodes, party_id, ciphertexts)?
        .then_some(())
        .ok_or_else(|| MpcError::NotFound(WRONG_LENGTH_OWN_CIPHERTEXT.into()))
}

fn wrong_length_accuser_complaint_response(
    nodes: &Nodes<EncryptionGroupElement>,
    accuser_id: PartyId,
    ciphertexts: &AvssCiphertexts,
    session_id: &SessionId,
    complaint: &avss::Complaint,
    output: &avss::AvssOutput,
) -> MpcResult<Option<avss::ComplaintResponse>> {
    (!has_honest_ciphertext_length(nodes, accuser_id, ciphertexts)?)
        .then(|| -> MpcResult<avss::ComplaintResponse> {
            let held =
                bcs::to_bytes(&output.feldman_commitment).expect(EXPECT_SERIALIZATION_SUCCESS);
            (held == ciphertexts.commitment())
                .then_some(())
                .ok_or_else(|| {
                    MpcError::CryptoError(WRONG_LENGTH_OUTPUT_FOR_ANOTHER_DEALING.into())
                })?;
            let shared: SharedComponents<EncryptionGroupElement> =
                bcs::from_bytes(ciphertexts.shared_components())
                    .map_err(|e| MpcError::CryptoError(e.to_string()))?;
            complaint
                .proof
                .check(
                    accuser_id,
                    &nodes.node_id_to_node(accuser_id)?.pk,
                    &Ciphertext(Vec::new()),
                    &shared,
                    &RandomOracle::new(&Hex::encode(session_id.to_vec())),
                    |_: &avss::SharesForNode| Err(FastCryptoError::InvalidInput),
                )
                .map_err(|e| {
                    MpcError::CryptoError(format!("{WRONG_LENGTH_ACCUSER_CIPHERTEXT}: {e}"))
                })?;
            Ok(avss::ComplaintResponse {
                shares: output.my_shares.clone(),
            })
        })
        .transpose()
}

fn process_avss_message(
    encryption_key: &EncryptionPrivateKey,
    nodes: Nodes<EncryptionGroupElement>,
    party_id: u16,
    params: Parameters,
    session_id: &SessionId,
    message: &avss::Message,
    commitment: Option<G>,
) -> MpcResult<avss::ProcessedMessage> {
    let commitment_hex = commitment
        .as_ref()
        .map(|c| hex::encode(c.to_byte_array()))
        .unwrap_or_else(|| "None".to_string());
    let session_id = session_id.to_vec();
    let session_id_hex = hex::encode(&session_id);
    let total_weight = nodes.total_weight();
    let num_nodes = nodes.num_nodes();
    let receiver = avss::Receiver::new(
        nodes,
        party_id,
        params,
        session_id,
        commitment,
        encryption_key.inner().clone(),
    )?;
    match receiver.process_message(message, &mut rand::thread_rng()) {
        Ok(pm) => Ok(pm),
        Err(e) => {
            tracing::error!(
                "process_avss_message failed: err={e}, \
                 total_weight={total_weight}, num_nodes={num_nodes}, \
                 commitment={commitment_hex}, session_id={session_id_hex}"
            );
            Err(MpcError::from(e))
        }
    }
}

fn build_reduced_nodes(
    committee: &RuntimeCommittee,
    test_weight_divisor: u16,
    chain_id: &str,
) -> MpcResult<(Nodes<EncryptionGroupElement>, u16, u16)> {
    let max_faulty_in_basis_points = committee.mpc_max_faulty_in_basis_points();
    let weight_reduction_allowed_delta_in_basis_points =
        committee.mpc_weight_reduction_allowed_delta();
    let nodes_vec: Vec<Node<EncryptionGroupElement>> = committee
        .members()
        .iter()
        .enumerate()
        .map(|(index, member)| Node {
            id: index as u16,
            pk: member.encryption_public_key().to_owned(),
            weight: (member.weight() as u16 / test_weight_divisor).max(1),
        })
        .collect();
    let total_weight: u16 = nodes_vec.iter().map(|n| n.weight).sum();
    let (threshold, max_faulty, weight_reduction_allowed_delta) = {
        let max_faulty =
            (total_weight as u32 * max_faulty_in_basis_points as u32 / MAX_BASIS_POINTS).max(1);
        let threshold = (total_weight as u32).saturating_sub(2 * max_faulty);
        if threshold <= max_faulty {
            return Err(MpcError::InvalidThreshold(format!(
                "threshold {threshold} must exceed max_faulty {max_faulty}: \
                 max_faulty_in_basis_points {max_faulty_in_basis_points} is too large for W={total_weight}"
            )));
        }
        let delta = (total_weight as u32 * weight_reduction_allowed_delta_in_basis_points as u32
            / MAX_BASIS_POINTS)
            .min(total_weight as u32) as u16;
        (threshold as u16, max_faulty as u16, delta)
    };
    let lower_bound = if is_production_sui_chain(chain_id) {
        MIN_TOTAL_WEIGHT_AFTER_REDUCTION
    } else {
        MIN_TOTAL_WEIGHT_AFTER_REDUCTION.min(total_weight)
    };
    tracing::info!(
        committee_epoch = committee.epoch(),
        pre_reduction_total_weight = total_weight,
        threshold,
        max_faulty,
        weight_reduction_allowed_delta,
        lower_bound,
        "build_reduced_nodes: pre-reduction parameters"
    );
    if total_weight < lower_bound {
        return Err(MpcError::InvalidConfig(format!(
            "total weight {total_weight} is below the reduction floor {lower_bound}"
        )));
    }
    let (nodes, reduced_threshold, reduced_max_faulty) = Nodes::knapsack_reduce(
        nodes_vec,
        threshold,
        max_faulty,
        weight_reduction_allowed_delta,
        lower_bound,
    )
    .map_err(|e| MpcError::CryptoError(e.to_string()))?;
    tracing::info!(
        committee_epoch = committee.epoch(),
        reduced_total_weight = nodes.total_weight(),
        reduced_threshold,
        reduced_max_faulty,
        "build_reduced_nodes: post-reduction parameters"
    );
    Ok((nodes, reduced_threshold, reduced_max_faulty))
}

fn hash_public_mpc_output(output: &PublicMpcOutput) -> [u8; 32] {
    let bytes = bcs::to_bytes(output).expect(EXPECT_SERIALIZATION_SUCCESS);
    Blake2b256::digest(&bytes).digest
}

fn contradicts_onchain_key(key: &G, onchain_mpc_key: &[u8]) -> bool {
    !onchain_mpc_key.is_empty()
        && bcs::to_bytes(key).expect(EXPECT_SERIALIZATION_SUCCESS) != onchain_mpc_key
}

async fn publish_dealer_cert(
    tob_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
    cert: CertificateV1,
    protocol: &'static str,
    metrics: &Metrics,
) -> MpcResult<()> {
    let _timer = metrics
        .mpc_cert_publish_duration_seconds
        .with_label_values(&[protocol])
        .start_timer();
    let result = with_timeout_and_retry(|| tob_channel.publish(cert.clone())).await;
    drop(_timer);
    let outcome = match &result {
        Ok(PublishOutcome::Landed) => "ok",
        Ok(PublishOutcome::AlreadyPresent) => "already_present",
        Ok(PublishOutcome::Diverged) => "diverged",
        Err(e) => publish_outcome_label(e),
    };
    metrics
        .mpc_cert_publish_total
        .with_label_values(&[protocol, outcome])
        .inc();
    result
        .map(|_| ())
        .map_err(|e| MpcError::BroadcastError(format!("{}: {}", ERR_PUBLISH_CERT_FAILED, e)))
}

fn publish_outcome_label(e: &ChannelError) -> &'static str {
    match e {
        ChannelError::RequestFailed(_) | ChannelError::ComplaintWithheld(_) => "request_failed",
        ChannelError::ResponseTooLarge(_) => "response_too_large",
        ChannelError::NotReady(_) => "not_ready",
        ChannelError::ClientNotFound(_) => "client_not_found",
        ChannelError::Timeout => "timeout",
        ChannelError::Superseded(_) => "superseded",
        ChannelError::Closed => "closed",
        ChannelError::Exhausted => "exhausted",
        ChannelError::Other(_) => "other",
    }
}

struct AvidPartyPhaseMark {
    mpc_manager: Arc<FairRwLock<MpcManager>>,
    batch_index: u32,
    armed: bool,
}

impl AvidPartyPhaseMark {
    fn new(mpc_manager: &Arc<FairRwLock<MpcManager>>, batch_index: u32) -> Self {
        mpc_manager
            .write()
            .unwrap()
            .begin_avid_party_phase(batch_index);
        Self {
            mpc_manager: Arc::clone(mpc_manager),
            batch_index,
            armed: true,
        }
    }

    fn end(mut self, mgr: &mut MpcManager) {
        mgr.end_avid_party_phase(self.batch_index);
        self.armed = false;
    }
}

impl Drop for AvidPartyPhaseMark {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut mgr) = self.mpc_manager.write()
        {
            mgr.end_avid_party_phase(self.batch_index);
        }
    }
}

fn consume_certified_nonce_outputs<T>(
    outputs_map: &mut BTreeMap<(u32, Address), T>,
    batch_index: u32,
    certified: &HashSet<Address>,
    mut keep: impl FnMut(&T) -> bool,
    mut convert: impl FnMut(&T) -> batch_avss_avid::ReceiverOutput,
) -> (usize, Vec<Address>, Vec<batch_avss_avid::ReceiverOutput>) {
    let pre_filter = outputs_map
        .keys()
        .filter(|(b, _)| *b == batch_index)
        .count();
    let mut dealers = Vec::new();
    let mut outputs = Vec::new();
    outputs_map.retain(|(b, addr), output| {
        if *b != batch_index {
            return true;
        }
        if certified.contains(addr) && keep(output) {
            dealers.push(*addr);
            outputs.push(convert(output));
            true
        } else {
            false
        }
    });
    (pre_filter, dealers, outputs)
}

pub(crate) enum RetrieveOutcome {
    Ready(RetrieveReply),
    NeedsStore,
    NeedsAvidStore(AvidPending),
}

impl RetrieveOutcome {
    pub(crate) fn reads_store(&self) -> bool {
        match self {
            Self::Ready(_) => false,
            Self::NeedsStore => true,
            Self::NeedsAvidStore(pending) => pending.reads_store(),
        }
    }
}

pub(crate) enum RetrieveReply {
    Dkg(Bytes),
    Rotation(Bytes),
    Avid(AvidRetrieval),
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum PreparedMessages {
    Dkg(Arc<Cached<avss::Message>>),
    Rotation(Arc<Cached<RotationMessages>>),
    NonceGenerationAvid(AvidNonceMessage),
    AvidNonceRetrieval,
}

impl PreparedMessages {
    pub(crate) fn new(decoded: Messages) -> Self {
        match decoded {
            Messages::Dkg(message) => Self::Dkg(Cached::new(message)),
            Messages::Rotation(messages) => Self::Rotation(Cached::new(messages)),
            Messages::NonceGenerationAvid(message) => Self::NonceGenerationAvid(message),
            Messages::AvidNonceRetrieval(_) => Self::AvidNonceRetrieval,
        }
    }
}

pub(crate) enum Lookup<T> {
    Pending,
    Resolved(T),
}

pub(crate) struct AvidPending {
    epoch: u64,
    batch_index: u32,
    dealer: Address,
    requester: Address,
    round_state: Lookup<Arc<AvidRoundState>>,
    held: Lookup<Arc<HeldAvidEchoes>>,
}

impl AvidPending {
    fn reads_store(&self) -> bool {
        matches!(self.round_state, Lookup::Pending) || matches!(self.held, Lookup::Pending)
    }
}

pub(crate) fn finish_avid_retrieval(
    store: &dyn PublicMessagesStore,
    pending: AvidPending,
    shape: &ShapeParams,
) -> MpcResult<AvidRetrieval> {
    let held = match pending.held {
        Lookup::Resolved(resolved) => Some(resolved),
        Lookup::Pending => store
            .get_avid_held_echoes(pending.epoch, pending.batch_index, &pending.dealer)
            .map_err(|e| MpcError::StorageError(e.to_string()))?
            .map(|bytes| {
                stored_rows::held_avid_echoes(shape, pending.epoch, &pending.dealer, &bytes)
            })
            .transpose()?
            .map(Arc::new),
    };
    let round_state = match pending.round_state {
        Lookup::Resolved(resolved) => Some(resolved),
        Lookup::Pending => store
            .get_avid_round_state(pending.epoch, pending.batch_index, &pending.dealer)
            .map_err(|e| MpcError::StorageError(e.to_string()))?
            .map(|bytes| {
                stored_rows::avid_round_state(shape, pending.epoch, &pending.dealer, &bytes)
            })
            .transpose()?
            .map(Arc::new),
    };
    let retrieval = AvidRetrieval {
        requester: pending.requester,
        round_state,
        held,
    };
    let (common, vote, echo) = (
        retrieval.common().is_some(),
        retrieval.vote().is_some(),
        retrieval.echo().is_some(),
    );
    if !common && !vote && !echo {
        return Err(MpcError::NotFound(format!(
            "no AVID round state for dealer {:?}",
            pending.dealer
        )));
    }
    tracing::info!(
        "AVID echo pull served: requester {:?}, dealer {:?}, batch_index={}, \
         common={common}, vote={vote}, echo={echo}",
        pending.requester,
        pending.dealer,
        pending.batch_index,
    );
    Ok(retrieval)
}

pub(crate) struct AvidRetrieval {
    requester: Address,
    round_state: Option<Arc<AvidRoundState>>,
    held: Option<Arc<HeldAvidEchoes>>,
}

impl AvidRetrieval {
    pub(crate) fn common(&self) -> Option<&batch_avss_avid::AvssCommonMessage> {
        self.round_state.as_deref().map(|state| &state.common)
    }

    pub(crate) fn vote(&self) -> Option<&batch_avss_avid::AvidVote> {
        self.held.as_deref().map(|(vote, _, _)| vote)
    }

    pub(crate) fn echo(&self) -> Option<&batch_avss_avid::Echo> {
        self.held.as_deref()?.1.iter().find_map(|(addr, msg)| {
            (*addr == self.requester).then(|| match msg {
                Messages::NonceGenerationAvid(AvidNonceMessage {
                    kind: AvidNonceMessageKind::Echo { echo, .. },
                    ..
                }) => echo,
                _ => unreachable!("held echoes are echo messages"),
            })
        })
    }
}

pub(crate) fn retrieve_from_store(
    store: &dyn PublicMessagesStore,
    request: &RetrieveMessagesRequest,
) -> MpcResult<RetrieveReply> {
    let (epoch, dealer) = (request.epoch, &request.dealer);
    let reply = match request.protocol_type {
        ProtocolTypeIndicator::Dkg => store
            .get_dealer_message(epoch, dealer)
            .map_err(|e| MpcError::StorageError(e.to_string()))?
            .map(|bytes| RetrieveReply::Dkg(Bytes::from(bytes))),
        ProtocolTypeIndicator::KeyRotation => store
            .get_rotation_messages(epoch, dealer)
            .map_err(|e| MpcError::StorageError(e.to_string()))?
            .map(|bytes| RetrieveReply::Rotation(Bytes::from(bytes))),
        ProtocolTypeIndicator::NonceGeneration => None,
    };
    reply.ok_or_else(|| MpcError::NotFound(format!("Messages for dealer {:?}", request.dealer)))
}

fn warn_if_refused(e: MpcError) -> MpcError {
    if let MpcError::StoredRowRefused { dealer, reason } = &e {
        tracing::warn!(
            "Stored message for dealer {dealer:?} refused ({reason}); not usable for \
             reconstruction"
        );
    }
    e
}

pub(crate) async fn spawn_blocking<F, T>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let work = crate::grpc::guard_blocking_mpc_work();
    match tokio::task::spawn_blocking(move || {
        let _work = work;
        f()
    })
    .await
    {
        Ok(v) => v,
        Err(e) if e.is_cancelled() => std::future::pending().await,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

#[cfg(test)]
#[path = "mpc_except_signing_tests.rs"]
mod tests;
