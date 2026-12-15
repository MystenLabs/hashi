// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::communication::ChannelResult;
use crate::config::AllowedDealer;
use crate::config::ComplaintResponsePolicy;
use crate::metrics::Metrics;

async fn run_nonce_generation_for_test(
    mpc_manager: &Arc<FairRwLock<MpcManager>>,
    batch_index: u32,
    p2p_channel: &impl P2PChannel,
    tob_channel: &mut impl OrderedBroadcastChannel<CertificateV1>,
    metrics: &Metrics,
) -> MpcResult<Vec<batch_avss_avid::ReceiverOutput>> {
    MpcManager::run_nonce_dealer_phase(mpc_manager, batch_index, p2p_channel, tob_channel, metrics)
        .await;
    let admitted = admitted_from_tob(tob_channel, mpc_manager, batch_index, None).await;
    MpcManager::run_avid_nonce_party_phase(
        mpc_manager,
        batch_index,
        p2p_channel,
        &admitted,
        None,
        metrics,
    )
    .await
    .map(|outcome| outcome.outputs)
}

fn test_metrics() -> Metrics {
    Metrics::new(&prometheus::Registry::new())
}
use crate::mpc::types::AvidRoundState;
use crate::mpc::types::AvidVoteMessagesHash;
use crate::mpc::types::AvssVoteMessagesHash;
use crate::mpc::types::GetPartialSignaturesRequest;
use crate::mpc::types::GetPartialSignaturesResponse;
use crate::mpc::types::HeldAvidEchoes;
use crate::mpc::types::ProtocolType;
use crate::mpc::types::RotationMessages;
use crate::mpc::types::UnclassifiedNonceCert;
use crate::mpc::types::VerifiedCertificateV1;
use crate::onchain::types::MemberInfo;
use fastcrypto::encoding::Encoding;
use fastcrypto::encoding::Hex;
use fastcrypto::groups::Scalar;
use fastcrypto_threshold::ecies_v1::MultiRecipientEncryption;
use fastcrypto_threshold::nizk::DdhTupleNizk;
use fastcrypto_threshold::polynomial::Poly;
use fastcrypto_threshold::random_oracle::RandomOracle;
use fastcrypto_threshold::threshold_schnorr::Parameters;
use fastcrypto_threshold::threshold_schnorr::avss;
use hashi_types::committee::Committee;
use hashi_types::committee::CommitteeMember;
use hashi_types::committee::EncryptionPrivateKey;
use hashi_types::committee::MemberSignature;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

const TEST_MAX_FAULTY_IN_BASIS_POINTS: u16 = 3333;
/// Use 0 for weight_reduction_allowed_delta in tests to disable weight reduction.
const TEST_WEIGHT_REDUCTION_ALLOWED_DELTA: u16 = 0;
/// Use 1 for test_weight_divisor in unit tests (they already use small weights).
const TEST_WEIGHT_DIVISOR: u16 = 1;
const TEST_CHAIN_ID: &str = "testchain";
const TEST_HASHI_ID: Address = Address::new([0xAA; 32]);
const TEST_BATCH_SIZE_PER_WEIGHT: u16 = 50;

fn unwrap_reconstruction_success(outcome: ReconstructionOutcome) -> MpcOutput {
    match outcome {
        ReconstructionOutcome::Success(output) => output,
        ReconstructionOutcome::NeedsDkgComplaintRecovery { dealer_address, .. } => {
            panic!("Expected Success, got NeedsDkgComplaintRecovery for dealer {dealer_address}")
        }
        ReconstructionOutcome::NeedsRotationComplaintRecovery {
            dealer_address,
            share_index,
            ..
        } => {
            panic!(
                "Expected Success, got NeedsRotationComplaintRecovery for dealer {dealer_address} share {share_index}"
            )
        }
    }
}

fn receive_dealer_messages(
    manager: &mut MpcManager,
    messages: &Messages,
    dealer: Address,
) -> MpcResult<MemberSignature> {
    let Messages::Dkg(msg) = messages else {
        panic!("receive_dealer_messages called with rotation messages");
    };
    manager.persist_and_cache_dkg_message(manager.mpc_config.epoch, dealer, msg)?;
    let sig = manager.try_sign_dkg_message(dealer, messages)?;
    Ok(MemberSignature::new(
        manager.mpc_config.epoch,
        manager.address,
        sig,
    ))
}

impl<T> VerifiedNonceCerts<T> {
    fn unclassified(certs: Vec<(Address, T)>) -> Self {
        Self {
            certs,
            kinds: HashMap::new(),
        }
    }
}

impl MpcManager {
    fn decoded_public_output(
        &self,
        request: &GetPublicMpcOutputRequest,
    ) -> MpcResult<GetPublicMpcOutputResponse> {
        self.handle_get_public_mpc_output_request(request)
            .map(|response| GetPublicMpcOutputResponse::try_from(&*response).unwrap())
    }

    fn avid_certified_nonce_dealers_from_certs(
        &self,
        certs: &VerifiedNonceCerts<CertificateV1>,
        cutoff_ms: Option<u64>,
    ) -> (HashSet<Address>, u32) {
        let (admitted, window) = self.certified_nonce_dealers_in_window(
            certs,
            NonceCollectionWindow::with_cutoff(self.required_nonce_weight(), cutoff_ms),
            self.avid_admission(),
        );
        (
            admitted.into_iter().map(|a| a.dealer).collect(),
            window.weight(),
        )
    }

    fn handle_send_messages_request(
        &mut self,
        sender: Address,
        request: &SendMessagesRequest,
    ) -> MpcResult<SendMessagesResponse> {
        self.handle_prepared_messages(sender, PreparedMessages::new(request.messages.clone()))
    }

    fn handle_retrieve_messages_request(
        &self,
        requester: Address,
        request: &RetrieveMessagesRequest,
    ) -> MpcResult<RetrieveMessagesResponse> {
        RetrieveMessagesResponse::try_from(&self.retrieve_messages_proto(requester, request)?)
            .map_err(|e| MpcError::ProtocolFailed(e.to_string()))
    }

    fn retrieve_messages_proto(
        &self,
        requester: Address,
        request: &RetrieveMessagesRequest,
    ) -> MpcResult<proto::RetrieveMessagesResponse> {
        let shape = self.shape_params();
        let reply =
            match self.begin_retrieve(requester, request)? {
                RetrieveOutcome::Ready(reply) => reply,
                RetrieveOutcome::NeedsStore => {
                    retrieve_from_store(&*self.public_messages_store, request)?
                }
                RetrieveOutcome::NeedsAvidStore(pending) => RetrieveReply::Avid(
                    finish_avid_retrieval(&*self.public_messages_store, pending, &shape)?,
                ),
            };
        reply.to_proto(&shape, request)
    }
}

struct TestSetup {
    pub committee_set: CommitteeSet,
    pub encryption_keys: Vec<EncryptionPrivateKey>,
    pub signing_keys: Vec<Bls12381PrivateKey>,
}

impl TestSetup {
    fn new(num_validators: usize) -> Self {
        let mut rng = rand::thread_rng();

        let encryption_keys: Vec<_> = (0..num_validators)
            .map(|_| EncryptionPrivateKey::new(&mut rng))
            .collect();

        let signing_keys: Vec<_> = (0..num_validators)
            .map(|_| Bls12381PrivateKey::generate(&mut rng))
            .collect();

        let epoch = 100u64;

        // Build MemberInfo for each validator
        let member_infos: BTreeMap<Address, MemberInfo> = (0..num_validators)
            .map(|i| {
                let addr = Address::new([i as u8; 32]);
                let next_epoch_encryption_public_key = Some(encryption_keys[i].public_key());
                let member_info = MemberInfo {
                    validator_address: addr,
                    operator_address: addr,
                    next_epoch_public_key: signing_keys[i].public_key(),
                    endpoint_url: None,
                    tls_public_key: None,
                    next_epoch_encryption_public_key,
                    ignored: false,
                    resigned: false,
                };
                (addr, member_info)
            })
            .collect();

        // Build Committee
        let members: Vec<_> = (0..num_validators)
            .map(|i| {
                let addr = Address::new([i as u8; 32]);
                CommitteeMember::new(
                    addr,
                    signing_keys[i].public_key(),
                    encryption_keys[i].public_key(),
                    1,
                )
            })
            .collect();
        let committee = Committee::new(
            members.clone(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        );
        // Also create a previous committee for key rotation tests
        let previous_committee = Committee::new(
            members,
            epoch - 1,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        );

        let mut committees = BTreeMap::new();
        committees.insert(epoch - 1, previous_committee);
        committees.insert(epoch, committee);

        let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
        committee_set
            .set_epoch(epoch)
            .set_members(member_infos)
            .set_committees(committees);

        Self {
            committee_set,
            encryption_keys,
            signing_keys,
        }
    }

    fn with_weights(weights: &[u16]) -> Self {
        let mut rng = rand::thread_rng();
        let num_validators = weights.len();

        let encryption_keys: Vec<_> = (0..num_validators)
            .map(|_| EncryptionPrivateKey::new(&mut rng))
            .collect();

        let signing_keys: Vec<_> = (0..num_validators)
            .map(|_| Bls12381PrivateKey::generate(&mut rng))
            .collect();

        let epoch = 100u64;

        // Build MemberInfo for each validator
        let member_infos: BTreeMap<Address, MemberInfo> = (0..num_validators)
            .map(|i| {
                let addr = Address::new([i as u8; 32]);
                let next_epoch_encryption_public_key = Some(encryption_keys[i].public_key());
                let member_info = MemberInfo {
                    validator_address: addr,
                    operator_address: addr,
                    next_epoch_public_key: signing_keys[i].public_key(),
                    endpoint_url: None,
                    tls_public_key: None,
                    next_epoch_encryption_public_key,
                    ignored: false,
                    resigned: false,
                };
                (addr, member_info)
            })
            .collect();

        // Build Committee with custom weights
        let members: Vec<_> = (0..num_validators)
            .map(|i| {
                let addr = Address::new([i as u8; 32]);
                let encryption_public_key = encryption_keys[i].public_key();
                CommitteeMember::new(
                    addr,
                    signing_keys[i].public_key(),
                    encryption_public_key,
                    weights[i].into(),
                )
            })
            .collect();
        let committee = Committee::new(
            members.clone(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        );
        // Also create a previous committee for key rotation tests
        let previous_committee = Committee::new(
            members,
            epoch - 1,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        );

        let mut committees = BTreeMap::new();
        committees.insert(epoch - 1, previous_committee);
        committees.insert(epoch, committee);

        let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
        committee_set
            .set_epoch(epoch)
            .set_members(member_infos)
            .set_committees(committees);

        Self {
            committee_set,
            encryption_keys,
            signing_keys,
        }
    }

    fn create_manager(&self, validator_index: usize) -> MpcManager {
        self.create_manager_with_store(
            validator_index,
            Arc::new(InMemoryPublicMessagesStore::new()),
        )
    }

    fn create_manager_with_store(
        &self,
        validator_index: usize,
        store: Arc<dyn PublicMessagesStore>,
    ) -> MpcManager {
        self.create_manager_with_store_and_metrics(validator_index, store, &test_metrics())
    }

    fn create_manager_with_store_and_metrics(
        &self,
        validator_index: usize,
        store: Arc<dyn PublicMessagesStore>,
        metrics: &Metrics,
    ) -> MpcManager {
        let address = Address::new([validator_index as u8; 32]);
        MpcManager::new(
            address,
            &self.committee_set,
            self.committee_set.epoch(),
            ProtocolType::Dkg,
            Some(self.encryption_keys[validator_index].clone()),
            None,
            Some(self.signing_keys[validator_index].duplicate()),
            store,
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None, // test_corrupt_shares_for
            ComplaintResponsePolicy::AllowAll,
            metrics,
        )
        .unwrap()
    }

    fn address(&self, validator_index: usize) -> Address {
        Address::new([validator_index as u8; 32])
    }

    fn session_id(&self) -> SessionId {
        SessionId::new(
            TEST_CHAIN_ID,
            self.committee_set.epoch(),
            &ProtocolType::Dkg,
        )
    }

    fn committee(&self) -> &RuntimeCommittee {
        self.committee_set.current_committee().unwrap()
    }

    fn num_validators(&self) -> usize {
        self.encryption_keys.len()
    }

    fn create_dealer_with_message(
        &self,
        validator_index: usize,
        rng: &mut impl fastcrypto::traits::AllowedRng,
    ) -> MpcManager {
        let mut manager = self.create_manager(validator_index);
        let dealer_message = manager.create_dealer_message(rng);
        let address = self.address(validator_index);
        let messages = Messages::Dkg(dealer_message);
        receive_dealer_messages(&mut manager, &messages, address).unwrap();
        manager
    }

    fn epoch(&self) -> u64 {
        self.committee_set.epoch()
    }

    fn dkg_config(&self) -> MpcConfig {
        self.create_manager(0).mpc_config.clone()
    }
}

fn create_test_certificate(
    committee: &RuntimeCommittee,
    dealer_messages: &Messages,
    dealer_address: Address,
    signatures: Vec<MemberSignature>,
) -> MpcResult<DealerCertificate> {
    let messages_hash = dealer_messages.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address,
        messages_hash,
    };
    let mut aggregator = committee.signature_aggregator(TEST_HASHI_ID, dkg_message);
    for signature in signatures {
        aggregator
            .add_signature(signature)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
    }
    aggregator
        .finish()
        .map_err(|e| MpcError::CryptoError(e.to_string()))
}

/// Peer signatures over `dealer`'s rotation messages, from whichever of
/// `signer_indices` are present in `managers`. Rotation certs need `t + f`
/// reduced weight to pass the reader-side check, which a dealer plus one peer
/// generally cannot reach.
fn rotation_peer_signatures(
    setup: &TestSetup,
    managers: &mut HashMap<Address, MpcManager>,
    dealer: Address,
    messages: &Messages,
    epoch: u64,
    signer_indices: &[usize],
) -> Vec<MemberSignature> {
    let mut signatures = Vec::new();
    for &index in signer_indices {
        let signer_addr = setup.address(index);
        if signer_addr == dealer {
            continue;
        }
        let Some(signer) = managers.get_mut(&signer_addr) else {
            continue;
        };
        let signer_prev = signer.previous_output().cloned().unwrap();
        // Empty rotation messages are deliberately left unregistered: some
        // tests assert on the filter that excludes such dealers.
        if let Messages::Rotation(msgs) = messages
            && !msgs.is_empty()
        {
            signer
                .current_rotation_messages
                .insert(dealer, msgs.clone());
        }
        let signature = signer
            .try_sign_rotation_messages(&signer_prev, dealer, messages)
            .unwrap();
        signatures.push(MemberSignature::new(epoch, signer_addr, signature));
    }
    signatures
}

fn create_rotation_test_certificate(
    committee: &RuntimeCommittee,
    rotation_messages: &Messages,
    dealer_address: Address,
    signatures: Vec<MemberSignature>,
) -> MpcResult<DealerCertificate> {
    let messages_hash = rotation_messages.compute_hash();
    let rotation_message = DealerMessagesHash {
        dealer_address,
        messages_hash,
    };
    let mut aggregator = committee.signature_aggregator(TEST_HASHI_ID, rotation_message);
    for signature in signatures {
        aggregator
            .add_signature(signature)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
    }
    aggregator
        .finish()
        .map_err(|e| MpcError::CryptoError(e.to_string()))
}

struct MockP2PChannel {
    managers: Arc<std::sync::Mutex<HashMap<Address, MpcManager>>>,
    current_sender: Address,
    retrieve_calls: Arc<AtomicUsize>,
    withheld_replies: AtomicUsize,
    reply_after_a_withheld_one: Option<proto::ComplainResponse>,
}

impl MockP2PChannel {
    fn new(managers: HashMap<Address, MpcManager>, current_sender: Address) -> Self {
        Self {
            managers: Arc::new(std::sync::Mutex::new(managers)),
            current_sender,
            retrieve_calls: Arc::new(AtomicUsize::new(0)),
            withheld_replies: AtomicUsize::new(0),
            reply_after_a_withheld_one: None,
        }
    }

    fn retrieve_calls(&self) -> usize {
        self.retrieve_calls.load(Ordering::Relaxed)
    }

    fn withheld_replies(&self) -> usize {
        self.withheld_replies.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl P2PChannel for MockP2PChannel {
    async fn send_messages(
        &self,
        recipient: &Address,
        request: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        let mut managers = self.managers.lock().unwrap();
        let manager = managers.get_mut(recipient).ok_or_else(|| {
            ChannelError::RequestFailed(format!("Recipient {:?} not found", recipient))
        })?;
        let response = manager
            .handle_send_messages_request(self.current_sender, request)
            .map_err(|e| ChannelError::RequestFailed(format!("Handler failed: {}", e)))?;
        Ok(response)
    }

    async fn retrieve_messages(
        &self,
        party: &Address,
        request: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        self.retrieve_calls.fetch_add(1, Ordering::Relaxed);
        let managers = self.managers.lock().unwrap();
        let manager = managers
            .get(party)
            .ok_or_else(|| ChannelError::RequestFailed(format!("Party {:?} not found", party)))?;
        let response = manager
            .retrieve_messages_proto(self.current_sender, request)
            .map_err(|e| ChannelError::RequestFailed(format!("Handler failed: {}", e)))?;
        Ok(response)
    }

    async fn complain(
        &self,
        party: &Address,
        request: &ComplainRequest,
        response_limit: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        if let Some(reply) = &self.reply_after_a_withheld_one
            && self.withheld_replies() > 0
        {
            return Ok(reply.clone());
        }
        let mut managers = self.managers.lock().unwrap();
        let manager = managers
            .get_mut(party)
            .ok_or_else(|| ChannelError::RequestFailed(format!("Party {:?} not found", party)))?;
        let response = manager
            .handle_complain_request(self.current_sender, request)
            .map_err(crate::mpc::rpc::complain_error_as_the_caller_sees_it)
            .inspect_err(|e| {
                if matches!(e, ChannelError::ComplaintWithheld(_)) {
                    self.withheld_replies.fetch_add(1, Ordering::Relaxed);
                }
            })?;
        let response = proto::ComplainResponse::from(&response);
        if let Some(limit) = response_limit
            && prost::Message::encoded_len(&response) > limit
        {
            return Err(ChannelError::RequestFailed(format!(
                "response of {} bytes exceeds the {limit}-byte limit",
                prost::Message::encoded_len(&response)
            )));
        }
        Ok(response)
    }

    async fn get_public_mpc_output(
        &self,
        party: &Address,
        request: &GetPublicMpcOutputRequest,
        response_limit: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        let managers = self.managers.lock().unwrap();
        let manager = managers
            .get(party)
            .ok_or_else(|| ChannelError::RequestFailed(format!("Party {:?} not found", party)))?;
        let response = manager
            .handle_get_public_mpc_output_request(request)
            .map_err(|e| ChannelError::RequestFailed(format!("Handler failed: {}", e)))?;
        let response = Arc::unwrap_or_clone(response);
        if prost::Message::encoded_len(&response) > response_limit {
            return Err(ChannelError::ResponseTooLarge(format!(
                "response of {} bytes exceeds the {response_limit}-byte limit",
                prost::Message::encoded_len(&response)
            )));
        }
        Ok(response)
    }

    async fn get_partial_signatures(
        &self,
        _party: &Address,
        _request: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        unimplemented!("MockP2PChannel does not implement get_partial_signatures")
    }
}

struct MockOrderedBroadcastChannel {
    certificates: std::sync::Mutex<std::collections::VecDeque<CertificateV1>>,
    published: std::sync::Mutex<Vec<CertificateV1>>,
    /// Override for certified_dealers().
    /// If set, returns these dealer/certificate pairs instead of extracting
    /// them from `certificates`.
    override_certified_dealers: Option<Vec<(Address, CertificateV1)>>,
    /// If set, publish() will fail with this error message.
    fail_on_publish: Option<String>,
    publish_outcome: PublishOutcome,
    receive_calls: usize,
}

impl MockOrderedBroadcastChannel {
    fn new(certificates: Vec<CertificateV1>) -> Self {
        Self {
            certificates: std::sync::Mutex::new(certificates.into()),
            published: std::sync::Mutex::new(Vec::new()),
            override_certified_dealers: None,
            fail_on_publish: None,
            publish_outcome: PublishOutcome::Landed,
            receive_calls: 0,
        }
    }

    fn with_publish_outcome(mut self, outcome: PublishOutcome) -> Self {
        self.publish_outcome = outcome;
        self
    }

    fn with_override_certified_dealers(mut self, dealers: Vec<(Address, CertificateV1)>) -> Self {
        self.override_certified_dealers = Some(dealers);
        self
    }

    fn with_fail_on_publish(mut self, error_message: &str) -> Self {
        self.fail_on_publish = Some(error_message.to_string());
        self
    }

    fn published_count(&self) -> usize {
        self.published.lock().unwrap().len()
    }

    fn pending_messages(&self) -> Option<usize> {
        Some(self.certificates.lock().unwrap().len())
    }
}

#[async_trait::async_trait]
impl OrderedBroadcastChannel<CertificateV1> for MockOrderedBroadcastChannel {
    async fn publish(&self, message: CertificateV1) -> ChannelResult<PublishOutcome> {
        if let Some(ref error_msg) = self.fail_on_publish {
            return Err(ChannelError::RequestFailed(error_msg.clone()));
        }
        if self.publish_outcome == PublishOutcome::Landed {
            self.published.lock().unwrap().push(message.clone());
            self.certificates.lock().unwrap().push_back(message);
        }
        Ok(self.publish_outcome)
    }

    async fn receive(&mut self) -> ChannelResult<CertificateV1> {
        self.receive_calls += 1;
        self.certificates
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| ChannelError::RequestFailed("No more certificates".to_string()))
    }

    async fn certified_dealers(&mut self) -> Vec<(Address, CertificateV1)> {
        if let Some(ref dealers) = self.override_certified_dealers {
            return dealers.clone();
        }
        self.certificates
            .lock()
            .unwrap()
            .iter()
            .map(|c| (c.dealer_address(), c.clone()))
            .collect()
    }
}

fn create_manager_with_valid_keys(
    validator_index: usize,
    num_validators: usize,
) -> (MpcManager, TestSetup) {
    let setup = TestSetup::new(num_validators);
    let manager = setup.create_manager(validator_index);
    (manager, setup)
}

struct FailingP2PChannel {
    error_message: String,
    retrieved_from: std::sync::Arc<std::sync::Mutex<Vec<Address>>>,
}

#[async_trait::async_trait]
impl P2PChannel for FailingP2PChannel {
    async fn send_messages(
        &self,
        _recipient: &Address,
        _request: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        Err(ChannelError::RequestFailed(self.error_message.clone()))
    }

    async fn retrieve_messages(
        &self,
        party: &Address,
        _request: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        self.retrieved_from.lock().unwrap().push(*party);
        Err(ChannelError::RequestFailed(self.error_message.clone()))
    }

    async fn complain(
        &self,
        _party: &Address,
        _request: &ComplainRequest,
        _response_limit: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        Err(ChannelError::RequestFailed(self.error_message.clone()))
    }

    async fn get_public_mpc_output(
        &self,
        _party: &Address,
        _request: &GetPublicMpcOutputRequest,
        _response_limit: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        Err(ChannelError::RequestFailed(self.error_message.clone()))
    }

    async fn get_partial_signatures(
        &self,
        _party: &Address,
        _request: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        unimplemented!("FailingP2PChannel does not implement get_partial_signatures")
    }
}

struct SucceedingP2PChannel {
    managers: Arc<std::sync::Mutex<HashMap<Address, MpcManager>>>,
    current_sender: Address,
}

impl SucceedingP2PChannel {
    fn new(managers: HashMap<Address, MpcManager>, current_sender: Address) -> Self {
        Self {
            managers: Arc::new(std::sync::Mutex::new(managers)),
            current_sender,
        }
    }
}

#[async_trait::async_trait]
impl P2PChannel for SucceedingP2PChannel {
    async fn send_messages(
        &self,
        recipient: &Address,
        request: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        let mut managers = self.managers.lock().unwrap();
        let manager = managers.get_mut(recipient).ok_or_else(|| {
            ChannelError::RequestFailed(format!("Recipient {:?} not found", recipient))
        })?;
        let response = manager
            .handle_send_messages_request(self.current_sender, request)
            .map_err(|e| ChannelError::RequestFailed(format!("Handler failed: {}", e)))?;
        Ok(response)
    }

    async fn retrieve_messages(
        &self,
        _party: &Address,
        _request: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        unimplemented!("SucceedingP2PChannel does not implement retrieve_messages")
    }

    async fn complain(
        &self,
        _party: &Address,
        _request: &ComplainRequest,
        _response_limit: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        unimplemented!("SucceedingP2PChannel does not implement complain")
    }

    async fn get_public_mpc_output(
        &self,
        _party: &Address,
        _request: &GetPublicMpcOutputRequest,
        _response_limit: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        unimplemented!("SucceedingP2PChannel does not implement get_public_mpc_output")
    }

    async fn get_partial_signatures(
        &self,
        _party: &Address,
        _request: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        unimplemented!("SucceedingP2PChannel does not implement get_partial_signatures")
    }
}

struct FlakyP2PChannel<P> {
    inner: P,
    hangs: HashMap<Address, usize>,
    attempts: std::sync::Mutex<HashMap<Address, usize>>,
}

impl<P> FlakyP2PChannel<P> {
    const HANG: Duration = Duration::from_secs(86_400);

    fn new(inner: P, hangs: HashMap<Address, usize>) -> Self {
        Self {
            inner,
            hangs,
            attempts: std::sync::Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait::async_trait]
impl<P: P2PChannel> P2PChannel for FlakyP2PChannel<P> {
    async fn send_messages(
        &self,
        recipient: &Address,
        request: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        let attempt = {
            let mut attempts = self.attempts.lock().unwrap();
            let seen = attempts.entry(*recipient).or_insert(0);
            *seen += 1;
            *seen
        };
        if attempt <= self.hangs.get(recipient).copied().unwrap_or(0) {
            tokio::time::sleep(Self::HANG).await;
        }
        self.inner.send_messages(recipient, request).await
    }

    async fn retrieve_messages(
        &self,
        party: &Address,
        request: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        self.inner.retrieve_messages(party, request).await
    }

    async fn complain(
        &self,
        party: &Address,
        request: &ComplainRequest,
        response_limit: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        self.inner.complain(party, request, response_limit).await
    }

    async fn get_public_mpc_output(
        &self,
        party: &Address,
        request: &GetPublicMpcOutputRequest,
        response_limit: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        self.inner
            .get_public_mpc_output(party, request, response_limit)
            .await
    }

    async fn get_partial_signatures(
        &self,
        party: &Address,
        request: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        self.inner.get_partial_signatures(party, request).await
    }
}

struct PartiallyFailingP2PChannel {
    managers: std::sync::Arc<std::sync::Mutex<HashMap<Address, MpcManager>>>,
    current_sender: Address,
    /// Recipients that always fail (even on retry)
    failed_recipients: std::sync::Arc<std::sync::Mutex<HashSet<Address>>>,
    max_failures: usize,
}

impl PartiallyFailingP2PChannel {
    fn new(
        managers: HashMap<Address, MpcManager>,
        current_sender: Address,
        max_failures: usize,
    ) -> Self {
        Self {
            managers: std::sync::Arc::new(std::sync::Mutex::new(managers)),
            current_sender,
            failed_recipients: std::sync::Arc::new(std::sync::Mutex::new(HashSet::new())),
            max_failures,
        }
    }
}

#[async_trait::async_trait]
impl P2PChannel for PartiallyFailingP2PChannel {
    async fn send_messages(
        &self,
        recipient: &Address,
        request: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        let mut failed = self.failed_recipients.lock().unwrap();
        // If this recipient already failed, keep failing (even on retry)
        if failed.contains(recipient) {
            return Err(ChannelError::RequestFailed("network error".to_string()));
        }
        // If we haven't reached max failures, mark this recipient as failed
        if failed.len() < self.max_failures {
            failed.insert(*recipient);
            return Err(ChannelError::RequestFailed("network error".to_string()));
        }
        drop(failed); // Release the lock before calling manager
        let mut managers = self.managers.lock().unwrap();
        let manager = managers.get_mut(recipient).ok_or_else(|| {
            ChannelError::RequestFailed(format!("Recipient {:?} not found", recipient))
        })?;
        let response = manager
            .handle_send_messages_request(self.current_sender, request)
            .map_err(|e| ChannelError::RequestFailed(format!("Handler failed: {}", e)))?;
        Ok(response)
    }

    async fn retrieve_messages(
        &self,
        _party: &Address,
        _request: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        unimplemented!("PartiallyFailingP2PChannel does not implement retrieve_messages")
    }

    async fn complain(
        &self,
        _party: &Address,
        _request: &ComplainRequest,
        _response_limit: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        unimplemented!("PartiallyFailingP2PChannel does not implement complain")
    }

    async fn get_public_mpc_output(
        &self,
        _party: &Address,
        _request: &GetPublicMpcOutputRequest,
        _response_limit: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        unimplemented!("PartiallyFailingP2PChannel does not implement get_public_mpc_output")
    }

    async fn get_partial_signatures(
        &self,
        _party: &Address,
        _request: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        unimplemented!("PartiallyFailingP2PChannel does not implement get_partial_signatures")
    }
}

/// P2P channel that returns pre-collected complaint responses.
/// Useful for testing scenarios where responses are prepared ahead of time.
struct PreCollectedP2PChannel {
    responses: std::sync::Mutex<HashMap<Address, ComplaintResponse>>,
}

impl PreCollectedP2PChannel {
    fn new(responses: HashMap<Address, ComplaintResponse>) -> Self {
        Self {
            responses: std::sync::Mutex::new(responses),
        }
    }
}

#[async_trait::async_trait]
impl P2PChannel for PreCollectedP2PChannel {
    async fn send_messages(
        &self,
        _: &Address,
        _: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        unimplemented!("PreCollectedP2PChannel does not implement send_messages")
    }

    async fn retrieve_messages(
        &self,
        _: &Address,
        _: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        unimplemented!("PreCollectedP2PChannel does not implement retrieve_messages")
    }

    async fn complain(
        &self,
        party: &Address,
        _request: &ComplainRequest,
        _response_limit: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        self.responses
            .lock()
            .unwrap()
            .get(party)
            .map(proto::ComplainResponse::from)
            .ok_or_else(|| ChannelError::RequestFailed("No response".into()))
    }

    async fn get_public_mpc_output(
        &self,
        _party: &Address,
        _request: &GetPublicMpcOutputRequest,
        _response_limit: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        unimplemented!("PreCollectedP2PChannel does not implement get_public_mpc_output")
    }

    async fn get_partial_signatures(
        &self,
        _party: &Address,
        _request: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        unimplemented!("PreCollectedP2PChannel does not implement get_partial_signatures")
    }
}

struct FailingOrderedBroadcastChannel {
    error_message: String,
    fail_on_publish: bool,
    fail_on_receive: bool,
}

#[async_trait::async_trait]
impl OrderedBroadcastChannel<CertificateV1> for FailingOrderedBroadcastChannel {
    async fn publish(&self, _message: CertificateV1) -> ChannelResult<PublishOutcome> {
        if self.fail_on_publish {
            Err(ChannelError::RequestFailed(self.error_message.clone()))
        } else {
            Ok(PublishOutcome::Landed)
        }
    }

    async fn receive(&mut self) -> ChannelResult<CertificateV1> {
        if self.fail_on_receive {
            Err(ChannelError::RequestFailed(self.error_message.clone()))
        } else {
            unreachable!()
        }
    }

    async fn certified_dealers(&mut self) -> Vec<(Address, CertificateV1)> {
        vec![]
    }
}

#[test]
fn test_mpc_manager_new_from_committee_set() {
    let setup = TestSetup::new(5);

    let encryption_key = setup.encryption_keys[0].clone();
    let signing_key = setup.signing_keys[0].duplicate();
    let address = setup.address(0);

    let manager = MpcManager::new(
        address,
        &setup.committee_set,
        setup.epoch(),
        ProtocolType::Dkg,
        Some(encryption_key),
        None,
        Some(signing_key),
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None, // test_corrupt_shares_for
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect("Should create manager from CommitteeSet");

    // Verify party_id is assigned based on canonical ordering
    assert_eq!(manager.party_id().unwrap(), 0);
    assert_eq!(manager.address, address);

    // Verify DkgConfig was built correctly
    assert_eq!(manager.mpc_config.epoch, setup.epoch());
    assert_eq!(manager.mpc_config.nodes.num_nodes(), 5);
    assert_eq!(manager.committee.members().len(), 5);
}

#[test]
fn test_mpc_manager_new_succeeds_for_non_member_without_identity() {
    let setup = TestSetup::new(5);
    let non_member = Address::new([99u8; 32]);

    let manager = MpcManager::new(
        non_member,
        &setup.committee_set,
        setup.epoch(),
        ProtocolType::Dkg,
        None,
        None,
        None,
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect("non-member must construct rather than panic");

    assert!(manager.party_id().is_err());
    assert_eq!(manager.address, non_member);
    assert_eq!(manager.committee.members().len(), 5);
}

#[test]
fn test_this_node_deals_nothing_only_for_a_non_member() {
    let setup = TestSetup::new(5);

    let member = MpcManager::new(
        setup.address(0),
        &setup.committee_set,
        setup.epoch(),
        ProtocolType::Dkg,
        Some(setup.encryption_keys[0].clone()),
        None,
        Some(setup.signing_keys[0].duplicate()),
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect("member must construct");
    assert!(!member.this_node_deals_nothing());

    let observer = MpcManager::new(
        Address::new([99u8; 32]),
        &setup.committee_set,
        setup.epoch(),
        ProtocolType::Dkg,
        None,
        None,
        None,
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect("non-member must construct");
    assert!(observer.this_node_deals_nothing());
    assert!(!MpcManager::dealer_deals_nothing(
        &observer.committee,
        &observer.mpc_config.nodes,
        &Address::new([99u8; 32]),
    ));
}

#[test]
fn test_send_messages_entry_point_rejects_only_a_non_member() {
    let setup = TestSetup::new(5);
    let cross_kind_request = SendMessagesRequest {
        messages: Messages::Rotation(BTreeMap::new()),
    };
    let dkg_request = SendMessagesRequest {
        messages: Messages::Dkg(
            setup
                .create_manager(1)
                .create_dealer_message(&mut rand::thread_rng()),
        ),
    };
    let guard_fired = |r: &MpcResult<SendMessagesResponse>| matches!(r, Err(MpcError::InvalidMessage { reason, .. }) if reason.contains("no receiver role"));

    let mut observer = MpcManager::new(
        Address::new([99u8; 32]),
        &setup.committee_set,
        setup.epoch(),
        ProtocolType::Dkg,
        None,
        None,
        None,
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect("non-member must construct");
    assert!(guard_fired(&observer.handle_send_messages_request(
        setup.address(0),
        &cross_kind_request
    )));

    let mut member = MpcManager::new(
        setup.address(0),
        &setup.committee_set,
        setup.epoch(),
        ProtocolType::Dkg,
        Some(setup.encryption_keys[0].clone()),
        None,
        Some(setup.signing_keys[0].duplicate()),
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect("member must construct");
    let member_result = member.handle_send_messages_request(setup.address(1), &dkg_request);
    assert!(member_result.is_ok(), "{member_result:?}");
}

#[test]
fn test_role_predicates_separate_a_departing_node_from_a_never_member() {
    let mut setup = TestSetup::new(5);
    let target_epoch = setup.committee_set.epoch();
    let previous_epoch = target_epoch - 1;
    let all_members = setup
        .committee_set
        .current_committee()
        .unwrap()
        .members()
        .to_vec();
    let mut remaining = all_members.clone();
    remaining.pop();

    let mut committees = BTreeMap::new();
    committees.insert(
        previous_epoch,
        Committee::new(
            all_members,
            previous_epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        ),
    );
    committees.insert(
        target_epoch,
        Committee::new(
            remaining,
            target_epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        ),
    );
    setup.committee_set.set_committees(committees);

    let build = |address: Address, previous_encryption_key| {
        MpcManager::new(
            address,
            &setup.committee_set,
            target_epoch,
            ProtocolType::KeyRotation,
            None,
            previous_encryption_key,
            None,
            Arc::new(InMemoryPublicMessagesStore::new()),
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None,
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .expect("a non-member must construct")
    };

    let departing = build(setup.address(4), Some(setup.encryption_keys[4].clone()));
    assert!(!departing.is_committee_member());
    assert!(departing.is_previous_committee_member());

    let never_member = build(Address::new([99u8; 32]), None);
    assert!(!never_member.is_committee_member());
    assert!(!never_member.is_previous_committee_member());
}

#[test]
fn test_mpc_manager_new_fails_if_no_committee_for_epoch() {
    let mut rng = rand::thread_rng();

    let encryption_keys: Vec<_> = (0..5)
        .map(|_| EncryptionPrivateKey::new(&mut rng))
        .collect();
    let signing_keys: Vec<_> = (0..5)
        .map(|_| Bls12381PrivateKey::generate(&mut rng))
        .collect();

    let epoch = 100u64;

    let members: BTreeMap<Address, MemberInfo> = (0..5)
        .map(|i| {
            let addr = Address::new([i as u8; 32]);
            let member_info = MemberInfo {
                validator_address: addr,
                operator_address: addr,
                next_epoch_public_key: signing_keys[i].public_key(),
                endpoint_url: None,
                tls_public_key: None,
                next_epoch_encryption_public_key: Some(encryption_keys[i].public_key()),
                ignored: false,
                resigned: false,
            };
            (addr, member_info)
        })
        .collect();

    // Empty committees map - no committee for the epoch
    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    committee_set
        .set_epoch(epoch)
        .set_members(members)
        .set_committees(BTreeMap::new()); // Empty!

    let result = MpcManager::new(
        Address::new([0; 32]),
        &committee_set,
        epoch,
        ProtocolType::Dkg,
        Some(encryption_keys[0].clone()),
        None,
        Some(signing_keys[0].duplicate()),
        Arc::new(InMemoryPublicMessagesStore::new()),
        "test",
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None, // test_corrupt_shares_for
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    );

    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("Should fail with no committee for epoch"),
    };
    assert!(
        err.to_string().contains("no committee for epoch"),
        "Error should mention missing committee"
    );
}

#[test]
fn test_mpc_manager_new_fails_on_encryption_key_mismatch() {
    let setup = TestSetup::new(5);
    let mut rng = rand::thread_rng();
    let wrong_encryption_key = EncryptionPrivateKey::new(&mut rng);

    let result = MpcManager::new(
        setup.address(0),
        &setup.committee_set,
        setup.epoch(),
        ProtocolType::Dkg,
        Some(wrong_encryption_key),
        None,
        Some(setup.signing_keys[0].duplicate()),
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    );

    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("Should fail on encryption key mismatch"),
    };
    assert!(
        matches!(&err, MpcError::InvalidConfig(msg) if msg.contains("encryption key mismatch")),
        "Expected MpcError::InvalidConfig with mismatch message, got: {err}"
    );
}

#[test]
fn test_mpc_manager_new_finds_input_committee_across_gap() {
    let mut rng = rand::thread_rng();
    let num_validators = 4usize;
    let encryption_keys: Vec<_> = (0..num_validators)
        .map(|_| EncryptionPrivateKey::new(&mut rng))
        .collect();
    let signing_keys: Vec<_> = (0..num_validators)
        .map(|_| Bls12381PrivateKey::generate(&mut rng))
        .collect();

    let member_infos: BTreeMap<Address, MemberInfo> = (0..num_validators)
        .map(|i| {
            let addr = Address::new([i as u8; 32]);
            let info = MemberInfo {
                validator_address: addr,
                operator_address: addr,
                next_epoch_public_key: signing_keys[i].public_key(),
                endpoint_url: None,
                tls_public_key: None,
                next_epoch_encryption_public_key: Some(encryption_keys[i].public_key()),
                ignored: false,
                resigned: false,
            };
            (addr, info)
        })
        .collect();

    let members: Vec<_> = (0..num_validators)
        .map(|i| {
            CommitteeMember::new(
                Address::new([i as u8; 32]),
                signing_keys[i].public_key(),
                encryption_keys[i].public_key(),
                1,
            )
        })
        .collect();

    let make_committee = |epoch: u64| {
        Committee::new(
            members.clone(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        )
    };
    let mut committees = BTreeMap::new();
    committees.insert(9u64, make_committee(9));
    committees.insert(32u64, make_committee(32));
    committees.insert(33u64, make_committee(33));

    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    committee_set
        .set_epoch(32)
        .set_pending_epoch_change(Some(33))
        .set_members(member_infos)
        .set_committees(committees);

    let manager = MpcManager::new(
        Address::new([0u8; 32]),
        &committee_set,
        33,
        ProtocolType::KeyRotation,
        Some(encryption_keys[0].clone()),
        Some(encryption_keys[0].clone()),
        Some(signing_keys[0].duplicate()),
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect("MpcManager::new should succeed across a committee gap");

    assert!(
        manager.previous_reconfig_input_threshold.is_some(),
        "previous_reconfig_input_threshold must resolve to the most recent \
         committee below previous_epoch (committee[9]), not require an entry \
         at previous_epoch - 1 (= committee[31], which does not exist)"
    );
}

#[test]
fn test_epoch_lookups_reject_neither_current_nor_previous() {
    let mut rng = rand::thread_rng();
    let num_validators = 4usize;
    let encryption_keys: Vec<_> = (0..num_validators)
        .map(|_| EncryptionPrivateKey::new(&mut rng))
        .collect();
    let signing_keys: Vec<_> = (0..num_validators)
        .map(|_| Bls12381PrivateKey::generate(&mut rng))
        .collect();

    let member_infos: BTreeMap<Address, MemberInfo> = (0..num_validators)
        .map(|i| {
            let addr = Address::new([i as u8; 32]);
            let info = MemberInfo {
                validator_address: addr,
                operator_address: addr,
                next_epoch_public_key: signing_keys[i].public_key(),
                endpoint_url: None,
                tls_public_key: None,
                next_epoch_encryption_public_key: Some(encryption_keys[i].public_key()),
                ignored: false,
                resigned: false,
            };
            (addr, info)
        })
        .collect();

    let members: Vec<_> = (0..num_validators)
        .map(|i| {
            CommitteeMember::new(
                Address::new([i as u8; 32]),
                signing_keys[i].public_key(),
                encryption_keys[i].public_key(),
                1,
            )
        })
        .collect();

    let make_committee = |epoch: u64| {
        Committee::new(
            members.clone(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        )
    };
    let mut committees = BTreeMap::new();
    committees.insert(9u64, make_committee(9));
    committees.insert(20u64, make_committee(20));
    committees.insert(33u64, make_committee(33));

    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    committee_set
        .set_epoch(20)
        .set_pending_epoch_change(Some(33))
        .set_members(member_infos)
        .set_committees(committees);

    let manager = MpcManager::new(
        Address::new([0u8; 32]),
        &committee_set,
        33,
        ProtocolType::KeyRotation,
        Some(encryption_keys[0].clone()),
        Some(encryption_keys[0].clone()),
        Some(signing_keys[0].duplicate()),
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect("MpcManager::new should succeed across a committee gap");

    assert_eq!(manager.mpc_config.epoch, 33);
    assert_eq!(manager.previous_epoch, 20);

    assert!(manager.committee_for_epoch(33).is_ok());
    assert!(manager.committee_for_epoch(20).is_ok());
    assert!(manager.config_for_epoch(33).is_ok());
    assert!(manager.config_for_epoch(20).is_ok());

    for probe in [9u64, 32] {
        let committee_err = manager
            .committee_for_epoch(probe)
            .expect_err("must reject an epoch that is neither current nor previous")
            .to_string();
        assert!(
            committee_err.contains("not current (33) or previous (20)"),
            "committee_for_epoch({probe}) must name current then previous, got: {committee_err}"
        );
        let config_err = manager
            .config_for_epoch(probe)
            .expect_err("must reject an epoch that is neither current nor previous")
            .to_string();
        assert!(
            config_err.contains("not current (33) or previous (20)"),
            "config_for_epoch({probe}) must name current then previous, got: {config_err}"
        );
    }
}

#[test]
fn test_mpc_manager_new_uses_explicit_epoch_not_committee_set_recompute() {
    let mut rng = rand::thread_rng();
    let num_validators = 4usize;
    let encryption_keys: Vec<_> = (0..num_validators)
        .map(|_| EncryptionPrivateKey::new(&mut rng))
        .collect();
    let signing_keys: Vec<_> = (0..num_validators)
        .map(|_| Bls12381PrivateKey::generate(&mut rng))
        .collect();

    let member_infos: BTreeMap<Address, MemberInfo> = (0..num_validators)
        .map(|i| {
            let addr = Address::new([i as u8; 32]);
            let info = MemberInfo {
                validator_address: addr,
                operator_address: addr,
                next_epoch_public_key: signing_keys[i].public_key(),
                endpoint_url: None,
                tls_public_key: None,
                next_epoch_encryption_public_key: Some(encryption_keys[i].public_key()),
                ignored: false,
                resigned: false,
            };
            (addr, info)
        })
        .collect();

    let members: Vec<_> = (0..num_validators)
        .map(|i| {
            CommitteeMember::new(
                Address::new([i as u8; 32]),
                signing_keys[i].public_key(),
                encryption_keys[i].public_key(),
                1,
            )
        })
        .collect();

    let make_committee = |epoch: u64| {
        Committee::new(
            members.clone(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        )
    };
    let mut committees = BTreeMap::new();
    committees.insert(5u64, make_committee(5));
    committees.insert(10u64, make_committee(10));

    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    committee_set
        .set_epoch(5)
        .set_pending_epoch_change(Some(10))
        .set_members(member_infos)
        .set_committees(committees);

    let manager = MpcManager::new(
        Address::new([0u8; 32]),
        &committee_set,
        5, // <-- explicit caller epoch; old recompute would have used 10
        ProtocolType::KeyRotation,
        Some(encryption_keys[0].clone()),
        Some(encryption_keys[0].clone()),
        Some(signing_keys[0].duplicate()),
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .expect(
        "MpcManager::new must respect caller's epoch even when committee_set has a pending change",
    );

    assert_eq!(
        manager.mpc_config.epoch, 5,
        "mpc_config.epoch must reflect the caller-supplied epoch, not the recompute"
    );
    assert_eq!(
        manager.committee.epoch(),
        5,
        "stored committee must be the caller's epoch, not the pending epoch"
    );
}

#[test]
fn test_mpc_manager_new_with_weighted_committee() {
    let setup = TestSetup::with_weights(&[1, 2, 3, 4, 5]); // total = 15

    let manager = setup.create_manager(0);

    // With total_weight=15:
    // max_faulty = floor(15*3333/10000) = floor(4.9995) = 4
    // threshold  = 15 - 2*4 = 7
    assert_eq!(manager.mpc_config.threshold, 7);
    assert_eq!(manager.mpc_config.max_faulty, 4);
}

#[test]
fn test_mpc_manager_new_party_id_follows_canonical_order() {
    let setup = TestSetup::new(5);

    // Create managers for all validators and verify their party_ids
    for i in 0..5 {
        let manager = setup.create_manager(i);

        assert_eq!(
            manager.party_id().unwrap(),
            i as u16,
            "Party ID should match canonical order index for validator {}",
            i
        );

        // Verify the address maps to this party_id via committee
        let expected_party_id = manager.committee.index_of(&setup.address(i));
        assert_eq!(
            expected_party_id,
            Some(i),
            "committee.index_of should map correctly for validator {}",
            i
        );
    }
}

fn encoded<T: serde::Serialize>(value: &T) -> Vec<u8> {
    bcs::to_bytes(value).unwrap()
}

struct InMemoryPublicMessagesStore {
    stored: std::sync::Mutex<HashMap<Address, avss::Message>>,
    rotation_stored: std::sync::Mutex<HashMap<Address, RotationMessages>>,
    avid_round_stored: std::sync::Mutex<HashMap<(u32, Address), AvidRoundState>>,
    avid_held_echoes_stored: std::sync::Mutex<HashMap<(u32, Address), HeldAvidEchoes>>,
    avid_dealer_builder_stored: std::sync::Mutex<HashMap<u32, batch_avss_avid::AvssMessageBuilder>>,
    avid_round_state_reads: AtomicUsize,
    avid_held_echoes_writes: AtomicUsize,
    fail_avid_round_state_reads: bool,
    fail_avid_held_echoes_reads: bool,
    fail_avid_round_state_writes: bool,
}

impl InMemoryPublicMessagesStore {
    fn new() -> Self {
        Self {
            stored: std::sync::Mutex::new(HashMap::new()),
            rotation_stored: std::sync::Mutex::new(HashMap::new()),
            avid_round_stored: std::sync::Mutex::new(HashMap::new()),
            avid_held_echoes_stored: std::sync::Mutex::new(HashMap::new()),
            avid_dealer_builder_stored: std::sync::Mutex::new(HashMap::new()),
            avid_round_state_reads: AtomicUsize::new(0),
            avid_held_echoes_writes: AtomicUsize::new(0),
            fail_avid_round_state_reads: false,
            fail_avid_held_echoes_reads: false,
            fail_avid_round_state_writes: false,
        }
    }
}

impl PublicMessagesStore for InMemoryPublicMessagesStore {
    fn store_dealer_message(
        &self,
        _epoch: u64,
        dealer: &Address,
        message: &avss::Message,
    ) -> anyhow::Result<()> {
        self.stored.lock().unwrap().insert(*dealer, message.clone());
        Ok(())
    }

    fn get_dealer_message(&self, _epoch: u64, dealer: &Address) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.stored.lock().unwrap().get(dealer).map(encoded))
    }

    fn list_all_dealer_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(self
            .stored
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, encoded(v)))
            .collect())
    }

    fn store_rotation_messages(
        &self,
        _epoch: u64,
        dealer: &Address,
        messages: &RotationMessages,
    ) -> anyhow::Result<()> {
        self.rotation_stored
            .lock()
            .unwrap()
            .insert(*dealer, messages.clone());
        Ok(())
    }

    fn get_rotation_messages(
        &self,
        _epoch: u64,
        dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self
            .rotation_stored
            .lock()
            .unwrap()
            .get(dealer)
            .map(encoded))
    }

    fn list_all_rotation_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(self
            .rotation_stored
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, encoded(v)))
            .collect())
    }

    fn store_avid_round_state(
        &self,
        _epoch: u64,
        batch_index: u32,
        dealer: &Address,
        state: &AvidRoundState,
    ) -> anyhow::Result<()> {
        if self.fail_avid_round_state_writes {
            return Err(anyhow::anyhow!("avid round state write failure"));
        }
        self.avid_round_stored
            .lock()
            .unwrap()
            .insert((batch_index, *dealer), state.clone());
        Ok(())
    }

    fn get_avid_round_state(
        &self,
        _epoch: u64,
        batch_index: u32,
        dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.avid_round_state_reads.fetch_add(1, Ordering::Relaxed);
        if self.fail_avid_round_state_reads {
            return Err(anyhow::anyhow!("avid round state read failure"));
        }
        Ok(self
            .avid_round_stored
            .lock()
            .unwrap()
            .get(&(batch_index, *dealer))
            .map(encoded))
    }

    fn list_avid_round_states(&self, batch_index: u32) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(self
            .avid_round_stored
            .lock()
            .unwrap()
            .iter()
            .filter(|((bi, _), _)| *bi == batch_index)
            .map(|((_, addr), state)| (*addr, encoded(state)))
            .collect())
    }

    fn store_avid_held_echoes(
        &self,
        _epoch: u64,
        batch_index: u32,
        dealer: &Address,
        held: &HeldAvidEchoes,
    ) -> anyhow::Result<()> {
        self.avid_held_echoes_writes.fetch_add(1, Ordering::Relaxed);
        self.avid_held_echoes_stored
            .lock()
            .unwrap()
            .insert((batch_index, *dealer), held.clone());
        Ok(())
    }

    fn get_avid_held_echoes(
        &self,
        _epoch: u64,
        batch_index: u32,
        dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        if self.fail_avid_held_echoes_reads {
            return Err(anyhow::anyhow!("avid held echoes read failure"));
        }
        Ok(self
            .avid_held_echoes_stored
            .lock()
            .unwrap()
            .get(&(batch_index, *dealer))
            .map(encoded))
    }

    fn store_avid_dealer_builder(
        &self,
        _epoch: u64,
        batch_index: u32,
        builder: &batch_avss_avid::AvssMessageBuilder,
    ) -> anyhow::Result<()> {
        self.avid_dealer_builder_stored
            .lock()
            .unwrap()
            .insert(batch_index, builder.clone());
        Ok(())
    }

    fn get_avid_dealer_builder(
        &self,
        _epoch: u64,
        batch_index: u32,
    ) -> anyhow::Result<Option<batch_avss_avid::AvssMessageBuilder>> {
        Ok(self
            .avid_dealer_builder_stored
            .lock()
            .unwrap()
            .get(&batch_index)
            .cloned())
    }
}

struct FailingPublicMessagesStore;

impl PublicMessagesStore for FailingPublicMessagesStore {
    fn store_dealer_message(
        &self,
        _epoch: u64,
        _dealer: &Address,
        _message: &avss::Message,
    ) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("Storage failure"))
    }

    fn get_dealer_message(
        &self,
        _epoch: u64,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Err(anyhow::anyhow!("Storage failure"))
    }

    fn list_all_dealer_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(vec![])
    }

    fn store_rotation_messages(
        &self,
        _epoch: u64,
        _dealer: &Address,
        _messages: &RotationMessages,
    ) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("Storage failure"))
    }

    fn get_rotation_messages(
        &self,
        _epoch: u64,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Err(anyhow::anyhow!("Storage failure"))
    }

    fn list_all_rotation_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(vec![])
    }

    fn store_avid_round_state(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
        _state: &AvidRoundState,
    ) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("Storage failure"))
    }

    fn get_avid_round_state(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn list_avid_round_states(&self, _batch_index: u32) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(vec![])
    }

    fn store_avid_held_echoes(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
        _held: &HeldAvidEchoes,
    ) -> anyhow::Result<()> {
        anyhow::bail!("store failure")
    }

    fn get_avid_held_echoes(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        anyhow::bail!("store failure")
    }

    fn store_avid_dealer_builder(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _builder: &batch_avss_avid::AvssMessageBuilder,
    ) -> anyhow::Result<()> {
        anyhow::bail!("store failure")
    }

    fn get_avid_dealer_builder(
        &self,
        _epoch: u64,
        _batch_index: u32,
    ) -> anyhow::Result<Option<batch_avss_avid::AvssMessageBuilder>> {
        anyhow::bail!("store failure")
    }
}

#[test]
fn test_dealer_receiver_flow() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer (party 0)
    let dealer_manager = setup.create_manager(0);
    let message = dealer_manager.create_dealer_message(&mut rng);
    let dealer_address = dealer_manager.address;
    // Wrap with dealer's share index (party 0 = share index 1)
    let messages = Messages::Dkg(message);

    // Create receiver (party 1) with custom storage
    let storage = InMemoryPublicMessagesStore::new();
    let mut receiver_manager = setup.create_manager_with_store(1, Arc::new(storage));

    // Receiver processes the dealer's message
    let signature =
        receive_dealer_messages(&mut receiver_manager, &messages, dealer_address).unwrap();

    // Verify signature format
    assert_eq!(signature.address(), &receiver_manager.address);

    // Verify receiver output was stored (keyed by dealer address for DKG)
    assert!(
        receiver_manager
            .dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer_address))
    );

    // Verify dealer message was stored in memory for signature recovery
    assert!(
        receiver_manager
            .current_dkg_messages
            .contains_key(&dealer_address)
    );

    // Verify dealer message was persisted to storage
    let stored = receiver_manager
        .public_messages_store
        .list_all_dealer_messages()
        .unwrap();
    assert!(
        stored.iter().any(|(d, _)| d == &dealer_address),
        "Dealer message should be persisted to storage"
    );
}

#[test]
fn test_receive_dealer_message_storage_failure() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(4); // Need at least 4 validators for threshold

    // Create dealer (party 0)
    let dealer_manager = setup.create_manager(0);
    let message = dealer_manager.create_dealer_message(&mut rng);
    let dealer_address = dealer_manager.address;
    let messages = Messages::Dkg(message);

    // Create receiver with failing storage
    let mut receiver_manager =
        setup.create_manager_with_store(1, Arc::new(FailingPublicMessagesStore));

    // Receiver processes the dealer's message - should fail due to storage error
    let result = receive_dealer_messages(&mut receiver_manager, &messages, dealer_address);

    // Verify operation fails with storage error
    assert!(result.is_err(), "Should fail when storage fails");
    assert!(receiver_manager.current_dkg_messages.is_empty());
    match result {
        Err(MpcError::StorageError(msg)) => {
            assert!(
                msg.contains("Storage failure"),
                "Error should mention storage failure"
            );
        }
        _ => panic!("Expected StorageError, got {:?}", result),
    }
}

#[test]
fn test_complete_dkg_success() {
    let mut rng = rand::thread_rng();

    // Use different weights: [3, 2, 4, 1, 2] (total = 12)
    // f = floor(12 * 3333 / 10000) = 3, threshold = 12 - 2*3 = 6
    let weights = [3, 2, 4, 1, 2];
    let setup = TestSetup::with_weights(&weights);

    // Using validators 0, 1, 4 as dealers
    let dealer_indices = [0usize, 1, 4];
    let dealer_managers: Vec<_> = dealer_indices
        .iter()
        .map(|&i| setup.create_manager(i))
        .collect();

    // Create receiver (party 2 with weight=4 - will receive 4 shares!)
    let mut receiver_manager = setup.create_manager(2);

    // Each dealer creates a message and wraps it
    let dealer_messages: Vec<Messages> = dealer_managers
        .iter()
        .map(|dm| {
            let message = dm.create_dealer_message(&mut rng);
            Messages::Dkg(message)
        })
        .collect();

    // Receiver processes all dealer messages and creates certificates
    let certified_dealers = dealer_messages
        .iter()
        .enumerate()
        .map(|(i, messages)| {
            let dealer_address = dealer_managers[i].address;
            // Receiver processes the messages
            let _sig = receive_dealer_messages(&mut receiver_manager, messages, dealer_address);
            dealer_address
        })
        .collect::<Vec<_>>();

    let dkg_output = receiver_manager
        .complete_dkg(certified_dealers.into_iter())
        .unwrap();

    // Verify output structure
    // Receiver has weight=4, so should receive 4 shares
    assert_eq!(dkg_output.key_shares.shares.len(), 4);
    assert!(!dkg_output.commitments.is_empty());
}

#[test]
fn test_complete_dkg_missing_dealer_output() {
    let setup = TestSetup::new(5);

    // Create a receiver manager (will not receive dealer messages)
    let receiver_manager = setup.create_manager(0);

    // Create dealers
    let dealer_addr0 = setup.address(1);
    let dealer_addr1 = setup.address(2);

    let certified_dealers = vec![dealer_addr0, dealer_addr1];

    let result = receiver_manager.complete_dkg(certified_dealers.into_iter());
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("No dealer output found for dealer")
    );
}

#[tokio::test]
async fn test_run_dkg() {
    let mut rng = rand::thread_rng();
    let weights: [u16; 5] = [1, 1, 1, 2, 2];
    let num_validators = weights.len();
    let setup = TestSetup::with_weights(&weights);

    // Create all managers
    let mut managers: Vec<_> = (0..num_validators)
        .map(|i| setup.create_manager(i))
        .collect();

    // Phase 1: Pre-create all dealer messages and wrap them
    let dealer_messages: Vec<Messages> = managers
        .iter()
        .map(|mgr| {
            let message = mgr.create_dealer_message(&mut rng);
            Messages::Dkg(message)
        })
        .collect();

    // Phase 2: Pre-compute all signatures and certificates
    let mut certificates = Vec::new();
    for (dealer_idx, messages) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_idx);

        // Collect signatures from all validators
        let mut signatures = Vec::new();
        for manager in managers.iter_mut() {
            let sig = receive_dealer_messages(manager, messages, dealer_addr).unwrap();
            signatures.push(sig);
        }

        // Create certificate using helper
        let cert =
            create_test_certificate(setup.committee(), messages, dealer_addr, signatures).unwrap();
        certificates.push(CertificateV1::Dkg(cert));
    }

    // Phase 3: Test run_as_dealer() and run_as_party() for validator 0 with mocked channels
    // Remove validator 0 from managers (it will call run_dkg)
    let mut test_manager = managers.remove(0);
    let threshold = test_manager.mpc_config.threshold;

    // Create mock P2P channel with remaining managers (validators 1-4)
    let other_managers: HashMap<_, _> = managers
        .into_iter()
        .enumerate()
        .map(|(idx, mgr)| (setup.address(idx + 1), mgr))
        .collect();
    let mock_p2p = MockP2PChannel::new(other_managers, setup.address(0));

    // Pre-populate validator 0's manager with dealer outputs from all validators (including itself)
    for (j, messages) in dealer_messages.iter().enumerate() {
        receive_dealer_messages(&mut test_manager, messages, setup.address(j)).unwrap();
    }

    // Create mock ordered broadcast channel with certificates from dealers 1-4
    // (exclude dealer 0 since run_as_dealer() will create its own certificate)
    let other_certificates: Vec<_> = certificates.iter().skip(1).cloned().collect();
    let other_certificates_len = other_certificates.len();
    let mut mock_tob = MockOrderedBroadcastChannel::new(other_certificates);

    let test_manager = Arc::new(FairRwLock::new(test_manager));

    // Call run_as_dealer() and run_as_party() for validator 0
    MpcManager::run_dkg_as_dealer(&test_manager, &mock_p2p, &mut mock_tob, &test_metrics())
        .await
        .unwrap();
    let output =
        MpcManager::run_dkg_as_party(&test_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await
            .unwrap();

    // Verify validator 0 received the correct number of key shares based on its weight
    assert_eq!(
        output.key_shares.shares.len(),
        weights[0] as usize,
        "Validator 0 should receive shares equal to its weight"
    );

    // Verify the output has commitments (one per weight unit across all validators)
    let total_weight: u16 = weights.iter().sum();
    assert_eq!(
        output.commitments.len(),
        total_weight as usize,
        "Should have commitments equal to total weight"
    );

    // Verify the party phase consumed exactly threshold-many certs from TOB.
    // run_dkg_as_dealer first publishes test_manager's own cert into the TOB
    // (peers' handle_send_messages_request re-processes and returns valid
    // signatures via the post-restart recovery path), so the TOB starts the
    // party phase with `other_certificates_len + 1` messages. The party phase
    // then consumes threshold-many to satisfy the dealer-weight check.
    assert_eq!(
        mock_tob.pending_messages(),
        Some((other_certificates_len + 1) - threshold as usize),
        "TOB should have consumed exactly threshold certificates"
    );

    // Verify that other validators (in the mock P2P channel) received and processed validator 0's dealer message
    let other_managers = mock_p2p.managers.lock().unwrap();
    // DKG: outputs keyed by dealer address
    let validator0_address = setup.address(0);
    for j in 1..num_validators {
        let addr_j = setup.address(j);
        let other_mgr = other_managers.get(&addr_j).unwrap();
        assert!(
            other_mgr
                .dealer_outputs
                .contains_key(&DealerOutputsKey::Dkg(validator0_address)),
            "Validator {} should have dealer output from validator 0",
            j
        );
    }
}

#[tokio::test]
async fn test_run_dkg_with_complaint_recovery() {
    let mut rng = rand::thread_rng();
    let weights: [u16; 5] = [1, 1, 1, 2, 2];
    let num_validators = weights.len();
    let setup = TestSetup::with_weights(&weights);
    let cheating_dealer_idx = 3; // weight=2
    let test_party_idx = 0; // weight=1, victim of cheating

    // Create all managers
    let mut managers: Vec<_> = (0..num_validators)
        .map(|i| setup.create_manager(i))
        .collect();

    // Phase 1: Create dealer messages. Dealer 3 creates a cheating message targeting party 0.
    let dealer_messages: Vec<Messages> = (0..num_validators)
        .map(|i| {
            if i == cheating_dealer_idx {
                Messages::Dkg(create_cheating_message(
                    &setup,
                    i,
                    test_party_idx as u16,
                    &mut rng,
                ))
            } else {
                Messages::Dkg(managers[i].create_dealer_message(&mut rng))
            }
        })
        .collect();

    // Phase 2: Collect signatures and create certificates.
    // Validator 0 cannot sign cheating dealer 3's message (corrupt shares → complaint),
    // but validators 1-4 can (their shares are fine).
    let mut certificates = Vec::new();
    for (dealer_idx, messages) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_idx);

        let mut signatures = Vec::new();
        for (mgr_idx, manager) in managers.iter_mut().enumerate() {
            if dealer_idx == cheating_dealer_idx && mgr_idx == test_party_idx {
                // Validator 0 can't sign the cheating message — just store it
                let Messages::Dkg(msg) = messages else {
                    unreachable!()
                };
                manager
                    .persist_and_cache_dkg_message(manager.mpc_config.epoch, dealer_addr, msg)
                    .unwrap();
                continue;
            }
            let sig = receive_dealer_messages(manager, messages, dealer_addr).unwrap();
            signatures.push(sig);
        }

        let cert =
            create_test_certificate(setup.committee(), messages, dealer_addr, signatures).unwrap();
        certificates.push(CertificateV1::Dkg(cert));
    }

    // Phase 3: Test run_as_dealer() and run_as_party() for validator 0
    let test_manager = managers.remove(0);

    let other_managers: HashMap<_, _> = managers
        .into_iter()
        .enumerate()
        .map(|(idx, mgr)| (setup.address(idx + 1), mgr))
        .collect();
    let mock_p2p = MockP2PChannel::new(other_managers, setup.address(test_party_idx));

    // TOB: certificates from dealers 1-4 (dealer 0's cert is created by run_as_dealer)
    let other_certificates: Vec<_> = certificates.iter().skip(1).cloned().collect();
    let mut mock_tob = MockOrderedBroadcastChannel::new(other_certificates);

    let test_manager = Arc::new(FairRwLock::new(test_manager));

    MpcManager::run_dkg_as_dealer(&test_manager, &mock_p2p, &mut mock_tob, &test_metrics())
        .await
        .unwrap();
    let output =
        MpcManager::run_dkg_as_party(&test_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await
            .unwrap();

    // Verify output is valid despite cheating dealer
    assert_eq!(
        output.key_shares.shares.len(),
        weights[test_party_idx] as usize,
    );
    let total_weight: u16 = weights.iter().sum();
    assert_eq!(output.commitments.len(), total_weight as usize);

    // Verify complaint was resolved: output recovered, complaint removed
    let mgr = test_manager.read().unwrap();
    let cheating_addr = setup.address(cheating_dealer_idx);
    assert!(
        mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(cheating_addr)),
        "Should have recovered output for cheating dealer"
    );
    assert!(
        !mgr.complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(cheating_addr)),
        "Complaint should be removed after recovery"
    );
}

/// Test setup for run() tests. Creates managers and certificates.
struct RunTestSetup {
    test_manager: Arc<FairRwLock<MpcManager>>,
    mock_p2p: MockP2PChannel,
    certificates: Vec<CertificateV1>,
    setup: TestSetup,
    dealer_messages: Vec<Messages>,
}

fn setup_run_test() -> RunTestSetup {
    let mut rng = rand::thread_rng();
    let num_validators = 5;
    let setup = TestSetup::new(num_validators);

    // Create all managers
    let mut managers: Vec<_> = (0..num_validators)
        .map(|i| setup.create_manager(i))
        .collect();

    // Create dealer messages for validators 1-4 only (not validator 0)
    // Validator 0 will create its own message when run() is called
    // Each dealer's message is wrapped with their share_index = party_id + 1
    let dealer_messages: Vec<_> = managers
        .iter()
        .enumerate()
        .skip(1) // Skip validator 0
        .map(|(_, mgr)| Messages::Dkg(mgr.create_dealer_message(&mut rng)))
        .collect();

    // Create certificates for dealers 1-4
    let mut certificates = Vec::new();
    for (idx, messages) in dealer_messages.iter().enumerate() {
        let dealer_idx = idx + 1; // Dealers 1-4
        let dealer_addr = setup.address(dealer_idx);

        let mut signatures = Vec::new();
        for manager in managers.iter_mut() {
            let sig = receive_dealer_messages(manager, messages, dealer_addr).unwrap();
            signatures.push(sig);
        }

        let cert =
            create_test_certificate(setup.committee(), messages, dealer_addr, signatures).unwrap();
        certificates.push(CertificateV1::Dkg(cert));
    }

    // Extract test_manager (validator 0)
    let test_manager = Arc::new(FairRwLock::new(managers.remove(0)));

    // Create mock P2P with remaining managers
    let other_managers: HashMap<_, _> = managers
        .into_iter()
        .enumerate()
        .map(|(idx, mgr)| (setup.address(idx + 1), mgr))
        .collect();
    let mock_p2p = MockP2PChannel::new(other_managers, setup.address(0));

    RunTestSetup {
        test_manager,
        mock_p2p,
        certificates,
        setup,
        dealer_messages,
    }
}

#[tokio::test]
async fn test_run_triggers_dealer_phase() {
    let setup = setup_run_test();

    // All certificates are from dealers 1-4 (not dealer 0)
    // Override weight to 0 so dealer phase runs, but provide enough certs for party to complete
    let mut mock_tob = MockOrderedBroadcastChannel::new(setup.certificates)
        .with_override_certified_dealers(vec![]);

    let output = MpcManager::run_dkg(
        &setup.test_manager,
        &setup.mock_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();

    // Verify dealer published a certificate
    assert!(
        mock_tob.published_count() > 0,
        "Dealer should have published when existing_weight < threshold"
    );

    // Verify DKG completed successfully
    assert_eq!(output.key_shares.shares.len(), 1);
}

#[tokio::test]
async fn test_run_skips_dealer_phase() {
    let setup = setup_run_test();

    // All certificates are from dealers 1-4 (not dealer 0)
    // With 4 certificates and threshold = 2, existing_weight = 4 >= 2, dealer skips
    let mut mock_tob = MockOrderedBroadcastChannel::new(setup.certificates);

    let output = MpcManager::run_dkg(
        &setup.test_manager,
        &setup.mock_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();

    // Verify dealer did NOT publish (skipped)
    assert_eq!(
        mock_tob.published_count(),
        0,
        "Dealer should be skipped when existing_weight >= threshold"
    );

    // Verify DKG completed successfully
    assert_eq!(output.key_shares.shares.len(), 1);
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_run_dealer_failure_party_still_executes() {
    let setup = setup_run_test();

    // All certificates are from dealers 1-4 (not dealer 0)
    // Override weight to 0 so dealer phase runs, but make publish fail
    let mut mock_tob = MockOrderedBroadcastChannel::new(setup.certificates)
        .with_override_certified_dealers(vec![])
        .with_fail_on_publish("simulated publish failure");

    let metrics = test_metrics();
    let output = MpcManager::run_dkg(
        &setup.test_manager,
        &setup.mock_p2p,
        &mut mock_tob,
        &metrics,
    )
    .await
    .unwrap();

    // Verify DKG completed successfully (party phase executed despite dealer failure)
    assert_eq!(output.key_shares.shares.len(), 1);

    // Verify warning was logged
    assert!(logs_contain("Dealer phase failed"));
    assert!(logs_contain("simulated publish failure"));

    assert_eq!(
        metrics
            .mpc_cert_publish_total
            .with_label_values(&[MPC_LABEL_DKG, "request_failed"])
            .get(),
        1,
    );
    assert_eq!(
        metrics
            .mpc_cert_publish_total
            .with_label_values(&[MPC_LABEL_DKG, "ok"])
            .get(),
        0,
    );
}

#[tokio::test]
async fn test_run_as_dealer_success() {
    let num_validators = 5;
    let setup = TestSetup::new(num_validators);

    // Create manager for validator 0
    let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));

    // Create managers for other validators
    let other_managers: HashMap<_, _> = (1..num_validators)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();

    let mock_p2p = MockP2PChannel::new(other_managers, setup.address(0));
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());

    // Call run_as_dealer()
    let metrics = test_metrics();
    let result =
        MpcManager::run_dkg_as_dealer(&test_manager, &mock_p2p, &mut mock_tob, &metrics).await;

    // Verify success
    assert!(result.is_ok());

    assert_eq!(
        metrics
            .mpc_cert_publish_total
            .with_label_values(&[MPC_LABEL_DKG, "ok"])
            .get(),
        1,
    );
    assert_eq!(
        metrics
            .mpc_cert_publish_total
            .with_label_values(&[MPC_LABEL_DKG, "request_failed"])
            .get(),
        0,
    );

    // Verify own dealer output is stored
    // DKG: outputs keyed by dealer address
    let validator0_address = setup.address(0);
    assert!(
        test_manager
            .read()
            .unwrap()
            .dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(validator0_address))
    );

    // Verify other validators received dealer message via P2P
    let other_managers = mock_p2p.managers.lock().unwrap();
    for i in 1..num_validators {
        let addr = setup.address(i);
        let other_mgr = other_managers.get(&addr).unwrap();
        assert!(
            other_mgr
                .dealer_outputs
                .contains_key(&DealerOutputsKey::Dkg(validator0_address)),
            "Validator {} should have dealer output from validator 0",
            i
        );
    }

    // `test_run_dkg()` verifies end-to-end that TOB publishing works
}

#[tokio::test]
async fn test_run_as_party_success() {
    let mut rng = rand::thread_rng();
    let num_validators = 5;
    let setup = TestSetup::new(num_validators);

    // Create all managers
    let mut managers: Vec<_> = (0..num_validators)
        .map(|i| setup.create_manager(i))
        .collect();
    let threshold = managers[0].mpc_config.threshold;

    // Pre-create dealer messages and certificates for threshold validators
    // Each dealer's message is wrapped with their share_index = party_id + 1
    let dealer_messages: Vec<_> = managers
        .iter()
        .enumerate()
        .take(threshold as usize)
        .map(|(_, mgr)| Messages::Dkg(mgr.create_dealer_message(&mut rng)))
        .collect();

    let mut certificates = Vec::new();
    for (dealer_idx, messages) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_idx);

        // All validators process dealer messages
        let mut signatures = Vec::new();
        for manager in managers.iter_mut() {
            let sig = receive_dealer_messages(manager, messages, dealer_addr).unwrap();
            signatures.push(sig);
        }

        // Create certificate using helper
        let cert =
            create_test_certificate(setup.committee(), messages, dealer_addr, signatures).unwrap();
        certificates.push(CertificateV1::Dkg(cert));
    }

    // Create mock TOB with threshold certificates
    let mut mock_tob = MockOrderedBroadcastChannel::new(certificates.clone());

    // Call run_as_party() for validator 0
    let test_manager = Arc::new(FairRwLock::new(managers.remove(0)));
    let other_managers: HashMap<_, _> = managers
        .into_iter()
        .enumerate()
        .map(|(idx, mgr)| (setup.address(idx + 1), mgr))
        .collect();
    let mock_p2p = MockP2PChannel::new(other_managers, setup.address(0));
    let output =
        MpcManager::run_dkg_as_party(&test_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await
            .unwrap();

    // Verify output structure
    assert_eq!(output.key_shares.shares.len(), 1); // weight = 1
    assert_eq!(output.commitments.len(), num_validators); // total weight = 5

    // Verify TOB consumed exactly threshold certificates
    assert_eq!(mock_tob.pending_messages(), Some(0));
}

#[tokio::test]
async fn test_run_as_party_recovers_shares_via_complaint() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[2, 2, 1, 1, 1]);

    // Create dealer 0 with normal message
    let dealer_0_addr = setup.address(0);
    let dealer_0_mgr = setup.create_dealer_with_message(0, &mut rng);
    let dealer_0_message = Messages::Dkg(
        dealer_0_mgr
            .current_dkg_messages
            .get(&dealer_0_addr)
            .unwrap()
            .clone(),
    );
    let dealer_0_message_hash = dealer_0_message.compute_hash();
    let dealer_0_dkg_message = DealerMessagesHash {
        dealer_address: dealer_0_addr,
        messages_hash: dealer_0_message_hash,
    };

    // Create dealer 1 with cheating message (corrupts party 2's shares)
    let dealer_1_addr = setup.address(1);
    let dealer_1_msg = create_cheating_message(&setup, 1, 2, &mut rng);
    let dealer_1_message = Messages::Dkg(dealer_1_msg.clone());
    let dealer_1_message_hash = dealer_1_message.compute_hash();
    let dealer_1_dkg_message = DealerMessagesHash {
        dealer_address: dealer_1_addr,
        messages_hash: dealer_1_message_hash,
    };

    // Create party 2 manager (will have complaint for dealer 1)
    let party_addr = setup.address(2);
    let mut party_manager = setup.create_manager(2);

    // Party 2 successfully processes dealer 0's message
    receive_dealer_messages(&mut party_manager, &dealer_0_message, dealer_0_addr).unwrap();

    // Party 2 stores dealer 1's cheating message and creates complaint during processing
    party_manager
        .persist_and_cache_dkg_message(party_manager.mpc_config.epoch, dealer_1_addr, &dealer_1_msg)
        .unwrap();
    party_manager
        .process_certified_dkg_message(dealer_1_addr)
        .unwrap();
    // DKG: complaints keyed by dealer address
    assert!(
        party_manager
            .complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_1_addr))
    );

    // Create other parties who can successfully process dealer 1's message
    let mut other_managers = HashMap::new();
    for party_id in [0usize, 1, 3, 4] {
        let addr = setup.address(party_id);
        let mut mgr = setup.create_manager(party_id);
        // They successfully process dealer 1's cheating message
        receive_dealer_messages(&mut mgr, &dealer_1_message, dealer_1_addr).unwrap();
        other_managers.insert(addr, mgr);
    }

    let epoch = setup.epoch();
    // Create certificates with signers (excluding party 2 who has complaint)
    let cert_0 = create_certificate_with_signers(
        setup.committee(),
        dealer_0_addr,
        &dealer_0_message,
        [0usize, 1, 3]
            .iter()
            .map(|i| {
                let addr = setup.address(*i);
                setup.signing_keys[*i].sign(TEST_HASHI_ID, epoch, addr, &dealer_0_dkg_message)
            })
            .collect(),
    )
    .unwrap();

    let cert_1 = create_certificate_with_signers(
        setup.committee(),
        dealer_1_addr,
        &dealer_1_message,
        [0usize, 1, 3]
            .iter()
            .map(|i| {
                let addr = setup.address(*i);
                setup.signing_keys[*i].sign(TEST_HASHI_ID, epoch, addr, &dealer_1_dkg_message)
            })
            .collect(),
    )
    .unwrap();

    let certificates = vec![CertificateV1::Dkg(cert_0), CertificateV1::Dkg(cert_1)];
    let mut mock_tob = MockOrderedBroadcastChannel::new(certificates);
    let mock_p2p = MockP2PChannel::new(other_managers, party_addr);

    // Verify complaint exists before run_as_party
    assert!(
        party_manager
            .complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_1_addr))
    );

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Run as party - should recover shares via complaint
    let output =
        MpcManager::run_dkg_as_party(&party_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await
            .unwrap();

    // Verify complaint was resolved
    // DKG: complaints keyed by dealer address
    let mgr = party_manager.read().unwrap();
    assert!(
        !mgr.complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_1_addr)),
        "Complaint should be cleared after successful recovery"
    );
    // DKG: outputs keyed by dealer address
    assert!(
        mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer_1_addr)),
        "Dealer output should exist for dealer 1 after recovery"
    );

    // Verify output is valid
    assert_eq!(output.key_shares.shares.len(), 1);
    assert_eq!(output.commitments.len(), 7);
}

#[tokio::test]
async fn test_run_as_party_recovers_from_hash_mismatch() {
    // Test that run_as_party() correctly reprocesses a certified dealer's message
    // when the RPC handler previously stored an output from a different message.
    //
    // The mismatched dealer is one of the threshold-many certified dealers, so
    // complete_dkg will use its output. Without the delete-on-mismatch fix,
    // the stale output from the wrong message would be used, producing a
    // different verifying key than other nodes.
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[2, 2, 1, 1, 1]);
    let threshold = setup.dkg_config().threshold as usize;
    assert_eq!(threshold, 3);

    // Create all managers
    let mut managers: Vec<_> = (0..setup.num_validators())
        .map(|i| setup.create_manager(i))
        .collect();

    // Dealer 0: certified message M_correct. But test_manager (validator 0)
    // has a stale output from a DIFFERENT message M_wrong via the RPC handler.
    let correct_msg_0 = Messages::Dkg(managers[0].create_dealer_message(&mut rng));
    let wrong_msg_0 = Messages::Dkg(managers[0].create_dealer_message(&mut rng));
    let dealer_addr_0 = setup.address(0);

    // test_manager (validator 0) processes the WRONG message (simulates RPC handler)
    receive_dealer_messages(&mut managers[0], &wrong_msg_0, dealer_addr_0).unwrap();
    // Other managers process the CORRECT message
    for manager in managers.iter_mut().skip(1) {
        receive_dealer_messages(manager, &correct_msg_0, dealer_addr_0).unwrap();
    }

    // Create certificate for the CORRECT message
    let signatures_0: Vec<_> = managers
        .iter()
        .skip(1) // Skip test_manager who has wrong message
        .map(|mgr| {
            let messages_hash = correct_msg_0.compute_hash();
            let dkg_message = DealerMessagesHash {
                dealer_address: dealer_addr_0,
                messages_hash,
            };
            setup.signing_keys[mgr.party_id().unwrap() as usize].sign(
                TEST_HASHI_ID,
                setup.epoch(),
                mgr.address,
                &dkg_message,
            )
        })
        .collect();
    let cert_0 = create_test_certificate(
        setup.committee(),
        &correct_msg_0,
        dealer_addr_0,
        signatures_0,
    )
    .unwrap();

    // Dealer 1: normal certified message, no mismatch
    let msg_1 = Messages::Dkg(managers[1].create_dealer_message(&mut rng));
    let dealer_addr_1 = setup.address(1);
    let mut signatures_1 = Vec::new();
    for manager in managers.iter_mut() {
        let sig = receive_dealer_messages(manager, &msg_1, dealer_addr_1).unwrap();
        signatures_1.push(sig);
    }
    let cert_1 =
        create_test_certificate(setup.committee(), &msg_1, dealer_addr_1, signatures_1).unwrap();

    // TOB delivers both certificates. Both dealers are needed to reach threshold=3.
    // Dealer 0 has a hash mismatch on test_manager → needs retrieval + delete.
    let all_certificates = vec![
        CertificateV1::Dkg(cert_0), // hash mismatch on test_manager
        CertificateV1::Dkg(cert_1), // clean
    ];
    let mut mock_tob = MockOrderedBroadcastChannel::new(all_certificates);

    // Compute the expected vk: what another manager (validator 1) would produce
    // using the CORRECT messages from both dealers.
    let expected_vk = managers[1]
        .complete_dkg([dealer_addr_0, dealer_addr_1].into_iter())
        .unwrap()
        .public_key;

    // Run as party for validator 0 (test_manager)
    let test_manager = Arc::new(FairRwLock::new(managers.remove(0)));
    let other_managers: HashMap<_, _> = managers
        .into_iter()
        .enumerate()
        .map(|(idx, mgr)| (setup.address(idx + 1), mgr))
        .collect();
    let mock_p2p = MockP2PChannel::new(other_managers, setup.address(0));
    let output =
        MpcManager::run_dkg_as_party(&test_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await
            .unwrap();

    // The critical assertion: test_manager must produce the same vk as other nodes.
    // Without the delete-on-mismatch fix, the stale output from wrong_msg_0 would
    // be used for dealer 0, producing a different vk.
    assert_eq!(
        output.public_key, expected_vk,
        "Verifying key mismatch: test_manager used stale output from wrong message"
    );
}

#[tokio::test]
async fn test_run_as_party_requires_different_dealers() {
    // Test that having t certificates from a single dealer is not sufficient
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[2, 2, 1, 1, 1]);

    // Create all managers
    let mut managers: Vec<_> = (0..setup.num_validators())
        .map(|i| setup.create_manager(i))
        .collect();

    // Create dealer messages from 2 dealers
    // Each dealer's message is wrapped with their share_index = party_id + 1
    let dealer_messages: Vec<_> = managers
        .iter()
        .enumerate()
        .take(2)
        .map(|(_, mgr)| Messages::Dkg(mgr.create_dealer_message(&mut rng)))
        .collect();

    // Create certificates
    let mut certificates = Vec::new();
    for (dealer_idx, messages) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_idx);

        // All validators process dealer messages
        let mut signatures = Vec::new();
        for manager in managers.iter_mut() {
            let sig = receive_dealer_messages(manager, messages, dealer_addr).unwrap();
            signatures.push(sig);
        }

        // Create certificate using helper
        let cert =
            create_test_certificate(setup.committee(), messages, dealer_addr, signatures).unwrap();
        certificates.push(CertificateV1::Dkg(cert));
    }

    // Mock TOB delivers: dealer 0 cert, dealer 0 cert again (duplicate), then dealer 1 cert
    // Total of 3 messages, but only 2 unique dealers
    let tob_messages = vec![
        certificates[0].clone(), // From dealer 0
        certificates[0].clone(), // From dealer 0 again (duplicate)
        certificates[1].clone(), // From dealer 1
    ];
    let mut mock_tob = MockOrderedBroadcastChannel::new(tob_messages);

    // Call run_as_party() for validator 2
    let test_manager = Arc::new(FairRwLock::new(managers.remove(2)));
    let other_managers: HashMap<_, _> = managers
        .into_iter()
        .enumerate()
        .map(|(idx, mgr)| {
            let addr_idx = if idx < 2 { idx } else { idx + 1 };
            (setup.address(addr_idx), mgr)
        })
        .collect();
    let mock_p2p = MockP2PChannel::new(other_managers, setup.address(2));
    let output =
        MpcManager::run_dkg_as_party(&test_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await
            .unwrap();

    // Verify it correctly waited for 2 different dealers
    assert_eq!(output.key_shares.shares.len(), 1); // weight = 1
    assert_eq!(output.commitments.len(), 7); // total weight = 7

    // Verify TOB consumed all 3 messages (not just the first 2)
    assert_eq!(mock_tob.pending_messages(), Some(0));
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_run_as_dealer_p2p_send_error() {
    let (test_manager, _) = create_manager_with_valid_keys(0, 5);
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    let failing_p2p = FailingP2PChannel {
        retrieved_from: Default::default(),
        error_message: "network error".to_string(),
    };
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());

    let metrics = test_metrics();
    let result =
        MpcManager::run_dkg_as_dealer(&test_manager, &failing_p2p, &mut mock_tob, &metrics).await;

    let err = result.unwrap_err();
    assert!(
        matches!(err, MpcError::NotEnoughApprovals { needed: 4, got: 1 }),
        "W=5 t=3 f=1 with every peer failing leaves the dealer's own weight, got {err:?}"
    );
    assert_eq!(mock_tob.published_count(), 0);
    assert!(logs_contain("Failed to send message"));
    assert!(logs_contain("network error"));
    assert!(logs_contain("insufficient signatures"));
    assert_eq!(
        metrics
            .mpc_dealer_cert_shortfall_total
            .with_label_values(&[crate::metrics::MPC_LABEL_DKG])
            .get(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn a_dealer_waits_minutes_not_seconds_to_reach_its_quorum() {
    let setup = TestSetup::new(5);
    let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));
    let other_managers: HashMap<_, _> = (1..setup.num_validators())
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let hangs = other_managers.keys().map(|addr| (*addr, 3)).collect();
    let slow_p2p = FlakyP2PChannel::new(
        SucceedingP2PChannel::new(other_managers, setup.address(0)),
        hangs,
    );
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());
    let metrics = test_metrics();
    let started = tokio::time::Instant::now();

    MpcManager::run_dkg_as_dealer(&test_manager, &slow_p2p, &mut mock_tob, &metrics)
        .await
        .unwrap();

    assert_eq!(
        mock_tob.published_count(),
        1,
        "peers that only answer late must still count toward the quorum"
    );
    assert_eq!(
        metrics
            .mpc_dealer_cert_shortfall_total
            .with_label_values(&[crate::metrics::MPC_LABEL_DKG])
            .get(),
        0
    );
    assert!(
        started.elapsed() > Duration::from_secs(60),
        "test no longer exercises a late quorum: finished in {:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn a_dealer_stops_waiting_shortly_after_its_quorum_is_met() {
    let setup = TestSetup::new(5);
    let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));
    let other_managers: HashMap<_, _> = (1..setup.num_validators())
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let hangs = HashMap::from([(setup.address(1), usize::MAX)]);
    let slow_p2p = FlakyP2PChannel::new(
        SucceedingP2PChannel::new(other_managers, setup.address(0)),
        hangs,
    );
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());
    let started = tokio::time::Instant::now();

    MpcManager::run_dkg_as_dealer(&test_manager, &slow_p2p, &mut mock_tob, &test_metrics())
        .await
        .unwrap();

    assert_eq!(mock_tob.published_count(), 1);
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "dealer waited {:?} on a peer it did not need",
        started.elapsed()
    );
}

#[tokio::test]
async fn test_run_as_dealer_tob_publish_error() {
    let setup = TestSetup::new(5);

    // Create test manager (validator 0)
    let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));

    // Create managers for validators 1-4 to respond with valid signatures
    let other_managers: HashMap<_, _> = (1..setup.num_validators())
        .map(|i| {
            let addr = setup.address(i);
            let manager = setup.create_manager(i);
            (addr, manager)
        })
        .collect();

    let succeeding_p2p = SucceedingP2PChannel::new(other_managers, setup.address(0));

    let mut failing_tob = FailingOrderedBroadcastChannel {
        error_message: "consensus error".to_string(),
        fail_on_publish: true,
        fail_on_receive: false,
    };

    let result = MpcManager::run_dkg_as_dealer(
        &test_manager,
        &succeeding_p2p,
        &mut failing_tob,
        &test_metrics(),
    )
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.to_string().contains(ERR_PUBLISH_CERT_FAILED));
    assert!(err.to_string().contains("consensus error"));
}

#[tokio::test]
async fn test_run_as_dealer_partial_failures_still_collects_enough() {
    // Use 7 validators so we have more room for failures
    // threshold=3, max_faulty=2, required_sigs=5
    // Dealer sends to 6 others, fail 1, succeed 5
    let setup = TestSetup::new(7);

    let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));

    let other_managers: HashMap<_, _> = (1..setup.num_validators())
        .map(|i| {
            let addr = setup.address(i);
            let manager = setup.create_manager(i);
            (addr, manager)
        })
        .collect();

    let partially_failing_p2p = PartiallyFailingP2PChannel::new(
        other_managers,
        setup.address(0),
        1, // Fail 1 out of 6, get 5 signatures
    );

    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());

    let result = MpcManager::run_dkg_as_dealer(
        &test_manager,
        &partially_failing_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await;

    assert!(result.is_ok());
    // Verify that a certificate was published
    assert_eq!(mock_tob.published_count(), 1);
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_run_as_dealer_partial_failures_insufficient_signatures() {
    let setup = TestSetup::new(5);

    let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));

    let other_managers: HashMap<_, _> = (1..setup.num_validators())
        .map(|i| {
            let addr = setup.address(i);
            let manager = setup.create_manager(i);
            (addr, manager)
        })
        .collect();

    // Fail too many validators - fail 3 out of 4, only 1 succeeds
    let partially_failing_p2p =
        PartiallyFailingP2PChannel::new(other_managers, setup.address(0), 3);

    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());

    let result = MpcManager::run_dkg_as_dealer(
        &test_manager,
        &partially_failing_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await;

    let err = result.unwrap_err();
    assert!(
        matches!(err, MpcError::NotEnoughApprovals { needed: 4, got: 2 }),
        "W=5 t=3 f=1 with 3 of 4 peers failing leaves own weight plus one, got {err:?}"
    );
    assert_eq!(mock_tob.published_count(), 0);
    // Verify logging occurred for the 3 failures
    assert!(logs_contain("Failed to send message"));
}
#[tokio::test]
async fn test_run_as_dealer_includes_own_signature() {
    let setup = TestSetup::new(5);

    // Create manager for validator 0 (the dealer)
    let dealer_addr = setup.address(0);
    let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));

    // Create managers for other validators
    let other_managers: HashMap<_, _> = (1..setup.num_validators())
        .map(|i| {
            let addr = setup.address(i);
            let manager = setup.create_manager(i);
            (addr, manager)
        })
        .collect();

    let mock_p2p = MockP2PChannel::new(other_managers, dealer_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());

    // Run as dealer
    let result =
        MpcManager::run_dkg_as_dealer(&test_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await;

    assert!(result.is_ok());

    // Verify a certificate was published
    assert_eq!(mock_tob.published_count(), 1);

    // Extract the certificate
    let published = mock_tob.published.lock().unwrap();
    let cert = &published[0];

    // Get the list of signers from the certificate
    let signers = cert
        .signers(setup.committee())
        .expect("Failed to get signers from certificate");

    // Verify the dealer's own signature is included
    assert!(
        signers.contains(&dealer_addr),
        "Dealer's own signature must be included in the certificate"
    );

    // Verify we have the expected number of distinct signers
    let signers_set: std::collections::HashSet<_> = signers.iter().collect();
    assert_eq!(
        signers_set.len(),
        signers.len(),
        "All signatures should be from distinct validators"
    );
}

#[tokio::test]
async fn test_run_as_party_tob_receive_error() {
    let setup = TestSetup::new(5);
    let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));

    let mut failing_tob = FailingOrderedBroadcastChannel {
        error_message: "receive timeout".to_string(),
        fail_on_publish: false,
        fail_on_receive: true,
    };

    let mock_p2p = MockP2PChannel::new(HashMap::new(), setup.address(0));
    let result =
        MpcManager::run_dkg_as_party(&test_manager, &mock_p2p, &mut failing_tob, &test_metrics())
            .await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, MpcError::BroadcastError(_)));
    assert!(err.to_string().contains("receive timeout"));
}
//
struct WeightBasedTestSetup {
    setup: TestSetup,
    dealer_messages: Vec<(Address, Messages)>,
    certificates: Vec<CertificateV1>,
}

//
fn setup_weight_based_test(
    weights: Vec<u16>,
    _threshold: u16,
    num_dealers: Option<usize>,
) -> WeightBasedTestSetup {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&weights);

    // Create dealer managers (either all validators or specified subset)
    let dealer_count = num_dealers.unwrap_or(setup.num_validators());
    let dealer_managers: Vec<_> = (0..dealer_count).map(|i| setup.create_manager(i)).collect();

    // Generate dealer messages once and store them
    let dealer_messages: Vec<_> = dealer_managers
        .iter()
        .map(|manager| {
            let message = manager.create_dealer_message(&mut rng);
            let messages = Messages::Dkg(message);
            (manager.address, messages)
        })
        .collect();

    // Create certificates from the stored messages
    let certificates: Vec<_> = dealer_messages
        .iter()
        .map(|(dealer_addr, messages)| {
            create_weight_based_test_certificate(&setup, dealer_addr, messages)
        })
        .collect();

    WeightBasedTestSetup {
        setup,
        dealer_messages,
        certificates,
    }
}

// Create a test certificate with minimal valid signatures for weight-based tests
fn create_weight_based_test_certificate(
    setup: &TestSetup,
    dealer_addr: &Address,
    messages: &Messages,
) -> CertificateV1 {
    let messages_hash = messages.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address: *dealer_addr,
        messages_hash,
    };

    let config = setup.dkg_config();
    let committee = setup.committee();
    let mut aggregator = committee.signature_aggregator(TEST_HASHI_ID, dkg_message.clone());

    let dkg_required = config.threshold as u32 + config.max_faulty as u32;
    let mut weight_sum = 0u32;

    for i in 0..setup.num_validators() {
        let signer_addr = setup.address(i);
        let signature =
            setup.signing_keys[i].sign(TEST_HASHI_ID, setup.epoch(), signer_addr, &dkg_message);
        aggregator.add_signature(signature).unwrap();
        weight_sum += u32::from(
            config
                .nodes
                .iter()
                .find(|n| n.id == i as u16)
                .map(|n| n.weight)
                .unwrap_or(1),
        );

        if weight_sum >= dkg_required {
            break;
        }
    }
    assert!(
        weight_sum >= dkg_required,
        "fixture cannot reach the quorum readers require ({weight_sum} < {dkg_required}); \
         the cert would be rejected with no explanation"
    );

    CertificateV1::Dkg(aggregator.finish().unwrap())
}

// Helper to create and setup a party manager for testing
async fn setup_party_and_run(
    test_setup: &WeightBasedTestSetup,
    party_index: usize,
) -> (MpcResult<MpcOutput>, MockOrderedBroadcastChannel) {
    let party_addr = test_setup.setup.address(party_index);

    let mut party_manager = test_setup.setup.create_manager(party_index);

    // Pre-process the dealer messages so validation passes
    for (dealer_addr, messages) in &test_setup.dealer_messages {
        let _ = receive_dealer_messages(&mut party_manager, messages, *dealer_addr);
    }

    // Create mock TOB with certificates
    let mut mock_tob = MockOrderedBroadcastChannel::new(test_setup.certificates.clone());

    // Run party collection
    let mock_p2p = MockP2PChannel::new(HashMap::new(), party_addr);
    let party_manager = Arc::new(FairRwLock::new(party_manager));
    let result =
        MpcManager::run_dkg_as_party(&party_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await;

    (result, mock_tob)
}

#[tokio::test]
async fn test_run_as_party_weight_based_collection() {
    // Test that run_as_party stops collecting when dealer_weight_sum >= threshold
    // Use weights [1, 1, 1, 2, 2] (total = 7)
    // With threshold=3, we need dealers with total weight >= 3
    // This ensures we get exactly 3 dealers (1+1+1=3) to satisfy both weight and AVSS requirements
    let weights = vec![1, 1, 1, 2, 2];
    let test_setup = setup_weight_based_test(weights.clone(), 3, None);
    let (result, mock_tob) = setup_party_and_run(&test_setup, 0).await;

    assert!(result.is_ok());

    // Key verification: Check how many certificates were consumed
    // BTreeMap ordering of addresses: [0,0,0,...], [1,1,1,...], [2,2,2,...], etc
    // Weights: addr0=1, addr1=1, addr2=1, addr3=2, addr4=2
    // Should consume addr0 (weight 1) + addr1 (weight 1) + addr2 (weight 1) = total weight 3 >= threshold
    let remaining = mock_tob.pending_messages().unwrap();
    assert_eq!(
        remaining, 2,
        "Should consume exactly 3 certificates to reach weight threshold of 3"
    );

    // Verify the output
    let output = result.unwrap();
    assert_eq!(output.key_shares.shares.len(), weights[0] as usize); // Party 0 has weight 1
}

#[tokio::test]
async fn test_run_as_party_sufficient_combined_weight() {
    // Test that dealers with sufficient combined weight can complete DKG
    // Use weights [4, 1, 1, 1, 1] (total = 8)
    // Create only 2 dealers (validator 0 with weight 4, validator 1 with weight 1)
    // Combined weight: 4 + 1 = 5 >= threshold 3
    let test_setup = setup_weight_based_test(vec![4, 1, 1, 1, 1], 3, Some(2));
    let (result, _mock_tob) = setup_party_and_run(&test_setup, 2).await;

    // Should succeed: complete_dkg() validates that dealer weights sum >= threshold
    // which is satisfied (5 >= 3)
    assert!(
        result.is_ok(),
        "Expected success with sufficient dealer weight, got: {:?}",
        result.unwrap_err()
    );
}

#[tokio::test]
async fn test_run_as_party_exact_weight_threshold() {
    // Test edge case where accumulated weight exactly equals threshold
    // Use weights [1, 1, 1, 1, 1] (all equal), total_weight=5
    // f = max(1, floor(5*3333/10000)) = 1, t = 5 - 2*1 = 3
    // So we need exactly 3 dealers (weight 1+1+1 = 3) to reach threshold
    let test_setup = setup_weight_based_test(vec![1, 1, 1, 1, 1], 2, None);
    let (result, mock_tob) = setup_party_and_run(&test_setup, 0).await;

    assert!(result.is_ok());

    // Should consume exactly 3 certificates (weight 1+1+1 = 3 = threshold)
    let remaining = mock_tob.pending_messages().unwrap();
    assert_eq!(
        remaining, 2,
        "Should consume exactly 3 certificates to reach threshold"
    );
}

#[tokio::test]
async fn test_run_as_party_with_reduced_weights() {
    let weights = vec![104, 104, 104, 104];
    let test_setup = setup_weight_based_test(weights.clone(), 0, None); // threshold computed automatically

    let manager = test_setup.setup.create_manager(0);
    let original_weight: u16 = test_setup
        .setup
        .committee()
        .weight_of(&manager.address)
        .unwrap() as u16;
    let reduced_weight = manager
        .mpc_config
        .nodes
        .weight_of(manager.party_id().unwrap())
        .unwrap();

    assert_ne!(
        original_weight, reduced_weight,
        "Test requires weights to be reduced by Nodes::knapsack_reduce. \
             Original: {}, Reduced: {}. If equal, this test won't catch the bug.",
        original_weight, reduced_weight
    );

    let (result, _mock_tob) = setup_party_and_run(&test_setup, 0).await;

    assert!(
        result.is_ok(),
        "run_as_party should succeed when using correct reduced weights. \
             Failure indicates weight tracking uses committee weights instead of \
             dkg_config.nodes weights. Error: {:?}",
        result.unwrap_err()
    );
}

#[tokio::test]
async fn test_run_as_party_skips_duplicate_dealers() {
    // Test that run_as_party skips duplicate certificates from the same dealer without validation

    // Setup with normal weights
    let weights = vec![1, 1, 1, 2, 2];
    let threshold = 3;
    let test_setup = setup_weight_based_test(weights.clone(), threshold, None);

    // Create certificates but duplicate some dealers
    // We'll create: dealer0, dealer0 (duplicate), dealer1, dealer1 (duplicate), dealer2, dealer3
    let modified_certificates = vec![
        test_setup.certificates[0].clone(), // dealer 0
        test_setup.certificates[0].clone(), // dealer 0 duplicate
        test_setup.certificates[1].clone(), // dealer 1
        test_setup.certificates[1].clone(), // dealer 1 duplicate
        test_setup.certificates[2].clone(), // dealer 2
        test_setup.certificates[3].clone(), // dealer 3
    ];

    // Now we have 6 certificates but only 4 unique dealers
    assert_eq!(modified_certificates.len(), 6);

    // Create party manager
    let party_addr = test_setup.setup.address(0);
    let mut party_manager = test_setup.setup.create_manager(0);

    // Pre-process the dealer messages
    for (dealer_addr, messages) in &test_setup.dealer_messages {
        let _ = receive_dealer_messages(&mut party_manager, messages, *dealer_addr);
    }

    // Create mock TOB with the modified certificates (including duplicates)
    let mut mock_tob = MockOrderedBroadcastChannel::new(modified_certificates);

    // Run party collection
    let mock_p2p = MockP2PChannel::new(HashMap::new(), party_addr);
    let party_manager = Arc::new(FairRwLock::new(party_manager));
    let result =
        MpcManager::run_dkg_as_party(&party_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await;
    assert!(result.is_ok());

    // Verify behavior:
    // Should process: dealer0 (weight 1), skip dealer0 duplicate,
    //                dealer1 (weight 1), skip dealer1 duplicate,
    //                dealer2 (weight 1) - now we have weight 3 >= threshold
    // Should NOT process: dealer3 (since we already have enough weight)
    let remaining = mock_tob.pending_messages().unwrap();

    // We started with 6 certificates
    // Consumed: dealer0, dealer0_dup (skipped), dealer1, dealer1_dup (skipped), dealer2
    // That's 5 certificates consumed (including skipped ones), 1 remaining
    assert_eq!(
        remaining, 1,
        "Should have 1 certificate remaining (dealer3)"
    );
}

#[tokio::test]
async fn test_run_as_party_retrieves_missing_dealer_messages() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[2, 2, 1, 1, 1]);

    // Create 3 dealers with their messages
    let dealer1_addr = setup.address(0);
    let dealer1_mgr = setup.create_dealer_with_message(0, &mut rng);
    let dealer2_addr = setup.address(1);
    let dealer2_mgr = setup.create_dealer_with_message(1, &mut rng);

    // Create party (validator 3) WITHOUT pre-processing dealer messages
    let party_addr = setup.address(3);
    let party_manager = setup.create_manager(3);

    // Get the dealer messages for certificate creation
    let msg1 = Messages::Dkg(
        dealer1_mgr
            .current_dkg_messages
            .get(&dealer1_addr)
            .unwrap()
            .clone(),
    );
    let msg2 = Messages::Dkg(
        dealer2_mgr
            .current_dkg_messages
            .get(&dealer2_addr)
            .unwrap()
            .clone(),
    );

    let epoch = setup.epoch();
    // Create signatures for certificates
    let signatures_1: Vec<MemberSignature> = (0..3)
        .map(|i| {
            let addr = setup.address(i);
            let messages_hash = msg1.compute_hash();
            let dkg_message = DealerMessagesHash {
                dealer_address: dealer1_addr,
                messages_hash,
            };
            setup.signing_keys[i].sign(TEST_HASHI_ID, epoch, addr, &dkg_message)
        })
        .collect();

    let signatures_2: Vec<MemberSignature> = (0..3)
        .map(|i| {
            let addr = setup.address(i);
            let messages_hash = msg2.compute_hash();
            let dkg_message = DealerMessagesHash {
                dealer_address: dealer2_addr,
                messages_hash,
            };
            setup.signing_keys[i].sign(TEST_HASHI_ID, epoch, addr, &dkg_message)
        })
        .collect();

    // Create certificates using the test helper
    let cert1 =
        create_test_certificate(setup.committee(), &msg1, dealer1_addr, signatures_1).unwrap();
    let cert2 =
        create_test_certificate(setup.committee(), &msg2, dealer2_addr, signatures_2).unwrap();

    // Create mock P2P channel with dealers that have messages
    let mut dealers = HashMap::new();
    dealers.insert(dealer1_addr, dealer1_mgr);
    dealers.insert(dealer2_addr, dealer2_mgr);
    let mock_p2p = MockP2PChannel::new(dealers, party_addr);

    // Create mock TOB with certificates - threshold is 3, so we need 2 dealers (weight 2+2)
    let certificates = vec![CertificateV1::Dkg(cert1), CertificateV1::Dkg(cert2)];
    let mut mock_tob = MockOrderedBroadcastChannel::new(certificates);

    // Verify party doesn't have any dealer messages yet
    assert!(party_manager.current_dkg_messages.is_empty());

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Run as party - should retrieve missing messages via P2P
    let result =
        MpcManager::run_dkg_as_party(&party_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await;

    assert!(result.is_ok());
    let mgr = party_manager.read().unwrap();
    assert!(mgr.current_dkg_messages.contains_key(&dealer1_addr));
    assert!(mgr.current_dkg_messages.contains_key(&dealer2_addr));
    // DKG: outputs keyed by dealer address
    assert!(
        mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer1_addr))
    );
    assert!(
        mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer2_addr))
    );
}

#[tokio::test]
async fn test_run_as_party_aborts_on_retrieval_failure() {
    // Tests that run_as_party aborts with error when message retrieval fails
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[2, 2, 1, 1, 1]);

    // Create 3 dealers with their messages
    let dealer1_addr = setup.address(0);
    let dealer1_mgr = setup.create_dealer_with_message(0, &mut rng);
    let dealer2_addr = setup.address(1);
    let _dealer2_mgr = setup.create_dealer_with_message(1, &mut rng);
    let dealer3_addr = setup.address(2);
    let dealer3_mgr = setup.create_dealer_with_message(2, &mut rng);

    // Create party (validator 3) WITHOUT pre-processing dealer messages
    let party_addr = setup.address(3);
    let party_manager = setup.create_manager(3);

    // Get the dealer messages for certificate creation
    let msg1 = Messages::Dkg(
        dealer1_mgr
            .current_dkg_messages
            .get(&dealer1_addr)
            .unwrap()
            .clone(),
    );
    let msg2 = Messages::Dkg(
        _dealer2_mgr
            .current_dkg_messages
            .get(&dealer2_addr)
            .unwrap()
            .clone(),
    );
    let msg3 = Messages::Dkg(
        dealer3_mgr
            .current_dkg_messages
            .get(&dealer3_addr)
            .unwrap()
            .clone(),
    );

    let epoch = setup.epoch();
    // Helper to create signatures
    let create_sigs = |dealer_addr: Address, msgs: &Messages| -> Vec<MemberSignature> {
        (0..3)
            .map(|i| {
                let addr = setup.address(i);
                let messages_hash = msgs.compute_hash();
                let dkg_message = DealerMessagesHash {
                    dealer_address: dealer_addr,
                    messages_hash,
                };
                setup.signing_keys[i].sign(TEST_HASHI_ID, epoch, addr, &dkg_message)
            })
            .collect()
    };

    // Create certificates for all three dealers
    let cert1 = create_test_certificate(
        setup.committee(),
        &msg1,
        dealer1_addr,
        create_sigs(dealer1_addr, &msg1),
    )
    .unwrap();
    let cert2 = create_test_certificate(
        setup.committee(),
        &msg2,
        dealer2_addr,
        create_sigs(dealer2_addr, &msg2),
    )
    .unwrap();
    let cert3 = create_test_certificate(
        setup.committee(),
        &msg3,
        dealer3_addr,
        create_sigs(dealer3_addr, &msg3),
    )
    .unwrap();

    // Create mock P2P channel with only dealer1 and dealer3 (dealer2 is missing)
    // So retrieval of dealer2's message will fail
    let mut dealers = HashMap::new();
    dealers.insert(dealer1_addr, dealer1_mgr);
    dealers.insert(dealer3_addr, dealer3_mgr);
    let mock_p2p = MockP2PChannel::new(dealers, party_addr);

    // Create mock TOB with all three certificates
    let certificates = vec![
        CertificateV1::Dkg(cert1),
        CertificateV1::Dkg(cert2),
        CertificateV1::Dkg(cert3),
    ];
    let mut mock_tob = MockOrderedBroadcastChannel::new(certificates);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Run as party - should process dealer1 successfully, then ABORT on dealer2 retrieval failure
    let result =
        MpcManager::run_dkg_as_party(&party_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await;

    // Should fail with PairwiseCommunicationError (could not retrieve message from any signer)
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, MpcError::PairwiseCommunicationError(_)));

    // Verify party has dealer1 message (processed before failure)
    let mgr = party_manager.read().unwrap();
    assert!(mgr.current_dkg_messages.contains_key(&dealer1_addr));
    // But NOT dealer2 or dealer3 (aborted before processing these)
    assert!(!mgr.current_dkg_messages.contains_key(&dealer2_addr));
    assert!(!mgr.current_dkg_messages.contains_key(&dealer3_addr));
}

#[tokio::test]
async fn test_run_as_party_aborts_on_failed_recovery() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[2, 2, 1, 1, 1]);

    // Create dealer 0 with a message - recovery will fail
    let dealer0_addr = setup.address(0);
    let dealer0_mgr = setup.create_dealer_with_message(0, &mut rng);
    let dealer0_message = Messages::Dkg(
        dealer0_mgr
            .current_dkg_messages
            .get(&dealer0_addr)
            .unwrap()
            .clone(),
    );
    let dealer0_message_hash = dealer0_message.compute_hash();
    let dealer0_dkg_message = DealerMessagesHash {
        dealer_address: dealer0_addr,
        messages_hash: dealer0_message_hash,
    };

    // Create dealer 1 - would be processed if we continued
    let dealer1_addr = setup.address(1);
    let dealer1_mgr = setup.create_dealer_with_message(1, &mut rng);
    let dealer1_message = Messages::Dkg(
        dealer1_mgr
            .current_dkg_messages
            .get(&dealer1_addr)
            .unwrap()
            .clone(),
    );
    let dealer1_message_hash = dealer1_message.compute_hash();
    let dealer1_dkg_message = DealerMessagesHash {
        dealer_address: dealer1_addr,
        messages_hash: dealer1_message_hash,
    };

    // Create party manager (validator 4)
    let party_addr = setup.address(4);
    let mut party_manager = setup.create_manager(4);

    // Setup complaint for dealer 0 (recovery will fail - no responders in P2P)
    let complaint = create_complaint_for_dealer(&setup, &dealer0_message, 4, 0, &mut rng);
    setup_party_with_complaint(
        &mut party_manager,
        &dealer0_addr,
        &dealer0_message,
        complaint,
    );

    let epoch = setup.epoch();
    // Create certificates with signers (excluding party 2 who has complaint)
    let cert0 = create_certificate_with_signers(
        setup.committee(),
        dealer0_addr,
        &dealer0_message,
        [0usize, 1, 3]
            .iter()
            .map(|i| {
                let addr = setup.address(*i);
                setup.signing_keys[*i].sign(TEST_HASHI_ID, epoch, addr, &dealer0_dkg_message)
            })
            .collect(),
    )
    .unwrap();
    let cert1 = create_certificate_with_signers(
        setup.committee(),
        dealer1_addr,
        &dealer1_message,
        [0usize, 1, 3]
            .iter()
            .map(|i| {
                let addr = setup.address(*i);
                setup.signing_keys[*i].sign(TEST_HASHI_ID, epoch, addr, &dealer1_dkg_message)
            })
            .collect(),
    )
    .unwrap();

    // Create mock P2P with no responders (recovery will fail)
    let mock_p2p = MockP2PChannel::new(HashMap::new(), party_addr);

    // Create mock TOB with both certificates
    let certificates = vec![CertificateV1::Dkg(cert0), CertificateV1::Dkg(cert1)];
    let mut mock_tob = MockOrderedBroadcastChannel::new(certificates);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Run as party - should ABORT on dealer0 recovery failure
    // With retry logic, failed signers are skipped, so we get ProtocolFailed
    let result =
        MpcManager::run_dkg_as_party(&party_manager, &mock_p2p, &mut mock_tob, &test_metrics())
            .await;

    // Should fail with ProtocolFailed (all signers failed, not enough responses)
    assert!(result.is_err(), "Expected error, got: {:?}", result);
    let err = result.unwrap_err();
    assert!(
        matches!(err, MpcError::ProtocolFailed(_)),
        "Expected ProtocolFailed, got: {:?}",
        err
    );

    // Verify dealer1 was NOT processed (aborted before reaching it)
    let mgr = party_manager.read().unwrap();
    // DKG: outputs keyed by dealer address
    assert!(
        !mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer1_addr)),
        "Dealer1 should NOT be processed - aborted before reaching it"
    );

    // Dealer0 should NOT be in dealer_outputs (recovery failed, DKG aborted)
    assert!(
        !mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer0_addr)),
        "Dealer0 should NOT have output - recovery failed and aborted"
    );

    // Complaint for dealer0 should still be present (wasn't removed due to failure)
    assert!(
        mgr.complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer0_addr)),
        "Complaint should remain after recovery failure"
    );
}

#[tokio::test]
async fn test_handle_send_messages_request() {
    // Test that handle_send_messages_request works with the new request/response types
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer (party 1) with its encryption key
    let dealer_address = setup.address(1);
    let dealer_manager = setup.create_manager(1);

    // Create receiver (party 0) with its encryption key
    let receiver_address = setup.address(0);
    let mut receiver_manager = setup.create_manager(0);

    // Dealer creates a message and wrap it for the request
    let dealer_message = dealer_manager.create_dealer_message(&mut rng);
    let dealer_messages = Messages::Dkg(dealer_message);

    // Create a request as if dealer sent it to receiver
    let request = SendMessagesRequest {
        messages: dealer_messages.clone(),
    };

    // Receiver handles the request
    let response = receiver_manager
        .handle_send_messages_request(dealer_address, &request)
        .unwrap();

    // Verify we got a valid BLS signature (non-empty)
    assert!(!response.signature.as_ref().is_empty());
    let _ = receiver_address; // suppress unused warning
}

#[test]
fn test_handle_send_messages_request_rejects_dkg_message_in_rotation_epoch() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer_address = setup.address(1);
    let mut dealer_manager = setup.create_manager(1);
    dealer_manager.protocol_type = ProtocolType::KeyRotation;
    let mut receiver = setup.create_manager(0);
    receiver.protocol_type = ProtocolType::KeyRotation;
    let request = SendMessagesRequest {
        messages: Messages::Dkg(dealer_manager.create_dealer_message(&mut rng)),
    };

    let result = receiver.handle_send_messages_request(dealer_address, &request);

    assert!(
        matches!(&result, Err(MpcError::InvalidMessage { reason, .. }) if reason.contains("epoch runs KeyRotation")),
        "{result:?}"
    );
    assert!(
        receiver
            .public_messages_store
            .get_dealer_message(receiver.mpc_config.epoch, &dealer_address)
            .unwrap()
            .is_none()
    );
    assert!(
        !receiver
            .dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer_address))
    );
    assert!(receiver.current_dkg_messages.is_empty());
}

#[tokio::test]
async fn test_handle_retrieve_messages_request_success() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer (party 0)
    let dealer_address = setup.address(0);
    let mut dealer_manager = setup.create_manager(0);

    // Dealer creates and processes its own message (stores in dealer_messages)
    let dealer_message = dealer_manager.create_dealer_message(&mut rng);
    let dealer_messages = Messages::Dkg(dealer_message);
    receive_dealer_messages(&mut dealer_manager, &dealer_messages, dealer_address).unwrap();

    // Party requests the dealer's message
    let request = RetrieveMessagesRequest {
        dealer: dealer_address,
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: dealer_manager.mpc_config.epoch,
        batch_index: None,
    };
    let response = dealer_manager
        .handle_retrieve_messages_request(Address::ZERO, &request)
        .unwrap();

    let expected_hash = dealer_messages.compute_hash();
    let received_hash = response.messages.compute_hash();
    assert_eq!(received_hash, expected_hash);
}

#[tokio::test]
async fn test_handle_retrieve_messages_request_message_not_available() {
    let setup = TestSetup::new(5);

    // Create dealer (party 0) but don't create/process any message
    let dealer_address = setup.address(0);
    let dealer_manager = setup.create_manager(0);

    // Party requests the dealer's message
    let request = RetrieveMessagesRequest {
        dealer: dealer_address,
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: dealer_manager.mpc_config.epoch,
        batch_index: None,
    };
    let result = dealer_manager.handle_retrieve_messages_request(Address::ZERO, &request);

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, MpcError::NotFound(_)));
    assert!(err.to_string().contains("Messages for dealer"));
}

#[test]
fn test_handle_retrieve_messages_request_db_fallback_dkg() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    let dealer_address = setup.address(0);
    let manager = setup.create_manager_with_store(0, Arc::new(InMemoryPublicMessagesStore::new()));

    // Store message in DB only (not in dkg_messages in-memory map).
    let dealer_message = manager.create_dealer_message(&mut rng);
    manager
        .public_messages_store
        .store_dealer_message(manager.mpc_config.epoch, &dealer_address, &dealer_message)
        .unwrap();
    // Verify it's NOT in the in-memory map.
    assert!(!manager.current_dkg_messages.contains_key(&dealer_address));

    // Request with the current epoch — DB fallback should serve it.
    let request = RetrieveMessagesRequest {
        dealer: dealer_address,
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: manager.mpc_config.epoch,
        batch_index: None,
    };
    let response = manager
        .handle_retrieve_messages_request(Address::ZERO, &request)
        .unwrap();

    let expected_hash = Messages::Dkg(dealer_message).compute_hash();
    let received_hash = response.messages.compute_hash();
    assert_eq!(
        received_hash, expected_hash,
        "DB fallback should serve the correct message"
    );
}

#[test]
fn select_rotation_indices_takes_only_owned_and_dealt() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    let (manager, dkg_output) = rotation_setup.create_receiver_with_memory_store(0);
    let msgs = manager.create_rotation_messages(&dkg_output, &mut rng);

    let dealt: Vec<ShareIndex> = msgs.keys().copied().collect();
    assert!(dealt.len() >= 3, "fixture must deal at least three indices");
    let undealt = ShareIndex::new(u16::MAX).unwrap();
    assert!(!msgs.contains_key(&undealt));

    let owned: Vec<ShareIndex> = dealt[1..].iter().copied().chain([undealt]).collect();
    assert_eq!(
        select_rotation_indices(&owned, &msgs, &[]),
        dealt[1..].to_vec()
    );

    let scrambled: Vec<ShareIndex> = owned.iter().copied().rev().collect();
    assert_eq!(
        select_rotation_indices(&scrambled, &msgs, &[]),
        dealt[1..].to_vec()
    );

    let dealer = rotation_setup.setup.address(0);
    assert_eq!(
        select_rotation_indices(&owned, &msgs, &[(dealer, dealt[1])]),
        dealt[2..].to_vec()
    );
}

#[test]
fn test_handle_retrieve_messages_request_db_fallback_rotation() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();

    let dealer_address = rotation_setup.setup.address(0);
    let (manager, dkg_output) = rotation_setup.create_receiver_with_memory_store(0);

    // Create rotation messages and store in DB only.
    let rotation_msgs = manager.create_rotation_messages(&dkg_output, &mut rng);
    manager
        .public_messages_store
        .store_rotation_messages(manager.mpc_config.epoch, &dealer_address, &rotation_msgs)
        .unwrap();
    // Verify NOT in in-memory map.
    assert!(
        !manager
            .current_rotation_messages
            .contains_key(&dealer_address)
    );

    let request = RetrieveMessagesRequest {
        dealer: dealer_address,
        protocol_type: ProtocolTypeIndicator::KeyRotation,
        epoch: manager.mpc_config.epoch,
        batch_index: None,
    };
    let response = manager
        .handle_retrieve_messages_request(Address::ZERO, &request)
        .unwrap();
    assert!(
        matches!(response.messages, Messages::Rotation(_)),
        "DB fallback should serve rotation messages"
    );
}

#[test]
fn test_handle_retrieve_messages_request_skips_memory_for_different_epoch() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();

    let dealer_address = rotation_setup.setup.address(0);
    let (mut manager, _) = rotation_setup.create_receiver_with_memory_store(0);

    // Store a "previous epoch" DKG message in DB under epoch - 1.
    let prev_epoch = manager.mpc_config.epoch - 1;
    let prev_msg = manager.create_dealer_message(&mut rng);
    manager
        .public_messages_store
        .store_dealer_message(prev_epoch, &dealer_address, &prev_msg)
        .unwrap();

    // Put a DIFFERENT "current epoch" message in the in-memory map.
    let current_msg = manager.create_dealer_message(&mut rng);
    manager
        .current_dkg_messages
        .insert(dealer_address, current_msg);

    // Request previous epoch's message — should get DB data, not in-memory.
    let request = RetrieveMessagesRequest {
        dealer: dealer_address,
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: prev_epoch,
        batch_index: None,
    };
    let response = manager
        .handle_retrieve_messages_request(Address::ZERO, &request)
        .unwrap();

    let expected_hash = Messages::Dkg(prev_msg).compute_hash();
    let actual_hash = response.messages.compute_hash();
    assert_eq!(
        expected_hash, actual_hash,
        "Should return DB messages for previous epoch, not in-memory current epoch messages"
    );
}

#[test]
fn test_persist_and_cache_rotation_messages_does_not_overwrite_in_memory_with_non_current_epoch() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    let (mut manager, dkg_output) = rotation_setup.create_receiver_with_memory_store(0);

    let dealer_address = rotation_setup.setup.address(0);
    let prev_epoch = manager.mpc_config.epoch - 1;

    let current_msgs = manager.create_rotation_messages(&dkg_output, &mut rng);
    manager
        .current_rotation_messages
        .insert(dealer_address, current_msgs.clone());

    let prev_msgs = manager.create_rotation_messages(&dkg_output, &mut rng);
    assert_ne!(
        Messages::Rotation(current_msgs.clone()).compute_hash(),
        Messages::Rotation(prev_msgs.clone()).compute_hash(),
        "Test precondition: the two message sets must differ",
    );

    manager
        .persist_and_cache_rotation_messages(prev_epoch, dealer_address, &prev_msgs)
        .unwrap();

    let stored_prev = manager
        .public_messages_store
        .get_rotation_messages(prev_epoch, &dealer_address)
        .unwrap()
        .expect("Store should have the cross-epoch entry");
    assert_eq!(
        stored_rows::rotation_messages_hash(&stored_prev),
        Messages::Rotation(prev_msgs).compute_hash(),
    );

    let cached = manager
        .current_rotation_messages
        .get(&dealer_address)
        .expect("In-memory entry should still be present");
    assert_eq!(
        Messages::Rotation(cached.clone()).compute_hash(),
        Messages::Rotation(current_msgs).compute_hash(),
        "Cross-epoch persist must not overwrite current-epoch in-memory cache",
    );
}

#[test]
fn test_persist_and_cache_dkg_message_does_not_overwrite_in_memory_with_non_current_epoch() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let mut manager =
        setup.create_manager_with_store(0, Arc::new(InMemoryPublicMessagesStore::new()));

    let dealer_address = setup.address(0);
    let prev_epoch = manager.mpc_config.epoch - 1;

    let current_msg = manager.create_dealer_message(&mut rng);
    manager
        .current_dkg_messages
        .insert(dealer_address, current_msg.clone());

    let prev_msg = manager.create_dealer_message(&mut rng);
    assert_ne!(
        Messages::Dkg(current_msg.clone()).compute_hash(),
        Messages::Dkg(prev_msg.clone()).compute_hash(),
        "Test precondition: the two messages must differ",
    );

    manager
        .persist_and_cache_dkg_message(prev_epoch, dealer_address, &prev_msg)
        .unwrap();

    let stored_prev = manager
        .public_messages_store
        .get_dealer_message(prev_epoch, &dealer_address)
        .unwrap()
        .expect("Store should have the cross-epoch entry");
    assert_eq!(
        stored_rows::dkg_message_hash(&stored_prev),
        Messages::Dkg(prev_msg).compute_hash(),
    );

    let cached = manager
        .current_dkg_messages
        .get(&dealer_address)
        .expect("In-memory entry should still be present");
    assert_eq!(
        Messages::Dkg(cached.clone()).compute_hash(),
        Messages::Dkg(current_msg).compute_hash(),
        "Cross-epoch persist must not overwrite current-epoch in-memory cache",
    );
}

#[test]
fn test_prepare_dealer_flow_survives_restart() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let mut manager =
        setup.create_manager_with_store(0, Arc::new(InMemoryPublicMessagesStore::new()));

    // First call: generates and persists.
    let flow1 = manager.prepare_dkg_dealer_flow(&mut rng).unwrap();
    let hash1 = flow1.request.messages.compute_hash();

    // Simulate restart: wipe in-memory cache.
    manager.current_dkg_messages.clear();

    // Second call: must load from DB, not regenerate.
    let flow2 = manager.prepare_dkg_dealer_flow(&mut rng).unwrap();
    let hash2 = flow2.request.messages.compute_hash();

    assert_eq!(
        hash1, hash2,
        "DKG dealer message should be identical after simulated restart",
    );
    // Cache should be re-populated on DB hit.
    assert!(
        manager.current_dkg_messages.contains_key(&manager.address),
        "in-memory cache should be re-populated after DB hit",
    );
}

#[test]
fn test_prepare_rotation_dealer_flow_survives_restart() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    let (mut manager, dkg_output) = rotation_setup.create_receiver_with_memory_store(0);

    let flow1 = manager
        .prepare_rotation_dealer_flow(&dkg_output, &mut rng)
        .unwrap();
    let hash1 = flow1.request.messages.compute_hash();

    // Simulate restart: wipe in-memory caches that `try_sign_rotation_messages`
    // uses to track which shares it already processed. On a real restart,
    // `dealer_outputs` is wiped; the DB-backed messages persist.
    manager.current_rotation_messages.clear();
    manager.dealer_outputs.clear();

    let flow2 = manager
        .prepare_rotation_dealer_flow(&dkg_output, &mut rng)
        .unwrap();
    let hash2 = flow2.request.messages.compute_hash();

    assert_eq!(
        hash1, hash2,
        "rotation dealer message should be identical after simulated restart",
    );
    assert!(
        manager
            .current_rotation_messages
            .contains_key(&manager.address),
        "in-memory cache should be re-populated after DB hit",
    );
}

#[test]
fn test_prepare_rotation_dealer_flow_survives_same_process_retry() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    let (mut manager, dkg_output) = rotation_setup.create_receiver_with_memory_store(0);

    let flow1 = manager
        .prepare_rotation_dealer_flow(&dkg_output, &mut rng)
        .unwrap();

    let flow2 = manager
        .prepare_rotation_dealer_flow(&dkg_output, &mut rng)
        .expect("same-process dealer retry must re-ack its own batch, not reject it");

    assert_eq!(
        flow1.request.messages.compute_hash(),
        flow2.request.messages.compute_hash(),
        "dealer batch must be identical across a same-process retry",
    );
}

#[test]
fn test_prepare_dealer_flow_propagates_db_read_error() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let mut manager = setup.create_manager_with_store(0, Arc::new(FailingPublicMessagesStore));
    // Cache is empty (fresh manager) → falls through to DB read → error.
    let err = manager.prepare_dkg_dealer_flow(&mut rng).err();
    assert!(
        matches!(err, Some(MpcError::StorageError(_))),
        "expected StorageError propagation, got: {:?}",
        err
    );
}

#[test]
fn test_handle_complain_request_no_message_from_dealer() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let (dealer_address, _dealer_message, complaint) =
        create_dealer_message_and_complaint(&setup, &mut rng);

    // Create manager (party 1) without any dealer messages
    let mut manager = setup.create_manager(1);

    // For DKG, share_index is None (dealer has only one share)
    let request = ComplainRequest {
        dealer: dealer_address,
        share_index: None,
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: manager.mpc_config.epoch,
    };

    // Manager has no message from this dealer
    let result = manager.handle_complain_request(setup.address(1), &request);

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, MpcError::NotFound(_)));
    assert!(err.to_string().contains("No message from dealer"));
}

#[test]
fn test_handle_complain_request_rederives_output_rejects_invalid_proof() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let (dealer_address, dealer_messages, complaint) =
        create_dealer_message_and_complaint(&setup, &mut rng);

    // Create manager that has the message but NOT dealer_output
    let mut manager = setup.create_manager(1);

    // Manually insert without processing (so no dealer_output)
    if let Messages::Dkg(msg) = dealer_messages {
        manager.current_dkg_messages.insert(dealer_address, msg);
    }

    // For DKG, share_index is None (dealer has only one share)
    let request = ComplainRequest {
        dealer: dealer_address,
        share_index: None,
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: manager.mpc_config.epoch,
    };

    // Manager has message but no output — the handler re-derives the output
    // from the message (cross-epoch fallback). The complaint proof was generated
    // with a wrong key and doesn't match the re-derived output, so
    // handle_complaint correctly rejects it.
    let result = manager.handle_complain_request(setup.address(1), &request);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), MpcError::CryptoError(_)));
}

#[test]
fn test_handle_complain_request_caches_response() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer_addr = setup.address(0);

    // Create a cheating dealer message with corrupted shares for party 1
    let cheating_message = Messages::Dkg(create_cheating_message(&setup, 0, 1, &mut rng));

    // Party 1 processes the corrupted message and gets a complaint
    let config = setup.dkg_config();
    let session_id = setup.session_id();
    let dealer_session_id = session_id.dealer_session_id(&dealer_addr);
    let receiver1 = avss::Receiver::new(
        config.nodes.clone(),
        1,
        Parameters {
            t: config.threshold,
            f: config.max_faulty,
        },
        dealer_session_id.to_vec(),
        None,
        setup.encryption_keys[1].inner().clone(),
    )
    .unwrap();

    let Messages::Dkg(inner_msg) = &cheating_message else {
        unreachable!()
    };
    let result = receiver1.process_message(inner_msg, &mut rand::thread_rng());
    let complaint = match result {
        Ok(avss::ProcessedMessage::Complaint(c)) => c,
        Ok(_) => panic!("Expected complaint but got valid shares"),
        Err(e) => panic!("Processing failed with error: {:?}", e),
    };

    // Party 2 processes the SAME cheating message
    // Party 2's shares are valid (not corrupted) so it gets valid output
    let mut party2_manager = setup.create_manager(2);

    // Set up party 2 with the cheating message
    receive_dealer_messages(&mut party2_manager, &cheating_message, dealer_addr).unwrap();

    // For DKG, share_index is None (dealer has only one share)
    let request = ComplainRequest {
        dealer: dealer_addr,
        share_index: None,
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint.clone()),
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: party2_manager.mpc_config.epoch,
    };

    // First call - should compute and cache
    let response1 = party2_manager
        .handle_complain_request(setup.address(1), &request)
        .unwrap();

    // Verify cache contains the response
    assert_eq!(party2_manager.complaint_responses.len(), 1);
    assert!(
        party2_manager
            .complaint_responses
            .contains_key(&ComplaintResponsesKey::Dkg {
                dealer: dealer_addr,
            })
    );

    // Second call - should return cached response
    let response2 = party2_manager
        .handle_complain_request(setup.address(1), &request)
        .unwrap();

    // Verify responses are identical
    assert_eq!(
        bcs::to_bytes(&response1).unwrap(),
        bcs::to_bytes(&response2).unwrap(),
        "Second call should return cached response"
    );

    // Cache size should still be 1
    assert_eq!(party2_manager.complaint_responses.len(), 1);
}

#[test]
#[tracing_test::traced_test]
fn test_handle_complain_request_withholds_valid_complaint_outside_policy() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer_addr = setup.address(0);
    let cheating_message = Messages::Dkg(create_cheating_message(&setup, 0, 1, &mut rng));
    let config = setup.dkg_config();
    let receiver1 = avss::Receiver::new(
        config.nodes.clone(),
        1,
        Parameters {
            t: config.threshold,
            f: config.max_faulty,
        },
        setup.session_id().dealer_session_id(&dealer_addr).to_vec(),
        None,
        setup.encryption_keys[1].inner().clone(),
    )
    .unwrap();
    let Messages::Dkg(inner_msg) = &cheating_message else {
        unreachable!()
    };
    let Ok(avss::ProcessedMessage::Complaint(complaint)) =
        receiver1.process_message(inner_msg, &mut rand::thread_rng())
    else {
        panic!("expected a complaint");
    };
    let mut manager = setup.create_manager(2);
    receive_dealer_messages(&mut manager, &cheating_message, dealer_addr).unwrap();
    let epoch = manager.mpc_config.epoch;
    let request = ComplainRequest {
        dealer: dealer_addr,
        share_index: None,
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch,
    };

    // Neither the default policy nor entries for another epoch or dealer
    // release the response. It is verified and cached on the first attempt;
    // the cache hits that answer the later ones are gated just the same.
    for (attempt, dealers) in [
        vec![],
        vec![AllowedDealer {
            epoch: epoch + 1,
            dealer: dealer_addr,
        }],
        vec![AllowedDealer {
            epoch,
            dealer: setup.address(3),
        }],
    ]
    .into_iter()
    .enumerate()
    {
        manager.complaint_response_policy = ComplaintResponsePolicy::AllowList { dealers };
        let result = manager.handle_complain_request(setup.address(1), &request);
        assert!(
            matches!(
                result,
                Err(MpcError::ComplaintWithheld { epoch: e, dealer: d })
                    if e == epoch && d == dealer_addr
            ),
            "attempt {attempt}: expected the complaint to be withheld, got {result:?}"
        );
        assert_eq!(manager.complaint_responses.len(), 1);
    }

    // Another validator replaying that complaint is answered from the cache
    // without being verified, and is withheld just the same.
    let result = manager.handle_complain_request(setup.address(3), &request);
    assert!(
        matches!(result, Err(MpcError::ComplaintWithheld { .. })),
        "expected the replay to be withheld, got {result:?}"
    );
    // Without the cache, the same complaint from that validator fails
    // verification: it is not that validator's complaint.
    let mut uncached = setup.create_manager(2);
    receive_dealer_messages(&mut uncached, &cheating_message, dealer_addr).unwrap();
    let result = uncached.handle_complain_request(setup.address(3), &request);
    assert!(
        matches!(result, Err(MpcError::CryptoError(_))),
        "expected verification to fail, got {result:?}"
    );

    // Allow-listing the (epoch, dealer) pair releases it.
    manager.complaint_response_policy = ComplaintResponsePolicy::AllowList {
        dealers: vec![AllowedDealer {
            epoch,
            dealer: dealer_addr,
        }],
    };
    manager
        .handle_complain_request(setup.address(1), &request)
        .unwrap();
    assert_eq!(manager.complaint_responses.len(), 1);

    // The one verification logged the exact request and dealer message it
    // checked, decodable from the log alone; cache hits are not re-verified.
    let expected_request = bcs::to_bytes(&request).unwrap();
    let expected_message = bcs::to_bytes(&cheating_message).unwrap();
    logs_assert(|lines: &[&str]| {
        let logged: Vec<_> = lines
            .iter()
            .filter(|line| line.contains("Verified complaint from"))
            .collect();
        if logged.len() != 1 {
            return Err(format!(
                "expected 1 verified complaint, got {}",
                logged.len()
            ));
        }
        let served = lines
            .iter()
            .filter(|line| line.contains("Serving the response to a complaint from"))
            .count();
        if served != 1 {
            return Err(format!("expected 1 served response, got {served}"));
        }
        for line in logged {
            let field = |name: &str| {
                let hex_str = line.split(name).nth(1).unwrap().split(',').next().unwrap();
                hex::decode(hex_str.trim()).unwrap()
            };
            let logged_request = field("request (bcs) ");
            let logged_message = field("dealer message (bcs) ");
            bcs::from_bytes::<ComplainRequest>(&logged_request).unwrap();
            bcs::from_bytes::<Messages>(&logged_message).unwrap();
            if logged_request != expected_request || logged_message != expected_message {
                return Err(format!("logged complaint does not match: {line}"));
            }
        }
        Ok(())
    });
}

#[test]
fn test_handle_complain_request_rejects_invalid_complaint_before_policy() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let (dealer_address, dealer_messages, complaint) =
        create_dealer_message_and_complaint(&setup, &mut rng);
    let mut manager = setup.create_manager(1);
    manager.complaint_response_policy = ComplaintResponsePolicy::AllowList { dealers: vec![] };
    if let Messages::Dkg(msg) = dealer_messages {
        manager.current_dkg_messages.insert(dealer_address, msg);
    }
    let request = ComplainRequest {
        dealer: dealer_address,
        share_index: None,
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: manager.mpc_config.epoch,
    };

    // An invalid complaint fails verification rather than being counted as a
    // valid complaint that was withheld.
    let result = manager.handle_complain_request(setup.address(1), &request);
    assert!(matches!(result, Err(MpcError::CryptoError(_))));
}

#[tokio::test]
async fn test_recover_shares_via_complaint_succeeds_with_exact_threshold() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer_addr = setup.address(0);

    // Create cheating message with corrupted shares for party 1
    let cheating_message = Messages::Dkg(create_cheating_message(&setup, 0, 1, &mut rng));

    // Party 1 receives corrupted message and creates complaint
    let party_addr = setup.address(1);
    let mut party_manager = setup.create_manager(1);
    let Messages::Dkg(inner_msg) = &cheating_message else {
        unreachable!()
    };
    party_manager
        .persist_and_cache_dkg_message(party_manager.mpc_config.epoch, dealer_addr, inner_msg)
        .unwrap();
    party_manager
        .process_certified_dkg_message(dealer_addr)
        .unwrap();
    // DKG: complaints keyed by dealer address
    assert!(
        party_manager
            .complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_addr))
    );

    // Create exactly threshold (3) parties that can respond
    let mut other_managers = vec![];
    for party_id in 2..5 {
        let addr = setup.address(party_id);
        let mut mgr = setup.create_manager(party_id);
        receive_dealer_messages(&mut mgr, &cheating_message, dealer_addr).unwrap();
        other_managers.push((addr, mgr));
    }

    let signer_addresses: Vec<_> = other_managers.iter().map(|(addr, _)| *addr).collect();

    let managers_map: HashMap<_, _> = other_managers.into_iter().collect();
    let mock_p2p = MockP2PChannel::new(managers_map, party_addr);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Recover with exactly threshold signers
    // Tests incremental recovery: receiver.recover() returns InputTooShort after first response,
    // continues to collect second response, then succeeds
    let result = MpcManager::recover_dkg_shares_via_complaint(
        &party_manager,
        &dealer_addr,
        inner_msg,
        signer_addresses,
        &mock_p2p,
        setup.epoch(),
        &test_metrics(),
    )
    .await;

    assert!(
        result.is_ok(),
        "Recovery should succeed: {:?}",
        result.err()
    );
    let _recovered_output = result.unwrap();
    let mgr = party_manager.read().unwrap();
    assert!(
        !mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer_addr)),
        "recover_shares_via_complaint must not touch the global dealer_outputs"
    );
    assert!(
        mgr.complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_addr)),
        "recover_shares_via_complaint must leave the complaint for the caller to clear atomically"
    );
}

#[tokio::test]
async fn test_recover_shares_via_complaint_skips_failed_signers() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer_addr = setup.address(0);

    // Create cheating message with corrupted shares for party 1
    let cheating_message = Messages::Dkg(create_cheating_message(&setup, 0, 1, &mut rng));

    // Party 1 receives corrupted message and creates complaint
    let party_addr = setup.address(1);
    let mut party_manager = setup.create_manager(1);
    let Messages::Dkg(inner_msg) = &cheating_message else {
        unreachable!()
    };
    party_manager
        .persist_and_cache_dkg_message(party_manager.mpc_config.epoch, dealer_addr, inner_msg)
        .unwrap();
    party_manager
        .process_certified_dkg_message(dealer_addr)
        .unwrap();
    // DKG: complaints keyed by dealer address
    assert!(
        party_manager
            .complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_addr))
    );

    // Create 3 parties that can respond (threshold is 3)
    let mut other_managers = vec![];
    for party_id in 2..5 {
        let addr = setup.address(party_id);
        let mut mgr = setup.create_manager(party_id);
        receive_dealer_messages(&mut mgr, &cheating_message, dealer_addr).unwrap();
        other_managers.push((addr, mgr));
    }

    // Add a non-existent signer that will fail
    let failing_signer = Address::new([99; 32]);

    // Signer list: [failing_signer, valid_signer1, valid_signer2, valid_signer3]
    // The first signer fails, but recovery should still succeed with the remaining three
    let mut signer_addresses = vec![failing_signer];
    signer_addresses.extend(other_managers.iter().map(|(addr, _)| *addr));

    let managers_map: HashMap<_, _> = other_managers.into_iter().collect();
    let mock_p2p = MockP2PChannel::new(managers_map, party_addr);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Recovery should succeed despite first signer failing
    let result = MpcManager::recover_dkg_shares_via_complaint(
        &party_manager,
        &dealer_addr,
        inner_msg,
        signer_addresses,
        &mock_p2p,
        setup.epoch(),
        &test_metrics(),
    )
    .await;

    assert!(
        result.is_ok(),
        "Recovery should succeed despite failed signer: {:?}",
        result.err()
    );
    let _recovered_output = result.unwrap();
    let mgr = party_manager.read().unwrap();
    assert!(
        !mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer_addr)),
        "recover_shares_via_complaint must not touch the global dealer_outputs"
    );
    assert!(
        mgr.complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_addr)),
        "recover_shares_via_complaint must leave the complaint for the caller to clear atomically"
    );
}

#[tokio::test]
async fn test_recover_shares_via_complaint_no_complaint_for_dealer() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create manager without any complaints
    let party_addr = setup.address(1);
    let party_manager = setup.create_manager(1);

    // Create a dealer address that has no complaint
    let dealer_addr = setup.address(0);
    let dealer_manager = setup.create_dealer_with_message(0, &mut rng);

    let dealer_message_raw = dealer_manager
        .current_dkg_messages
        .get(&dealer_addr)
        .unwrap();
    let dealer_message = &Messages::Dkg(dealer_message_raw.clone());
    let messages_hash = dealer_message.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address: dealer_addr,
        messages_hash,
    };

    // Create a minimal certificate
    let committee = setup.committee();
    let cert = create_certificate_with_signers(
        committee,
        dealer_addr,
        dealer_message,
        vec![setup.signing_keys[1].sign(TEST_HASHI_ID, setup.epoch(), party_addr, &dkg_message)],
    )
    .unwrap();

    // Create empty mock P2P channel
    let mock_p2p = MockP2PChannel::new(HashMap::new(), party_addr);

    let signers = party_manager
        .committee
        .signers(cert.committee_signature())
        .unwrap();
    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Call recover_shares_via_complaint - should fail because no complaint exists
    let result = MpcManager::recover_dkg_shares_via_complaint(
        &party_manager,
        &dealer_addr,
        dealer_message_raw,
        signers,
        &mock_p2p,
        setup.epoch(),
        &test_metrics(),
    )
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, MpcError::ProtocolFailed(_)));
    assert!(err.to_string().contains("No complaint for dealer"));
}

#[tokio::test]
async fn test_recover_shares_via_complaint_p2p_failure() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer with a message
    let dealer_addr = setup.address(0);
    let dealer_mgr = setup.create_dealer_with_message(0, &mut rng);
    let dealer_message = Messages::Dkg(
        dealer_mgr
            .current_dkg_messages
            .get(&dealer_addr)
            .unwrap()
            .clone(),
    );

    // Create party manager with a complaint
    let party_addr = setup.address(1);
    let mut party_manager = setup.create_manager(1);

    // Create and setup complaint for dealer
    let complaint = create_complaint_for_dealer(&setup, &dealer_message, 1, 0, &mut rng);
    setup_party_with_complaint(&mut party_manager, &dealer_addr, &dealer_message, complaint);

    // Create certificate with a signer that doesn't exist in mock P2P
    let signer_addresses = vec![Address::new([99; 32])]; // This validator doesn't exist

    // Create empty mock P2P channel (no responders)
    let mock_p2p = MockP2PChannel::new(HashMap::new(), party_addr);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Call recover_shares_via_complaint - should fail because P2P call fails
    // With retry logic, failed signers are skipped (continue), so we get ProtocolFailed
    // instead of BroadcastError
    let Messages::Dkg(inner_msg) = &dealer_message else {
        unreachable!()
    };
    let result = MpcManager::recover_dkg_shares_via_complaint(
        &party_manager,
        &dealer_addr,
        inner_msg,
        signer_addresses,
        &mock_p2p,
        setup.epoch(),
        &test_metrics(),
    )
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        matches!(err, MpcError::ProtocolFailed(_)),
        "Expected ProtocolFailed, got: {:?}",
        err
    );
    assert!(err.to_string().contains("Not enough valid"));
}

#[tokio::test]
async fn test_recover_shares_via_complaint_insufficient_signers() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer_addr = setup.address(0);

    // Create cheating message with corrupted shares for party 1
    let cheating_message = Messages::Dkg(create_cheating_message(&setup, 0, 1, &mut rng));

    // Party 1 receives corrupted message and creates complaint
    let party_addr = setup.address(1);
    let mut party_manager = setup.create_manager(1);
    let Messages::Dkg(inner_msg) = &cheating_message else {
        unreachable!()
    };
    party_manager
        .persist_and_cache_dkg_message(party_manager.mpc_config.epoch, dealer_addr, inner_msg)
        .unwrap();
    party_manager
        .process_certified_dkg_message(dealer_addr)
        .unwrap();
    // DKG: complaints keyed by dealer address
    assert!(
        party_manager
            .complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_addr))
    );

    // Create only 1 other party that can respond (threshold is 3, so insufficient)
    let mut other_managers = vec![];
    for party_id in 2..3 {
        let addr = setup.address(party_id);
        let mut mgr = setup.create_manager(party_id);
        receive_dealer_messages(&mut mgr, &cheating_message, dealer_addr).unwrap();
        other_managers.push((addr, mgr));
    }

    let signer_addresses: Vec<_> = other_managers.iter().map(|(addr, _)| *addr).collect();

    let managers_map: HashMap<_, _> = other_managers.into_iter().collect();
    let mock_p2p = MockP2PChannel::new(managers_map, party_addr);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Attempt recovery with insufficient signers
    let result = MpcManager::recover_dkg_shares_via_complaint(
        &party_manager,
        &dealer_addr,
        inner_msg,
        signer_addresses,
        &mock_p2p,
        setup.epoch(),
        &test_metrics(),
    )
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        matches!(err, MpcError::ProtocolFailed(_)),
        "Expected ProtocolFailed, got: {:?}",
        err
    );
    assert!(
        err.to_string().contains("Not enough valid"),
        "Error message should indicate insufficient responses, got: {}",
        err
    );
}

#[tokio::test]
async fn test_recover_shares_via_complaint_rejects_responders_not_in_config() {
    // Complaint responses from parties whose IDs are not in the receiver's nodes
    // configuration cannot be verified (their shares can't be bound to a valid
    // responder), so they are skipped before recovery. With no verifiable responses
    // left, recovery fails with ProtocolFailed.

    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer_addr = setup.address(0);

    // Create cheating message with corrupted shares for party 1
    let dealer_message = Messages::Dkg(create_cheating_message(&setup, 0, 1, &mut rng));

    // Create responders 3 and 4 who successfully process the dealer message
    let addr3 = setup.address(3);
    let mut mgr3 = setup.create_manager(3);
    receive_dealer_messages(&mut mgr3, &dealer_message, dealer_addr).unwrap();

    let addr4 = setup.address(4);
    let mut mgr4 = setup.create_manager(4);
    receive_dealer_messages(&mut mgr4, &dealer_message, dealer_addr).unwrap();

    // Party 1 complains
    let mut party_manager = setup.create_manager(1);
    let Messages::Dkg(inner_msg) = &dealer_message else {
        unreachable!()
    };
    party_manager
        .persist_and_cache_dkg_message(party_manager.mpc_config.epoch, dealer_addr, inner_msg)
        .unwrap();
    party_manager
        .process_certified_dkg_message(dealer_addr)
        .unwrap();

    // Pre-collect complaint responses from parties 3 and 4
    // DKG: complaints keyed by dealer address
    let complaint = party_manager
        .complaints_to_process
        .get(&ComplaintsToProcessKey::Dkg(dealer_addr))
        .unwrap()
        .clone();
    // For DKG, share_index is None (dealer has only one share)
    let request = ComplainRequest {
        dealer: dealer_addr,
        share_index: None,
        batch_index: None,
        complaint,
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: party_manager.mpc_config.epoch,
    };

    let resp3 = mgr3
        .handle_complain_request(setup.address(1), &request)
        .unwrap();
    let resp4 = mgr4
        .handle_complain_request(setup.address(1), &request)
        .unwrap();

    let responses = std::collections::HashMap::from([(addr3, resp3), (addr4, resp4)]);

    // Modify party_manager's config to exclude parties 3 and 4. Their responses can
    // no longer be verified (party IDs not in the nodes list), so they are skipped.
    // The retained set must still satisfy `t < W`, so shrink the threshold with it.
    let config = setup.dkg_config();
    let smaller_nodes = fastcrypto_threshold::nodes::Nodes::new(
        config
            .nodes
            .iter()
            .filter(|node| node.id < 3)
            .cloned()
            .collect(),
    )
    .unwrap();
    party_manager.mpc_config.threshold = smaller_nodes.total_weight() - 1;
    party_manager.mpc_config.nodes = smaller_nodes;

    let p2p = PreCollectedP2PChannel::new(responses);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Attempt recovery - parties 3 and 4 are not in the modified config
    let result = MpcManager::recover_dkg_shares_via_complaint(
        &party_manager,
        &dealer_addr,
        inner_msg,
        vec![addr3, addr4],
        &p2p,
        setup.epoch(),
        &test_metrics(),
    )
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        matches!(err, MpcError::ProtocolFailed(_)),
        "Expected ProtocolFailed (no verifiable responses), got: {:?}",
        err
    );
}
#[tokio::test]
async fn test_retrieve_dealer_message_success() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer (party 0) with its message
    let dealer_address = setup.address(0);
    let dealer_manager = setup.create_dealer_with_message(0, &mut rng);

    // Create party (party 1) that will request the message
    let party_address = setup.address(1);
    let party_manager = setup.create_manager(1);

    // Get dealer's message for certificate creation
    let dealer_message = &Messages::Dkg(
        dealer_manager
            .current_dkg_messages
            .get(&dealer_address)
            .unwrap()
            .clone(),
    );

    // Create DkgMessage and validator signatures
    let messages_hash = dealer_message.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address,
        messages_hash,
    };

    // Dealer signs its own message
    let dealer_signature =
        setup.signing_keys[0].sign(TEST_HASHI_ID, setup.epoch(), dealer_address, &dkg_message);

    // Create certificate with dealer's signature
    let committee = setup.committee();
    let cert = create_certificate_with_signers(
        committee,
        dealer_address,
        dealer_message,
        vec![dealer_signature],
    )
    .unwrap();

    // Create mock P2P channel with the dealer (who also signed the cert)
    let mut dealers = HashMap::new();
    dealers.insert(dealer_address, dealer_manager);
    let mock_p2p = MockP2PChannel::new(dealers, party_address);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Party requests dealer's share from certificate signers
    let result = MpcManager::retrieve_dealer_message(
        &party_manager,
        &dkg_message,
        &cert,
        &mock_p2p,
        &test_metrics(),
    )
    .await;

    assert!(result.is_ok());
    let mgr = party_manager.read().unwrap();
    assert!(mgr.current_dkg_messages.contains_key(&dealer_address));
    // Message is stored but not yet processed (that happens during run_as_party)
    // DKG: outputs keyed by dealer address
    assert!(
        !mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer_address))
    );
    drop(mgr);

    // Process the message to verify it's valid
    party_manager
        .write()
        .unwrap()
        .process_certified_dkg_message(dealer_address)
        .unwrap();
    assert!(
        party_manager
            .read()
            .unwrap()
            .dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer_address))
    );
}

#[tokio::test]
async fn test_retrieve_dealer_message_retries_multiple_signers() {
    // Tests that retrieve_dealer_message retries with next signer if first fails
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer with message (validator 0)
    let dealer_addr = setup.address(0);
    let dealer_mgr = setup.create_dealer_with_message(0, &mut rng);

    // Create party that will request (validator 2)
    let party_addr = setup.address(2);
    let party_mgr = setup.create_manager(2);

    // Get dealer's message for certificate creation
    let dealer_message = &Messages::Dkg(
        dealer_mgr
            .current_dkg_messages
            .get(&dealer_addr)
            .unwrap()
            .clone(),
    );

    // Create DkgMessage
    let messages_hash = dealer_message.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address: dealer_addr,
        messages_hash,
    };

    // Create certificate with two signers: validator 1 (not in P2P) and dealer (validator 0)
    // Validator 1 signs first, then validator 0
    let validator_1_addr = setup.address(1);
    let validator_1_signature =
        setup.signing_keys[1].sign(TEST_HASHI_ID, setup.epoch(), validator_1_addr, &dkg_message);
    let dealer_signature =
        setup.signing_keys[0].sign(TEST_HASHI_ID, setup.epoch(), dealer_addr, &dkg_message);

    let committee = setup.committee();
    let cert = create_certificate_with_signers(
        committee,
        dealer_addr,
        dealer_message,
        vec![validator_1_signature, dealer_signature],
    )
    .unwrap();

    // MockP2PChannel: only include dealer (validator 1 not included)
    let mut managers = HashMap::new();
    managers.insert(dealer_addr, dealer_mgr);
    let mock_p2p = MockP2PChannel::new(managers, party_addr);

    let party_mgr = Arc::new(FairRwLock::new(party_mgr));

    // Should succeed by trying validator 1 (fails), then dealer (succeeds)
    let result = MpcManager::retrieve_dealer_message(
        &party_mgr,
        &dkg_message,
        &cert,
        &mock_p2p,
        &test_metrics(),
    )
    .await;

    assert!(result.is_ok());
    assert!(
        party_mgr
            .read()
            .unwrap()
            .current_dkg_messages
            .contains_key(&dealer_addr)
    );
}

#[tokio::test]
async fn test_retrieve_dealer_message_all_signers_fail() {
    // Tests that retrieve_dealer_message returns error when all signers fail
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer with message (validator 0)
    let dealer_addr = setup.address(0);
    let dealer_mgr = setup.create_dealer_with_message(0, &mut rng);

    // Create party that will request (validator 1)
    let party_addr = setup.address(1);
    let party_mgr = setup.create_manager(1);

    // Get dealer's message for certificate creation
    let dealer_message = &Messages::Dkg(
        dealer_mgr
            .current_dkg_messages
            .get(&dealer_addr)
            .unwrap()
            .clone(),
    );

    // Create DkgMessage
    let messages_hash = dealer_message.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address: dealer_addr,
        messages_hash,
    };

    // Create certificate with signers 2 and 3 (both will be offline in P2P)
    let signer_2_addr = setup.address(2);
    let signer_3_addr = setup.address(3);
    let signer_2_signature =
        setup.signing_keys[2].sign(TEST_HASHI_ID, setup.epoch(), signer_2_addr, &dkg_message);
    let signer_3_signature =
        setup.signing_keys[3].sign(TEST_HASHI_ID, setup.epoch(), signer_3_addr, &dkg_message);

    let committee = setup.committee();
    let cert = create_certificate_with_signers(
        committee,
        dealer_addr,
        dealer_message,
        vec![signer_2_signature, signer_3_signature],
    )
    .unwrap();

    // MockP2PChannel: empty (no signers available)
    let managers = HashMap::new();
    let mock_p2p = MockP2PChannel::new(managers, party_addr);

    let party_mgr = Arc::new(FairRwLock::new(party_mgr));

    // Should fail because all signers are offline
    let result = MpcManager::retrieve_dealer_message(
        &party_mgr,
        &dkg_message,
        &cert,
        &mock_p2p,
        &test_metrics(),
    )
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, MpcError::PairwiseCommunicationError(_)));
    assert!(err.to_string().contains("Could not retrieve"));
}

#[tokio::test]
async fn test_retrieve_dealer_message_rejects_wrong_hash() {
    // Tests that retrieve_dealer_message validates hash and rejects messages with wrong hash
    // Simulates Byzantine signer returning wrong message
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer A with message MA
    let dealer_a_addr = setup.address(0);
    let dealer_a_mgr = setup.create_dealer_with_message(0, &mut rng);
    let message_a = Messages::Dkg(
        dealer_a_mgr
            .current_dkg_messages
            .get(&dealer_a_addr)
            .unwrap()
            .clone(),
    );

    // Create dealer B with different message MB
    let dealer_b_addr = setup.address(1);
    let dealer_b_mgr = setup.create_dealer_with_message(1, &mut rng);
    let message_b = Messages::Dkg(
        dealer_b_mgr
            .current_dkg_messages
            .get(&dealer_b_addr)
            .unwrap()
            .clone(),
    );

    // Create party that will request
    let party_addr = setup.address(2);
    let party_mgr = setup.create_manager(2);

    // Create Byzantine signer that has WRONG message stored for dealer A
    // (It has dealer B's message stored under dealer A's key.)
    let byzantine_signer_addr = Address::new([3; 32]);
    let mut byzantine_signer = setup.create_manager(3);
    // Byzantine: store dealer B's message under dealer A's address
    if let Messages::Dkg(msg) = &message_b {
        byzantine_signer
            .current_dkg_messages
            .insert(dealer_a_addr, msg.clone());
    }

    // Create DkgMessage for dealer A
    let message_hash_a = message_a.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address: dealer_a_addr,
        messages_hash: message_hash_a,
    };

    // Create valid certificate for dealer A with correct hash, signed by Byzantine signer and dealer A
    let byzantine_signature = setup.signing_keys[3].sign(
        TEST_HASHI_ID,
        setup.epoch(),
        byzantine_signer_addr,
        &dkg_message,
    );
    let dealer_a_signature =
        setup.signing_keys[0].sign(TEST_HASHI_ID, setup.epoch(), dealer_a_addr, &dkg_message);

    let committee = setup.committee();
    let cert = create_certificate_with_signers(
        committee,
        dealer_a_addr,
        &message_a,
        vec![byzantine_signature, dealer_a_signature],
    )
    .unwrap();

    // MockP2PChannel: has Byzantine signer and real dealer A
    let mut managers = HashMap::new();
    managers.insert(byzantine_signer_addr, byzantine_signer);
    managers.insert(dealer_a_addr, dealer_a_mgr);
    let mock_p2p = MockP2PChannel::new(managers, party_addr);

    let party_mgr = Arc::new(FairRwLock::new(party_mgr));

    // Party requests dealer A's message
    // 1. Tries Byzantine signer first -> returns message B
    // 2. Computes hash(message B) != hash(message A) -> rejects, continues
    // 3. Tries real dealer A -> returns message A -> hash matches -> success
    let result = MpcManager::retrieve_dealer_message(
        &party_mgr,
        &dkg_message,
        &cert,
        &mock_p2p,
        &test_metrics(),
    )
    .await;

    assert!(result.is_ok());
    // Should have dealer A's correct message (from second signer)
    assert!(
        party_mgr
            .read()
            .unwrap()
            .current_dkg_messages
            .contains_key(&dealer_a_addr)
    );
}

struct ScriptedRetrievalChannel {
    responses: HashMap<Address, (Duration, proto::RetrieveMessagesResponse)>,
    calls: std::sync::Mutex<HashMap<Address, usize>>,
}

#[async_trait::async_trait]
impl P2PChannel for ScriptedRetrievalChannel {
    async fn send_messages(
        &self,
        _: &Address,
        _: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        unimplemented!()
    }

    async fn retrieve_messages(
        &self,
        party: &Address,
        _: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        *self.calls.lock().unwrap().entry(*party).or_default() += 1;
        let (delay, response) = self
            .responses
            .get(party)
            .cloned()
            .ok_or_else(|| ChannelError::RequestFailed("offline".into()))?;
        tokio::time::sleep(delay).await;
        Ok(response)
    }

    async fn complain(
        &self,
        _: &Address,
        _: &ComplainRequest,
        _: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        unimplemented!()
    }

    async fn get_public_mpc_output(
        &self,
        _: &Address,
        _: &GetPublicMpcOutputRequest,
        _: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        unimplemented!()
    }

    async fn get_partial_signatures(
        &self,
        _: &Address,
        _: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        unimplemented!()
    }
}

fn bcs_value(bytes: impl Into<Bytes>) -> sui_rpc::proto::sui::rpc::v2::Bcs {
    let mut bcs = sui_rpc::proto::sui::rpc::v2::Bcs::default();
    bcs.value = Some(bytes.into());
    bcs
}

#[tokio::test(start_paused = true)]
#[tracing_test::traced_test]
async fn test_retrieve_dealer_message_drops_a_mismatched_response_without_retrying_it() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer_addr = setup.address(0);
    let dealer_mgr = setup.create_dealer_with_message(0, &mut rng);
    let message = dealer_mgr
        .current_dkg_messages
        .get(&dealer_addr)
        .unwrap()
        .clone();
    let dealer_message = Messages::Dkg(message.clone());
    let dkg_message = DealerMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: dealer_message.compute_hash(),
    };
    let mismatched_signer = setup.address(1);
    let cert = create_certificate_with_signers(
        setup.committee(),
        dealer_addr,
        &dealer_message,
        vec![
            setup.signing_keys[1].sign(
                TEST_HASHI_ID,
                setup.epoch(),
                mismatched_signer,
                &dkg_message,
            ),
            setup.signing_keys[0].sign(TEST_HASHI_ID, setup.epoch(), dealer_addr, &dkg_message),
        ],
    )
    .unwrap();
    let served = Bytes::from(bcs::to_bytes(&message).unwrap());
    let dkg_response = |bytes: Bytes| proto::RetrieveMessagesResponse {
        messages: Some(proto::retrieve_messages_response::Messages::DkgMessage(
            bcs_value(bytes),
        )),
    };
    let channel = ScriptedRetrievalChannel {
        responses: HashMap::from([
            (
                mismatched_signer,
                (Duration::ZERO, dkg_response(Bytes::from_static(&[0xff; 8]))),
            ),
            (
                dealer_addr,
                (Duration::from_secs(20), dkg_response(served.clone())),
            ),
        ]),
        calls: Default::default(),
    };
    let party_mgr = Arc::new(FairRwLock::new(setup.create_manager(2)));
    let metrics = test_metrics();

    MpcManager::retrieve_dealer_message(&party_mgr, &dkg_message, &cert, &channel, &metrics)
        .await
        .unwrap();

    assert_eq!(channel.calls.lock().unwrap()[&mismatched_signer], 1);
    assert!(logs_contain("bytes don't match the certificate's hash"));
    assert_eq!(
        metrics
            .mpc_peer_refusals_total
            .with_label_values(&[&mismatched_signer.to_string(), "response"])
            .get(),
        1
    );
    assert_eq!(
        metrics
            .mpc_refusals_total
            .with_label_values(&["response", "retrieve_messages", "dkg", "hash"])
            .get(),
        1
    );
    let mgr = party_mgr.read().unwrap();
    let entry = mgr.current_dkg_messages.get_entry(&dealer_addr).unwrap();
    assert_eq!(entry.bytes(), &served);
    assert_ne!(entry.bytes().as_ptr(), served.as_ptr());
}

#[test]
fn test_certified_retrieval_decodes_a_rotation_map_as_its_rebuilt_blob() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer = setup.create_dealer_with_message(0, &mut rng);
    let message = dealer
        .current_dkg_messages
        .get(&setup.address(0))
        .unwrap()
        .clone();
    let encoded = bcs::to_bytes(&message).unwrap();
    let rotation: RotationMessages = [255, 256]
        .into_iter()
        .map(|index| (ShareIndex::new(index).unwrap(), message.clone()))
        .collect();
    let blob = bcs::to_bytes(&rotation).unwrap();
    let expected = Messages::Rotation(rotation).compute_hash();
    let map_response = |entries: Vec<(u32, Vec<u8>)>| {
        let wire = prost::Message::encode_to_vec(&proto::RetrieveMessagesResponse {
            messages: Some(
                proto::retrieve_messages_response::Messages::RotationMessages(
                    entries
                        .into_iter()
                        .map(|(index, bytes)| (index, bcs_value(bytes)))
                        .collect(),
                ),
            ),
        });
        <proto::RetrieveMessagesResponse as prost::Message>::decode(wire.as_slice()).unwrap()
    };
    let retrieve = |entries| match response_checks::certified_retrieval(
        ProtocolTypeIndicator::KeyRotation,
        map_response(entries),
        expected,
    )
    .unwrap()
    {
        PreparedMessages::Rotation(entry) => bcs::to_bytes(&**entry).unwrap(),
        _ => panic!("expected rotation messages"),
    };

    assert_eq!(
        retrieve(vec![(255, encoded.clone()), (256, encoded.clone())]),
        blob
    );

    let resplit_index = u16::from_le_bytes([encoded[0], encoded[1]]);
    let mut resplit = encoded[2..].to_vec();
    resplit.extend_from_slice(&255u16.to_le_bytes());
    resplit.extend_from_slice(&encoded);
    assert_eq!(
        retrieve(vec![(256, vec![]), (resplit_index.into(), resplit)]),
        blob
    );
}

fn create_certificate_with_signers(
    committee: &RuntimeCommittee,
    dealer_address: Address,
    messages: &Messages,
    signatures: Vec<MemberSignature>,
) -> MpcResult<DealerCertificate> {
    let messages_hash = messages.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address,
        messages_hash,
    };

    let mut aggregator = committee.signature_aggregator(TEST_HASHI_ID, dkg_message);

    for signature in signatures {
        aggregator
            .add_signature(signature)
            .map_err(|e| MpcError::CryptoError(e.to_string()))?;
    }
    aggregator
        .finish()
        .map_err(|e| MpcError::CryptoError(e.to_string()))
}

fn create_complaint_for_dealer(
    setup: &TestSetup,
    dealer_messages: &Messages,
    party_id: u16,
    dealer_index: usize,
    rng: &mut impl fastcrypto::traits::AllowedRng,
) -> avss::Complaint {
    // Get the DKG message
    let dealer_message = match dealer_messages {
        Messages::Dkg(msg) => msg,
        Messages::Rotation(_)
        | Messages::NonceGenerationAvid(_)
        | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected DKG message in create_valid_complaint")
        }
    };
    let config = setup.dkg_config();
    let session_id = setup.session_id();
    let dealer_address = setup.address(dealer_index);
    let dealer_session_id = session_id.dealer_session_id(&dealer_address);
    let wrong_key = EncryptionPrivateKey::new(rng);
    let receiver = avss::Receiver::new(
        config.nodes.clone(),
        party_id,
        Parameters {
            t: config.threshold,
            f: config.max_faulty,
        },
        dealer_session_id.to_vec(),
        None,
        wrong_key.inner().clone(),
    )
    .unwrap();
    match receiver.process_message(dealer_message, rng).unwrap() {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint with wrong key"),
    }
}

/// Create a cheating dealer message with corrupted shares for one party.
fn create_cheating_message(
    setup: &TestSetup,
    dealer_index: usize,
    corrupt_party_id: u16,
    rng: &mut impl fastcrypto::traits::AllowedRng,
) -> avss::Message {
    use fastcrypto::groups::secp256k1::ProjectivePoint;
    type S = <ProjectivePoint as fastcrypto::groups::GroupElement>::ScalarType;

    let config = setup.dkg_config();
    let session_id = setup.session_id();
    let dealer_address = setup.address(dealer_index);
    let dealer_session_id = session_id.dealer_session_id(&dealer_address);

    // Create polynomial
    let secret = S::rand(rng);
    let polynomial = Poly::<S>::rand_fixed_c0(config.threshold - 1, secret, rng);
    let commitment = polynomial.commit::<ProjectivePoint>();

    // Evaluate and serialize shares for each node
    let mut pk_and_msgs: Vec<_> = config
        .nodes
        .iter()
        .map(|node| {
            let share_ids = config.nodes.share_ids_of(node.id).unwrap();
            let shares: Vec<_> = share_ids
                .into_iter()
                .map(|index| polynomial.eval(index))
                .collect();
            let shares_bytes = bcs::to_bytes(&shares).unwrap();
            (node.pk.clone(), shares_bytes)
        })
        .collect();

    // Corrupt the plaintext shares for the target party
    if corrupt_party_id < pk_and_msgs.len() as u16 {
        let idx = corrupt_party_id as usize;
        if pk_and_msgs[idx].1.len() > 7 {
            pk_and_msgs[idx].1[7] ^= 1; // Flip one bit
        }
    }

    // Encrypt the shares
    let random_oracle =
        RandomOracle::new(&Hex::encode(dealer_session_id.to_vec())).extend("encryption");
    let corrupted_ciphertext = MultiRecipientEncryption::encrypt(&pk_and_msgs, &random_oracle, rng);

    // Create an honest message to use as a template
    let dealer = avss::Dealer::new(
        Some(secret), // Use same secret so commitment matches
        config.nodes.clone(),
        Parameters {
            t: config.threshold,
            f: config.max_faulty,
        },
        dealer_session_id.to_vec(),
        rng,
    )
    .unwrap();
    let template_message = dealer.create_message(rng);

    // Serialize our corrupted components to construct the Message
    let ciphertext_bytes = bcs::to_bytes(&corrupted_ciphertext).unwrap();
    let commitment_bytes = bcs::to_bytes(&commitment).unwrap();

    // Manually construct the serialized Message. Field order must match `avss::Message`:
    // `feldman_commitment` then `ciphertext`.
    let mut combined = Vec::new();
    combined.extend_from_slice(&commitment_bytes);
    combined.extend_from_slice(&ciphertext_bytes);

    bcs::from_bytes::<avss::Message>(&combined).unwrap_or(template_message)
}

/// Creates a cheating rotation message where the encrypted share for `corrupt_party_id` is corrupted.
/// This allows `corrupt_party_id` to generate a valid complaint using their correct key.
fn create_cheating_rotation_message(
    setup: &TestSetup,
    session_id: &SessionId,
    dealer_address: &Address,
    share_value: fastcrypto::groups::secp256k1::Scalar,
    share_index: ShareIndex,
    corrupt_party_id: u16,
    rng: &mut impl fastcrypto::traits::AllowedRng,
) -> (ShareIndex, avss::Message) {
    use fastcrypto::groups::secp256k1::ProjectivePoint;
    type S = <ProjectivePoint as fastcrypto::groups::GroupElement>::ScalarType;

    let config = setup.dkg_config();
    let rotation_session_id = session_id.rotation_session_id(dealer_address, share_index);

    // Create polynomial with the share value as secret
    let polynomial = Poly::<S>::rand_fixed_c0(config.threshold - 1, share_value, rng);
    let commitment = polynomial.commit::<ProjectivePoint>();

    // Evaluate and serialize shares for each node
    let mut pk_and_msgs: Vec<_> = config
        .nodes
        .iter()
        .map(|node| {
            let share_ids = config.nodes.share_ids_of(node.id).unwrap();
            let shares: Vec<_> = share_ids
                .into_iter()
                .map(|index| polynomial.eval(index))
                .collect();
            let shares_bytes = bcs::to_bytes(&shares).unwrap();
            (node.pk.clone(), shares_bytes)
        })
        .collect();

    // Corrupt the plaintext shares for the target party
    if corrupt_party_id < pk_and_msgs.len() as u16 {
        let idx = corrupt_party_id as usize;
        if pk_and_msgs[idx].1.len() > 7 {
            pk_and_msgs[idx].1[7] ^= 1; // Flip one bit
        }
    }

    // Encrypt the shares
    let random_oracle =
        RandomOracle::new(&Hex::encode(rotation_session_id.to_vec())).extend("encryption");
    let corrupted_ciphertext = MultiRecipientEncryption::encrypt(&pk_and_msgs, &random_oracle, rng);

    // Create an honest message to use as a template
    let dealer = avss::Dealer::new(
        Some(share_value),
        config.nodes.clone(),
        Parameters {
            t: config.threshold,
            f: config.max_faulty,
        },
        rotation_session_id.to_vec(),
        rng,
    )
    .unwrap();
    let template_message = dealer.create_message(rng);

    // Serialize our corrupted components to construct the Message
    let ciphertext_bytes = bcs::to_bytes(&corrupted_ciphertext).unwrap();
    let commitment_bytes = bcs::to_bytes(&commitment).unwrap();

    // Manually construct the serialized Message. Field order must match `avss::Message`:
    // `feldman_commitment` then `ciphertext`.
    let mut combined = Vec::new();
    combined.extend_from_slice(&commitment_bytes);
    combined.extend_from_slice(&ciphertext_bytes);

    let message = bcs::from_bytes::<avss::Message>(&combined).unwrap_or(template_message);

    (share_index, message)
}

fn create_dealer_message_and_complaint(
    setup: &TestSetup,
    rng: &mut impl fastcrypto::traits::AllowedRng,
) -> (Address, Messages, avss::Complaint) {
    let dealer_address = setup.address(0);
    let dealer_manager = setup.create_manager(0);
    let dealer_message = Messages::Dkg(dealer_manager.create_dealer_message(rng));
    // Create complaint from party 1 using wrong encryption key
    let complaint = create_complaint_for_dealer(setup, &dealer_message, 1, 0, rng);
    (dealer_address, dealer_message, complaint)
}

fn setup_party_with_complaint(
    party_manager: &mut MpcManager,
    dealer_address: &Address,
    dealer_messages: &Messages,
    complaint: avss::Complaint,
) {
    // DKG: complaints keyed by dealer address
    party_manager.complaints_to_process.insert(
        ComplaintsToProcessKey::Dkg(*dealer_address),
        ProtocolComplaint::Avss(complaint),
    );
    if let Messages::Dkg(msg) = dealer_messages {
        party_manager
            .current_dkg_messages
            .insert(*dealer_address, msg.clone());
    }
}

fn create_handle_send_message_test_setup(
    _rng: &mut impl fastcrypto::traits::AllowedRng,
) -> (TestSetup, Address, MpcManager, Address, MpcManager) {
    let setup = TestSetup::new(5);
    let dealer_address = setup.address(1);
    let dealer_manager = setup.create_manager(1);
    let receiver_address = setup.address(0);
    let receiver_manager = setup.create_manager(0);
    (
        setup,
        dealer_address,
        dealer_manager,
        receiver_address,
        receiver_manager,
    )
}

#[tokio::test]
async fn test_handle_send_messages_request_idempotent() {
    // Test that same request returns cached response (idempotent)
    let mut rng = rand::thread_rng();
    let (_setup, dealer_address, dealer_manager, _receiver_address, mut receiver_manager) =
        create_handle_send_message_test_setup(&mut rng);

    let dealer_message = dealer_manager.create_dealer_message(&mut rng);
    let dealer_messages = Messages::Dkg(dealer_message);
    let request = SendMessagesRequest {
        messages: dealer_messages.clone(),
    };

    // First request
    let response1 = receiver_manager
        .handle_send_messages_request(dealer_address, &request)
        .unwrap();

    // Second request with same messages - should return cached response
    let response2 = receiver_manager
        .handle_send_messages_request(dealer_address, &request)
        .unwrap();

    // Responses should be identical (same signature bytes)
    assert_eq!(response1.signature, response2.signature);
}

#[tokio::test]
async fn test_handle_send_messages_request_equivocation() {
    // Test that different message from same dealer triggers error
    let mut rng = rand::thread_rng();
    let (_setup, dealer_address, dealer_manager, _receiver_address, mut receiver_manager) =
        create_handle_send_message_test_setup(&mut rng);

    // First message from dealer
    let dealer_message1 = dealer_manager.create_dealer_message(&mut rng);
    let dealer_messages1 = Messages::Dkg(dealer_message1);
    let request1 = SendMessagesRequest {
        messages: dealer_messages1.clone(),
    };

    // Process first request successfully
    let response1 = receiver_manager
        .handle_send_messages_request(dealer_address, &request1)
        .unwrap();
    // Verify we got a valid BLS signature (non-empty)
    assert!(!response1.signature.as_ref().is_empty());

    // Second DIFFERENT message from same dealer (equivocation)
    let dealer_message2 = dealer_manager.create_dealer_message(&mut rng);
    let dealer_messages2 = Messages::Dkg(dealer_message2);
    let request2 = SendMessagesRequest {
        messages: dealer_messages2.clone(),
    };

    // Should return error
    let result = receiver_manager.handle_send_messages_request(dealer_address, &request2);
    assert!(result.is_err());

    match result.unwrap_err() {
        MpcError::InvalidMessage { sender, reason } => {
            assert_eq!(sender, dealer_address);
            assert!(reason.contains("different messages"));
        }
        _ => panic!("Expected InvalidMessage error"),
    }
}

#[tokio::test]
async fn test_handle_send_messages_request_invalid_shares_cached_on_retry() {
    // Second RPC call with invalid shares should not panic.

    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer (party 1)
    let dealer_addr = setup.address(1);

    // Create a cheating message with corrupted shares for party 0
    let cheating_message = Messages::Dkg(create_cheating_message(
        &setup, 1, // dealer_index
        0, // Corrupt shares for party 0 (receiver)
        &mut rng,
    ));

    // Create receiver (party 0)
    let mut receiver_manager = setup.create_manager(0);

    let request = SendMessagesRequest {
        messages: cheating_message.clone(),
    };

    // First call: message is invalid, should return error
    let result1 = receiver_manager.handle_send_messages_request(dealer_addr, &request);
    assert!(result1.is_err(), "Invalid shares should return error");
    match result1.unwrap_err() {
        MpcError::InvalidMessage { sender, reason } => {
            assert_eq!(sender, dealer_addr);
            assert!(reason.contains("Invalid shares"));
        }
        _ => panic!("Expected InvalidMessage error"),
    }

    // Second call: same message — returns the cached error immediately
    // without re-processing.
    let result2 = receiver_manager.handle_send_messages_request(dealer_addr, &request);
    assert!(result2.is_err(), "Second call should return cached error");
    match result2.unwrap_err() {
        MpcError::InvalidMessage { sender, reason } => {
            assert_eq!(sender, dealer_addr);
            assert!(
                reason.contains("Invalid shares"),
                "Should return the cached original error, got: {reason}"
            );
        }
        _ => panic!("Expected InvalidMessage error"),
    }

    // Verify message was stored (for later retrieval)
    assert!(
        receiver_manager
            .current_dkg_messages
            .contains_key(&dealer_addr),
        "Message should be stored even if invalid"
    );

    // Verify the error was cached so subsequent retries don't re-process.
    let dkg_cache_key = MessageResponsesKey::Dkg {
        sender: dealer_addr,
    };
    assert!(
        receiver_manager
            .message_responses
            .contains_key(&dkg_cache_key),
        "Error should be cached for invalid shares"
    );
    assert!(
        receiver_manager.message_responses[&dkg_cache_key].is_err(),
        "Cached response should be an error"
    );

    // Verify receiver can still serve the message via RetrieveMessagesRequest
    let retrieve_request = RetrieveMessagesRequest {
        dealer: dealer_addr,
        protocol_type: ProtocolTypeIndicator::Dkg,
        epoch: receiver_manager.mpc_config.epoch,
        batch_index: None,
    };
    let retrieve_response = receiver_manager
        .handle_retrieve_messages_request(Address::ZERO, &retrieve_request)
        .unwrap();
    assert_eq!(
        retrieve_response.messages.compute_hash(),
        cheating_message.compute_hash(),
        "Stored message should be retrievable"
    );
}

#[tokio::test]
async fn test_handle_send_messages_request_post_restart_reprocesses() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer (party 1) and a valid DKG message.
    let dealer_addr = setup.address(1);
    let dealer_manager = setup.create_dealer_with_message(1, &mut rng);
    let dealer_message = dealer_manager
        .current_dkg_messages
        .get(&dealer_addr)
        .expect("dealer should have stored its own message")
        .clone();
    let messages = Messages::Dkg(dealer_message.clone());

    // Create receiver (party 0) and pre-populate `dkg_messages` to
    // simulate the post-restart state where `load_stored_messages` has
    // reloaded the message but `message_responses` is empty.
    let mut receiver_manager = setup.create_manager(0);
    receiver_manager
        .persist_and_cache_dkg_message(
            receiver_manager.mpc_config.epoch,
            dealer_addr,
            &dealer_message,
        )
        .unwrap();
    assert!(
        receiver_manager
            .current_dkg_messages
            .contains_key(&dealer_addr),
        "precondition: stored message present"
    );
    let dkg_cache_key = MessageResponsesKey::Dkg {
        sender: dealer_addr,
    };
    assert!(
        !receiver_manager
            .message_responses
            .contains_key(&dkg_cache_key),
        "precondition: no cached response"
    );

    // Peer retries send_messages post-restart.
    let request = SendMessagesRequest { messages };
    let response = receiver_manager
        .handle_send_messages_request(dealer_addr, &request)
        .expect("post-restart re-processing should succeed for a valid message");
    assert!(
        !response.signature.as_ref().is_empty(),
        "should return a non-empty BLS signature"
    );

    // After re-processing, the response is now cached in memory.
    assert!(
        receiver_manager
            .message_responses
            .contains_key(&dkg_cache_key),
        "response should be cached after successful re-processing"
    );

    // Subsequent retries return the cached response (no further
    // re-processing).
    let response2 = receiver_manager
        .handle_send_messages_request(dealer_addr, &request)
        .unwrap();
    assert_eq!(
        response.signature.as_ref(),
        response2.signature.as_ref(),
        "cached response should be returned on subsequent retries"
    );
}

#[tokio::test]
async fn test_retrieve_stores_invalid_message_for_later_complaint() {
    // retrieve_dealer_message should store without validation

    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);

    // Create dealer (party 1)
    let dealer_addr = setup.address(1);

    // Create a cheating message with corrupted shares for party 0
    let cheating_message = Messages::Dkg(create_cheating_message(
        &setup, 1, // dealer_index
        0, // Corrupt shares for party 0 (receiver)
        &mut rng,
    ));

    // Parties 2, 3, 4 can validate this message (shares are valid for them)
    // and will sign the certificate
    let mut signers = Vec::new();
    for i in 2..5usize {
        let addr = setup.address(i);
        let mut mgr = setup.create_manager(i);
        let sig = receive_dealer_messages(&mut mgr, &cheating_message, dealer_addr).unwrap();
        signers.push((addr, mgr, sig));
    }

    // Create certificate signed by parties 2, 3, 4
    let messages_hash = cheating_message.compute_hash();
    let dkg_message = DealerMessagesHash {
        dealer_address: dealer_addr,
        messages_hash,
    };
    let committee = setup.committee();
    let mut aggregator = committee.signature_aggregator(TEST_HASHI_ID, dkg_message);
    for (_, _, sig) in &signers {
        aggregator.add_signature(sig.clone()).unwrap();
    }
    let certificate = aggregator.finish().unwrap();

    // Party 0 doesn't have the message yet (simulating it wasn't received via SendMessage)
    let receiver_addr = setup.address(0);
    let receiver_manager = setup.create_manager(0);

    // Create P2P channel with signers who have the message
    let other_managers: HashMap<Address, MpcManager> = signers
        .into_iter()
        .map(|(addr, mgr, _)| (addr, mgr))
        .collect();

    let mock_p2p = MockP2PChannel::new(other_managers, receiver_addr);

    let receiver_manager = Arc::new(FairRwLock::new(receiver_manager));

    // Retrieve message - should succeed even though shares are invalid for party 0
    let dkg_dealer_hash = DealerMessagesHash {
        dealer_address: dealer_addr,
        messages_hash,
    };
    let result = MpcManager::retrieve_dealer_message(
        &receiver_manager,
        &dkg_dealer_hash,
        &certificate,
        &mock_p2p,
        &test_metrics(),
    )
    .await;

    assert!(
        result.is_ok(),
        "retrieve_dealer_message should succeed for invalid shares. Error: {:?}",
        result.err()
    );

    // Verify message was stored
    {
        let mgr = receiver_manager.read().unwrap();
        assert!(
            mgr.current_dkg_messages.contains_key(&dealer_addr),
            "Invalid message should be stored for later complaint processing"
        );
    }

    // Now process the message - should create a complaint
    receiver_manager
        .write()
        .unwrap()
        .process_certified_dkg_message(dealer_addr)
        .unwrap();

    let mgr = receiver_manager.read().unwrap();
    // DKG: complaints and outputs keyed by dealer address
    assert!(
        mgr.complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Dkg(dealer_addr)),
        "Processing invalid message should create complaint"
    );
    assert!(
        !mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer_addr)),
        "Invalid message should not create dealer output"
    );
}

/// A store that tracks calls to store_dealer_message.
struct TrackingPublicMessagesStore {
    stored: std::sync::Mutex<HashMap<Address, avss::Message>>,
    rotation_stored: std::sync::Mutex<HashMap<Address, RotationMessages>>,
    store_count: Arc<AtomicUsize>,
}

impl TrackingPublicMessagesStore {
    fn new(store_count: Arc<AtomicUsize>) -> Self {
        Self {
            stored: std::sync::Mutex::new(HashMap::new()),
            rotation_stored: std::sync::Mutex::new(HashMap::new()),
            store_count,
        }
    }

    /// Pre-populate without incrementing counter (simulates data from before restart)
    fn pre_populate(&self, dealer: Address, message: avss::Message) {
        self.stored.lock().unwrap().insert(dealer, message);
    }
}

impl PublicMessagesStore for TrackingPublicMessagesStore {
    fn store_dealer_message(
        &self,
        _epoch: u64,
        dealer: &Address,
        message: &avss::Message,
    ) -> anyhow::Result<()> {
        self.store_count.fetch_add(1, Ordering::SeqCst);
        self.stored.lock().unwrap().insert(*dealer, message.clone());
        Ok(())
    }

    fn get_dealer_message(&self, _epoch: u64, dealer: &Address) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.stored.lock().unwrap().get(dealer).map(encoded))
    }

    fn list_all_dealer_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(self
            .stored
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, encoded(v)))
            .collect())
    }

    fn store_rotation_messages(
        &self,
        _epoch: u64,
        dealer: &Address,
        messages: &RotationMessages,
    ) -> anyhow::Result<()> {
        self.rotation_stored
            .lock()
            .unwrap()
            .insert(*dealer, messages.clone());
        Ok(())
    }

    fn get_rotation_messages(
        &self,
        _epoch: u64,
        dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self
            .rotation_stored
            .lock()
            .unwrap()
            .get(dealer)
            .map(encoded))
    }

    fn list_all_rotation_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(self
            .rotation_stored
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, encoded(v)))
            .collect())
    }

    fn store_avid_round_state(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
        _state: &AvidRoundState,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn get_avid_round_state(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn list_avid_round_states(&self, _batch_index: u32) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(vec![])
    }

    fn store_avid_held_echoes(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
        _held: &HeldAvidEchoes,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn get_avid_held_echoes(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn store_avid_dealer_builder(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _builder: &batch_avss_avid::AvssMessageBuilder,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn get_avid_dealer_builder(
        &self,
        _epoch: u64,
        _batch_index: u32,
    ) -> anyhow::Result<Option<batch_avss_avid::AvssMessageBuilder>> {
        Ok(None)
    }
}

/// A P2P channel that tracks retrieve_message calls.
struct TrackingP2PChannel {
    inner: MockP2PChannel,
    retrieve_count: Arc<AtomicUsize>,
}

impl TrackingP2PChannel {
    fn new(inner: MockP2PChannel, retrieve_count: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            retrieve_count,
        }
    }
}

#[async_trait::async_trait]
impl P2PChannel for TrackingP2PChannel {
    async fn send_messages(
        &self,
        recipient: &Address,
        request: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        self.inner.send_messages(recipient, request).await
    }

    async fn retrieve_messages(
        &self,
        party: &Address,
        request: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        self.retrieve_count.fetch_add(1, Ordering::SeqCst);
        self.inner.retrieve_messages(party, request).await
    }

    async fn complain(
        &self,
        party: &Address,
        request: &ComplainRequest,
        response_limit: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        self.inner.complain(party, request, response_limit).await
    }

    async fn get_public_mpc_output(
        &self,
        party: &Address,
        request: &GetPublicMpcOutputRequest,
        response_limit: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        self.inner
            .get_public_mpc_output(party, request, response_limit)
            .await
    }

    async fn get_partial_signatures(
        &self,
        _party: &Address,
        _request: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        unimplemented!("TrackingP2PChannel does not implement get_partial_signatures")
    }
}

#[tokio::test]
async fn test_restart_dealer_reuses_stored_message() {
    let mut rng = rand::thread_rng();
    let num_validators = 5;
    let setup = TestSetup::new(num_validators);

    // Simulate pre-restart: dealer 0 created and stored a message
    let original_dealer = setup.create_manager(0);
    let dealer_address = original_dealer.address;
    let original_message = original_dealer.create_dealer_message(&mut rng);
    let original_hash = Messages::Dkg(original_message.clone()).compute_hash();

    // Create tracking store with pre-populated message (simulating persistence)
    let store_count = Arc::new(AtomicUsize::new(0));
    let store = TrackingPublicMessagesStore::new(store_count.clone());
    store.pre_populate(dealer_address, original_message);

    // Simulate restart: create manager for same party with stored message
    let restarted_manager = setup.create_manager_with_store(0, Arc::new(store));

    // Verify message was loaded (storage returns raw message, loaded as Messages::Dkg)
    assert_eq!(restarted_manager.address, dealer_address);
    let loaded_raw = restarted_manager
        .current_dkg_messages
        .get(&dealer_address)
        .unwrap();
    assert_eq!(
        Messages::Dkg(loaded_raw.clone()).compute_hash(),
        original_hash
    );

    // Create other managers for P2P
    let other_managers: HashMap<_, _> = (1..num_validators)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let mock_p2p = MockP2PChannel::new(other_managers, dealer_address);
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());

    let restarted_manager = Arc::new(FairRwLock::new(restarted_manager));

    // Run run_as_dealer - should reuse stored message
    let result = MpcManager::run_dkg_as_dealer(
        &restarted_manager,
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await;
    assert!(result.is_ok());

    // Verify store_dealer_message was NOT called (message already existed)
    assert_eq!(
        store_count.load(Ordering::SeqCst),
        0,
        "store_dealer_message should not be called when message already exists"
    );

    // Verify the message in dkg_messages still has the same hash
    let final_raw = restarted_manager
        .read()
        .unwrap()
        .current_dkg_messages
        .get(&dealer_address)
        .unwrap()
        .clone();
    assert_eq!(
        Messages::Dkg(final_raw).compute_hash(),
        original_hash,
        "run_as_dealer should use the pre-stored message, not create a new one"
    );
}

#[tokio::test]
async fn test_restart_party_uses_stored_messages_without_retrieval() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[2, 2, 1, 1, 1]);

    // Create dealers with messages (simulating what happened before restart)
    let dealer1_addr = setup.address(0);
    let dealer1_mgr = setup.create_dealer_with_message(0, &mut rng);
    let dealer2_addr = setup.address(1);
    let dealer2_mgr = setup.create_dealer_with_message(1, &mut rng);

    // Extract raw avss::Message for storage
    let msg1 = dealer1_mgr
        .current_dkg_messages
        .get(&dealer1_addr)
        .unwrap()
        .clone();
    let msg2 = dealer2_mgr
        .current_dkg_messages
        .get(&dealer2_addr)
        .unwrap()
        .clone();

    // Create tracking store with pre-populated messages (simulating restart)
    let store_count = Arc::new(AtomicUsize::new(0));
    let store = TrackingPublicMessagesStore::new(store_count.clone());
    store.pre_populate(dealer1_addr, msg1.clone());
    store.pre_populate(dealer2_addr, msg2.clone());

    // Create party (validator 3) with pre-stored messages
    let party_addr = setup.address(3);
    let party_manager = setup.create_manager_with_store(3, Arc::new(store));

    // Verify messages were loaded on construction
    assert!(
        party_manager
            .current_dkg_messages
            .contains_key(&dealer1_addr),
        "dealer1 message should be loaded"
    );
    assert!(
        party_manager
            .current_dkg_messages
            .contains_key(&dealer2_addr),
        "dealer2 message should be loaded"
    );

    // Wrap messages for certificate creation (storage stores raw, but certs need wrapped)
    let msg1_wrapped = Messages::Dkg(msg1);
    let msg2_wrapped = Messages::Dkg(msg2);

    // Create certificates
    let epoch = setup.epoch();
    let signatures_1: Vec<MemberSignature> = (0..3)
        .map(|i| {
            let addr = setup.address(i);
            let messages_hash = msg1_wrapped.compute_hash();
            let dkg_message = DealerMessagesHash {
                dealer_address: dealer1_addr,
                messages_hash,
            };
            setup.signing_keys[i].sign(TEST_HASHI_ID, epoch, addr, &dkg_message)
        })
        .collect();

    let signatures_2: Vec<MemberSignature> = (0..3)
        .map(|i| {
            let addr = setup.address(i);
            let messages_hash = msg2_wrapped.compute_hash();
            let dkg_message = DealerMessagesHash {
                dealer_address: dealer2_addr,
                messages_hash,
            };
            setup.signing_keys[i].sign(TEST_HASHI_ID, epoch, addr, &dkg_message)
        })
        .collect();

    let cert1 =
        create_test_certificate(setup.committee(), &msg1_wrapped, dealer1_addr, signatures_1)
            .unwrap();
    let cert2 =
        create_test_certificate(setup.committee(), &msg2_wrapped, dealer2_addr, signatures_2)
            .unwrap();

    // Create tracking P2P channel to verify retrieve_message is NOT called
    let retrieve_count = Arc::new(AtomicUsize::new(0));
    let mut dealers = HashMap::new();
    dealers.insert(dealer1_addr, dealer1_mgr);
    dealers.insert(dealer2_addr, dealer2_mgr);
    let inner_p2p = MockP2PChannel::new(dealers, party_addr);
    let tracking_p2p = TrackingP2PChannel::new(inner_p2p, retrieve_count.clone());

    // Create mock TOB with certificates
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![
        CertificateV1::Dkg(cert1),
        CertificateV1::Dkg(cert2),
    ]);

    let party_manager = Arc::new(FairRwLock::new(party_manager));

    // Run as party
    let result = MpcManager::run_dkg_as_party(
        &party_manager,
        &tracking_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await;
    assert!(result.is_ok());

    // Verify retrieve_message was NOT called (messages were already in memory)
    assert_eq!(
        retrieve_count.load(Ordering::SeqCst),
        0,
        "retrieve_message should not be called when messages are pre-stored"
    );

    // Verify dealer outputs were created from stored messages
    // DKG: outputs keyed by dealer address
    let mgr = party_manager.read().unwrap();
    assert!(
        mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer1_addr)),
        "dealer1 output should be created"
    );
    assert!(
        mgr.dealer_outputs
            .contains_key(&DealerOutputsKey::Dkg(dealer2_addr)),
        "dealer2 output should be created"
    );
}

/// For rotation tests that provides a completed DKG setup.
struct RotationTestSetup {
    setup: TestSetup,
    certificates: BTreeMap<Address, CertificateV1>,
    dealer_messages: Vec<Messages>,
    dealer_indices: Vec<usize>,
}

impl RotationTestSetup {
    /// Creates a rotation test setup with weighted validators and completed DKG.
    /// Uses weights [30, 20, 40, 10, 20] (total = 120, max_faulty = floor(120*3333/10000) = 39,
    /// threshold = 120 - 2*39 = 42). Weights are scaled x10 so `t` is ~35% of W rather than the
    /// 50% a 12-weight committee forces: `t = W - 2f` with `t > f` pins `f <= ceil(W/3) - 1`, so
    /// small committees get a disproportionately large threshold.
    /// Dealers are validators 0, 1, 2, 4 (total weight = 110 >= threshold + max_faulty = 81).
    fn new() -> Self {
        let mut rng = rand::thread_rng();
        let weights = [30, 20, 40, 10, 20];
        let setup = TestSetup::with_weights(&weights);

        let dealer_indices = vec![0usize, 1, 2, 4];
        let mut dealer_managers: Vec<_> = dealer_indices
            .iter()
            .map(|&i| setup.create_manager(i))
            .collect();

        // Each dealer creates a message and wraps it
        let dealer_messages: Vec<_> = dealer_managers
            .iter()
            .map(|dm| {
                let message = dm.create_dealer_message(&mut rng);
                Messages::Dkg(message)
            })
            .collect();

        // Create certificates by collecting signatures (BTreeMap for deterministic order)
        let mut certificates = BTreeMap::new();
        for (i, messages) in dealer_messages.iter().enumerate() {
            let dealer_address = dealer_managers[i].address;

            let validator_signatures = vec![
                receive_dealer_messages(&mut dealer_managers[0], messages, dealer_address).unwrap(),
                receive_dealer_messages(&mut dealer_managers[1], messages, dealer_address).unwrap(),
            ];

            let cert = create_test_certificate(
                setup.committee(),
                messages,
                dealer_address,
                validator_signatures,
            )
            .unwrap();

            certificates.insert(dealer_address, CertificateV1::Dkg(cert));
        }

        Self {
            setup,
            certificates,
            dealer_messages,
            dealer_indices,
        }
    }

    fn shrink_to_next_epoch(&mut self, departing_idx: usize) -> u64 {
        let dkg_epoch = self.setup.committee_set.epoch();
        let target_epoch = dkg_epoch + 1;
        let departing = self.setup.address(departing_idx);
        let mut remaining = self.setup.committee_set.committees()[&dkg_epoch]
            .members()
            .to_vec();
        remaining.retain(|m| m.validator_address() != departing);
        assert!(
            remaining.len() + 1
                == self.setup.committee_set.committees()[&dkg_epoch]
                    .members()
                    .len(),
            "departing_idx must be in the DKG committee"
        );
        self.setup.committee_set.committees_mut().insert(
            target_epoch,
            Committee::new(
                remaining,
                target_epoch,
                TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
                TEST_MAX_FAULTY_IN_BASIS_POINTS,
            )
            .into(),
        );
        self.setup.committee_set.set_epoch(target_epoch);
        target_epoch
    }

    fn rotation_manager_at_target(
        &self,
        index: usize,
        dkg_output: MpcOutput,
        store: Arc<dyn PublicMessagesStore>,
    ) -> MpcManager {
        let target_epoch = self.setup.committee_set.epoch();
        let address = self.setup.address(index);
        let in_target = self.setup.committee_set.committees()[&target_epoch]
            .index_of(&address)
            .is_some();
        let mut manager = MpcManager::new(
            address,
            &self.setup.committee_set,
            target_epoch,
            ProtocolType::KeyRotation,
            in_target.then(|| self.setup.encryption_keys[index].clone()),
            Some(self.setup.encryption_keys[index].clone()),
            in_target.then(|| self.setup.signing_keys[index].duplicate()),
            store,
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None,
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .unwrap();
        manager.set_previous_output(dkg_output);
        manager
    }

    fn certificates(&self) -> Vec<VerifiedCertificateV1> {
        self.certificates
            .values()
            .cloned()
            .map(VerifiedCertificateV1::new_unchecked)
            .collect()
    }

    fn threshold_dealer_addresses(&self) -> Vec<Address> {
        let committee = self.setup.committee();
        let (nodes, threshold, _max_faulty) =
            build_reduced_nodes(committee, TEST_WEIGHT_DIVISOR, TEST_CHAIN_ID).unwrap();
        let mut result = Vec::new();
        let mut weight_sum = 0u16;
        for addr in self.certificates.keys() {
            if weight_sum >= threshold {
                break;
            }
            let party_id = committee.index_of(addr).unwrap() as u16;
            weight_sum += nodes.weight_of(party_id).unwrap();
            result.push(*addr);
        }
        result
    }

    fn switch_to_rotation(&self, manager: &mut MpcManager) {
        manager.protocol_type = ProtocolType::KeyRotation;
    }

    fn install_previous_committee(&self, manager: &mut MpcManager) {
        let previous_committee = self
            .setup
            .committee_set
            .committees()
            .range(..self.setup.committee_set.epoch())
            .next_back()
            .map(|(_, c)| c.clone());
        if let Some(ref prev) = previous_committee {
            let (nodes, threshold, _max_faulty) =
                build_reduced_nodes(prev, TEST_WEIGHT_DIVISOR, TEST_CHAIN_ID).unwrap();
            manager.previous_nodes = Some(nodes);
            manager.previous_reconfig_output_threshold = Some(threshold);
            manager.previous_reconfig_input_threshold = Some(threshold);
        }
        manager.previous_committee = previous_committee;
        // Tests reuse the same key across epochs.
        manager.previous_encryption_key = Some(manager.encryption_key().unwrap().clone());
    }

    /// Creates a manager that has completed DKG and is ready for rotation.
    fn create_receiver_with_completed_dkg(&self, receiver_index: usize) -> (MpcManager, MpcOutput) {
        let mut receiver_manager = self.setup.create_manager(receiver_index);

        // Process all dealer messages
        for (i, message) in self.dealer_messages.iter().enumerate() {
            let dealer_address = self.setup.address(self.dealer_indices[i]);
            receive_dealer_messages(&mut receiver_manager, message, dealer_address).unwrap();
        }

        // Complete DKG
        let dkg_output = receiver_manager
            .complete_dkg(self.threshold_dealer_addresses().into_iter())
            .unwrap();

        // Clear DKG state to prepare for rotation (new committee formation)
        receiver_manager.current_dkg_messages.clear();
        receiver_manager.dealer_outputs.clear();
        receiver_manager.complaints_to_process.clear();
        receiver_manager.message_responses.clear();
        self.install_previous_committee(&mut receiver_manager);
        self.switch_to_rotation(&mut receiver_manager);

        (receiver_manager, dkg_output)
    }

    /// Creates a manager with InMemoryPublicMessagesStore and completed DKG.
    /// The store contains all dealer messages for later reconstruction.
    /// The manager is ready for rotation (outputs cleared after DKG completion).
    fn create_receiver_with_memory_store(&self, receiver_index: usize) -> (MpcManager, MpcOutput) {
        let mut receiver_manager = self.setup.create_manager_with_store(
            receiver_index,
            Arc::new(InMemoryPublicMessagesStore::new()),
        );

        // Process all dealer messages
        for (i, message) in self.dealer_messages.iter().enumerate() {
            let dealer_address = self.setup.address(self.dealer_indices[i]);
            receive_dealer_messages(&mut receiver_manager, message, dealer_address).unwrap();
        }

        // Complete DKG
        let dkg_output = receiver_manager
            .complete_dkg(self.threshold_dealer_addresses().into_iter())
            .unwrap();

        // Clear DKG state to prepare for rotation (new committee formation)
        receiver_manager.current_dkg_messages.clear();
        receiver_manager.dealer_outputs.clear();
        receiver_manager.complaints_to_process.clear();
        receiver_manager.message_responses.clear();
        self.install_previous_committee(&mut receiver_manager);
        self.switch_to_rotation(&mut receiver_manager);

        (receiver_manager, dkg_output)
    }

    /// Creates a rotation dealer that has completed DKG and generates rotation messages.
    /// The manager is ready for rotation (outputs cleared after DKG completion).
    fn create_rotation_dealer(&self, dealer_index: usize) -> (MpcManager, MpcOutput, Messages) {
        let mut rng = rand::thread_rng();
        let mut dealer_manager = self.setup.create_manager(dealer_index);

        // Process all dealer messages
        for (i, message) in self.dealer_messages.iter().enumerate() {
            let dealer_address = self.setup.address(self.dealer_indices[i]);
            receive_dealer_messages(&mut dealer_manager, message, dealer_address).unwrap();
        }

        // Complete DKG
        let dkg_output = dealer_manager
            .complete_dkg(self.threshold_dealer_addresses().into_iter())
            .unwrap();

        // Clear DKG state to prepare for rotation (new committee formation)
        dealer_manager.current_dkg_messages.clear();
        dealer_manager.dealer_outputs.clear();
        dealer_manager.complaints_to_process.clear();
        dealer_manager.message_responses.clear();
        self.install_previous_committee(&mut dealer_manager);
        self.switch_to_rotation(&mut dealer_manager);

        // Create rotation messages and store for reuse
        let msgs = dealer_manager.create_rotation_messages(&dkg_output, &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());
        let dealer_address = self.setup.address(dealer_index);
        dealer_manager
            .current_rotation_messages
            .insert(dealer_address, msgs);

        (dealer_manager, dkg_output, rotation_messages)
    }

    /// Creates a rotation dealer with InMemoryPublicMessagesStore.
    /// The manager is ready for rotation (outputs cleared after DKG completion).
    fn create_rotation_dealer_with_memory_store(
        &self,
        dealer_index: usize,
    ) -> (MpcManager, MpcOutput, Messages) {
        let mut rng = rand::thread_rng();
        let mut dealer_manager = self
            .setup
            .create_manager_with_store(dealer_index, Arc::new(InMemoryPublicMessagesStore::new()));

        // Process all dealer messages
        for (i, message) in self.dealer_messages.iter().enumerate() {
            let dealer_address = self.setup.address(self.dealer_indices[i]);
            receive_dealer_messages(&mut dealer_manager, message, dealer_address).unwrap();
        }

        // Complete DKG
        let dkg_output = dealer_manager
            .complete_dkg(self.threshold_dealer_addresses().into_iter())
            .unwrap();

        // Clear DKG state to prepare for rotation (new committee formation)
        dealer_manager.current_dkg_messages.clear();
        dealer_manager.dealer_outputs.clear();
        dealer_manager.complaints_to_process.clear();
        dealer_manager.message_responses.clear();
        self.install_previous_committee(&mut dealer_manager);
        self.switch_to_rotation(&mut dealer_manager);

        // Create rotation messages and store for reuse
        let msgs = dealer_manager.create_rotation_messages(&dkg_output, &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());
        let dealer_address = self.setup.address(dealer_index);
        dealer_manager
            .current_rotation_messages
            .insert(dealer_address, msgs);

        (dealer_manager, dkg_output, rotation_messages)
    }
}

#[test]
fn test_send_messages_does_not_persist_a_batch_with_a_foreign_share_index() {
    let rotation_setup = RotationTestSetup::new();

    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer_with_memory_store(0);
    let dealer_addr = rotation_setup.setup.address(0);

    let (mut receiver_manager, receiver_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(1);
    receiver_manager.set_previous_output(receiver_dkg_output);

    let attacker_addr = rotation_setup.setup.address(3);
    assert_ne!(attacker_addr, dealer_addr);

    let request = SendMessagesRequest {
        messages: rotation_messages,
    };
    let err = match receiver_manager.handle_send_messages_request(attacker_addr, &request) {
        Ok(_) => panic!("must reject a batch whose share indices belong to another dealer"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("does not belong to dealer"),
        "sanity check only; this string predates the fix. got: {err}"
    );

    assert!(
        !receiver_manager
            .current_rotation_messages
            .contains_key(&attacker_addr),
        "a rejected batch must not remain in memory"
    );
    let epoch = receiver_manager.mpc_config.epoch;
    assert!(
        receiver_manager
            .public_messages_store
            .get_rotation_messages(epoch, &attacker_addr)
            .unwrap()
            .is_none(),
        "a rejected batch must not be persisted"
    );
}

#[test]
fn test_try_sign_rotation_messages_all_or_nothing() {
    let rotation_setup = RotationTestSetup::new();

    // Create receiver (party 2 with weight=40)
    let (mut receiver_manager, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(2);

    // Create rotation dealer (party 0 with weight=30)
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(0);
    let rotation_dealer_addr = rotation_setup.setup.address(0);

    // Test 1: Happy path - all valid messages should succeed
    let rotation_outputs_before = receiver_manager.dealer_outputs.len();
    let result = receiver_manager.try_sign_rotation_messages(
        &receiver_dkg_output,
        rotation_dealer_addr,
        &rotation_messages,
    );

    assert!(result.is_ok(), "All valid messages should succeed");
    let signature = result.unwrap();
    assert!(
        !signature.as_ref().is_empty(),
        "Should return valid signature"
    );

    // Get the rotation messages map from the enum
    let rotation_map = match &rotation_messages {
        Messages::Rotation(map) => map,
        Messages::Dkg(_) | Messages::NonceGenerationAvid(_) | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected rotation messages")
        }
    };

    // Verify outputs were stored (rotation_dealer has weight=30, so creates 30 rotation messages)
    let rotation_outputs_after = receiver_manager.dealer_outputs.len();
    assert_eq!(
        rotation_outputs_after - rotation_outputs_before,
        rotation_map.len(),
        "All rotation outputs should be stored"
    );

    // Test 2: Failure path - one invalid message in bundle should reject everything
    // Create a separate receiver to test failure case
    let (mut receiver_manager2, receiver2_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(2);

    // Tamper with one message in the bundle to make it invalid
    // We swap the messages between two share indices to make the commitment check fail.
    // The commitment for share_index X won't match the message created for share_index Y.
    let tampered_messages = if rotation_map.len() >= 2 {
        // Get two share indices and their messages
        let mut iter = rotation_map.iter();
        let (&idx1, msg1) = iter.next().unwrap();
        let (&idx2, msg2) = iter.next().unwrap();
        // Swap: idx1 now maps to msg2, idx2 now maps to msg1
        let mut tampered: BTreeMap<ShareIndex, avss::Message> = rotation_map
            .iter()
            .filter(|(idx, _)| **idx != idx1 && **idx != idx2)
            .map(|(&idx, msg)| (idx, msg.clone()))
            .collect();
        tampered.insert(idx1, msg2.clone());
        tampered.insert(idx2, msg1.clone());
        Messages::Rotation(tampered)
    } else if !rotation_map.is_empty() {
        // If only one message, use a non-existent share index
        let (&_orig_idx, msg) = rotation_map.iter().next().unwrap();
        let mut tampered: BTreeMap<ShareIndex, avss::Message> = BTreeMap::new();
        tampered.insert(std::num::NonZeroU16::new(9999).unwrap(), msg.clone());
        Messages::Rotation(tampered)
    } else {
        rotation_messages.clone()
    };

    let rotation_outputs_before = receiver_manager2.dealer_outputs.len();
    let result = receiver_manager2.try_sign_rotation_messages(
        &receiver2_dkg_output,
        rotation_dealer_addr,
        &tampered_messages,
    );

    // Should fail due to invalid message
    assert!(
        result.is_err(),
        "Should fail when any message in bundle is invalid"
    );

    // Verify NO outputs were stored (all-or-nothing semantics)
    let rotation_outputs_after = receiver_manager2.dealer_outputs.len();
    assert_eq!(
        rotation_outputs_before, rotation_outputs_after,
        "No rotation outputs should be stored when any message fails"
    );
}

#[test]
fn try_sign_rotation_messages_rejects_a_share_with_no_previous_commitment() {
    let rotation_setup = RotationTestSetup::new();
    let (mut receiver_manager, mut receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(2);
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(0);
    let rotation_dealer_addr = rotation_setup.setup.address(0);

    let Messages::Rotation(rotation_map) = &rotation_messages else {
        panic!("Expected rotation messages")
    };
    let dealt_index = *rotation_map
        .keys()
        .next()
        .expect("dealer deals at least one share");
    assert!(
        receiver_dkg_output
            .commitments
            .remove(&dealt_index)
            .is_some()
    );

    let result = receiver_manager.try_sign_rotation_messages(
        &receiver_dkg_output,
        rotation_dealer_addr,
        &rotation_messages,
    );

    assert!(
        matches!(result, Err(MpcError::InvalidConfig(_))),
        "a dealt share with no previous-epoch commitment must be rejected, got {result:?}"
    );
}

#[test]
fn test_try_sign_rotation_messages_re_acks_identical_re_deal() {
    let rotation_setup = RotationTestSetup::new();
    let (mut receiver_manager, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(2);
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(0);
    let rotation_dealer_addr = rotation_setup.setup.address(0);

    let first = receiver_manager
        .try_sign_rotation_messages(
            &receiver_dkg_output,
            rotation_dealer_addr,
            &rotation_messages,
        )
        .expect("first call should succeed");

    let second = receiver_manager
        .try_sign_rotation_messages(
            &receiver_dkg_output,
            rotation_dealer_addr,
            &rotation_messages,
        )
        .expect("identical re-deal should be re-acked, not rejected");

    assert_eq!(
        first.as_ref(),
        second.as_ref(),
        "re-ack must return the same signature",
    );
}

#[test]
fn test_try_sign_rotation_messages_rejects_differing_re_deal() {
    let rotation_setup = RotationTestSetup::new();
    let (mut receiver_manager, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(2);
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(0);
    let rotation_dealer_addr = rotation_setup.setup.address(0);

    receiver_manager
        .try_sign_rotation_messages(
            &receiver_dkg_output,
            rotation_dealer_addr,
            &rotation_messages,
        )
        .expect("first call should succeed");

    let (_, _, other_messages) = rotation_setup.create_rotation_dealer(1);
    let result = receiver_manager.try_sign_rotation_messages(
        &receiver_dkg_output,
        rotation_dealer_addr,
        &other_messages,
    );

    match result {
        Err(MpcError::InvalidMessage { reason, .. }) => {
            assert!(
                reason.contains("differs from the previously acked batch"),
                "unexpected reason: {reason}",
            );
        }
        other => panic!("expected InvalidMessage rejecting the differing batch, got: {other:?}"),
    }
}

#[test]
fn test_try_sign_rotation_messages_re_acks_after_restart() {
    let rotation_setup = RotationTestSetup::new();
    let (mut receiver_manager, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(2);
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(0);
    let rotation_dealer_addr = rotation_setup.setup.address(0);

    let first = receiver_manager
        .try_sign_rotation_messages(
            &receiver_dkg_output,
            rotation_dealer_addr,
            &rotation_messages,
        )
        .expect("first call should succeed");

    // Simulate a restart
    receiver_manager.dealer_outputs.clear();
    receiver_manager.rotation_ack_signatures.clear();

    let after_restart = receiver_manager
        .try_sign_rotation_messages(
            &receiver_dkg_output,
            rotation_dealer_addr,
            &rotation_messages,
        )
        .expect("re-ack after restart should succeed");

    assert_eq!(
        first.as_ref(),
        after_restart.as_ref(),
        "ack must be identical across a restart",
    );
}

#[test]
fn test_try_sign_rotation_messages_rejects_wrong_dealer_share_index() {
    let rotation_setup = RotationTestSetup::new();

    // Create receiver (party 2 with weight=40)
    let (mut receiver_manager, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(2);

    // Create rotation dealer (party 0 with weight=30, owns share indices 1..=30)
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(0);
    let rotation_dealer_addr = rotation_setup.setup.address(0);

    // Tamper with bundle: add a message with a share_index that belongs to party 2 (index 51)
    let rotation_map = match &rotation_messages {
        Messages::Rotation(map) => map.clone(),
        Messages::Dkg(_) | Messages::NonceGenerationAvid(_) | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected rotation messages")
        }
    };
    let stolen_share_index = std::num::NonZeroU16::new(51).unwrap(); // Belongs to party 2, not party 0
    // Use any message as the content - the validation will fail on share_index ownership
    let any_message = rotation_map.iter().next().unwrap().1.clone();
    let mut tampered_map = rotation_map.clone();
    tampered_map.insert(stolen_share_index, any_message);
    let tampered_messages = Messages::Rotation(tampered_map);

    let result = receiver_manager.try_sign_rotation_messages(
        &receiver_dkg_output,
        rotation_dealer_addr,
        &tampered_messages,
    );

    assert!(
        result.is_err(),
        "Should reject share index not belonging to dealer"
    );
    let err = result.unwrap_err();
    match err {
        MpcError::InvalidMessage { reason, .. } => {
            assert!(
                reason.contains("does not belong to dealer"),
                "Error should mention share doesn't belong to dealer: {}",
                reason
            );
        }
        _ => panic!("Expected InvalidMessage error, got: {:?}", err),
    }

    // Verify no outputs were stored (all-or-nothing semantics)
    assert!(
        receiver_manager.dealer_outputs.is_empty(),
        "No rotation outputs should be stored when validation fails"
    );
}

#[tokio::test(start_paused = true)]
async fn test_run_key_rotation_as_dealer_reports_a_shortfall() {
    let rotation_setup = RotationTestSetup::new();
    let (dealer_manager, previous, _) = rotation_setup.create_rotation_dealer_with_memory_store(0);
    let dealer = Arc::new(FairRwLock::new(dealer_manager));

    let failing_p2p = FailingP2PChannel {
        retrieved_from: Default::default(),
        error_message: "network error".to_string(),
    };
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());
    let metrics = test_metrics();

    let result = MpcManager::run_key_rotation_as_dealer(
        &dealer,
        &previous,
        &failing_p2p,
        &mut mock_tob,
        &metrics,
    )
    .await;

    let err = result.unwrap_err();
    assert!(
        matches!(
            err,
            MpcError::NotEnoughApprovals {
                needed: 60,
                got: 25
            }
        ),
        "reduced weights give t+f=60 against dealer 0's own reduced weight of 25, got {err:?}"
    );
    assert_eq!(mock_tob.published_count(), 0);
    assert_eq!(
        metrics
            .mpc_dealer_cert_shortfall_total
            .with_label_values(&[crate::metrics::MPC_LABEL_KEY_ROTATION])
            .get(),
        1
    );
}

#[tokio::test]
async fn test_departing_dealer_deals_into_the_rotation_that_removes_it() {
    let mut rotation_setup = RotationTestSetup::new();
    let departing_idx = 4;
    let departing_addr = rotation_setup.setup.address(departing_idx);

    let mut dkg: Vec<(MpcOutput, Arc<dyn PublicMessagesStore>)> = Vec::new();
    for i in 0..5 {
        let (manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        dkg.push((output, Arc::clone(&manager.public_messages_store)));
    }

    rotation_setup.shrink_to_next_epoch(departing_idx);

    let mut peers = HashMap::new();
    for (i, (output, store)) in dkg.iter().enumerate().take(departing_idx) {
        let manager =
            rotation_setup.rotation_manager_at_target(i, output.clone(), Arc::clone(store));
        assert!(manager.is_committee_member());
        peers.insert(rotation_setup.setup.address(i), manager);
    }

    let (departing_output, departing_store) = dkg[departing_idx].clone();
    let departing =
        rotation_setup.rotation_manager_at_target(departing_idx, departing_output, departing_store);
    assert!(!departing.is_committee_member());
    assert!(departing.is_previous_committee_member());
    let departing = Arc::new(FairRwLock::new(departing));

    let mock_p2p = MockP2PChannel::new(peers, departing_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());
    let mut captured_previous = false;

    let outcome = MpcManager::run_key_rotation(
        &departing,
        &rotation_setup.certificates(),
        &[],
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
        |epoch, output| {
            let manager = departing
                .try_write()
                .expect("callback must run outside the lock");
            assert_eq!(epoch, manager.previous_epoch);
            assert!(manager.previous_output().is_some());
            assert!(!output.key_shares.shares.is_empty());
            captured_previous = true;
        },
    )
    .await
    .expect("a departing node must be able to deal into the rotation that removes it");
    assert!(captured_previous);

    assert!(
        matches!(outcome, ReconfigOutcome::Dealt),
        "expected the departing node to deal, got {outcome:?}"
    );
    assert_eq!(
        mock_tob.published_count(),
        1,
        "dealing means a published rotation certificate, not just a clean return"
    );
    assert!(
        departing.read().unwrap().current_output().is_none(),
        "a dealer-only run holds no share of the new key"
    );
}

#[tokio::test]
async fn test_departing_dealer_surfaces_a_failed_deal_instead_of_reporting_success() {
    let mut rotation_setup = RotationTestSetup::new();
    let departing_idx = 4;
    let departing_addr = rotation_setup.setup.address(departing_idx);

    let (member_view, dkg_output) = rotation_setup.create_receiver_with_memory_store(departing_idx);
    rotation_setup.shrink_to_next_epoch(departing_idx);

    let departing = rotation_setup.rotation_manager_at_target(
        departing_idx,
        dkg_output,
        Arc::clone(&member_view.public_messages_store),
    );
    let departing = Arc::new(FairRwLock::new(departing));

    let mock_p2p = MockP2PChannel::new(HashMap::new(), departing_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());
    let mut captured_previous = false;

    let outcome = MpcManager::run_key_rotation(
        &departing,
        &rotation_setup.certificates(),
        &[],
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
        |epoch, output| {
            assert_eq!(epoch, departing.read().unwrap().previous_epoch);
            assert!(!output.key_shares.shares.is_empty());
            captured_previous = true;
        },
    )
    .await;
    assert!(
        captured_previous,
        "capture must precede a later failed deal"
    );

    assert!(
        matches!(outcome, Err(MpcError::NotEnoughApprovals { .. })),
        "a dealer-only run must surface its failure so the caller retries, got {outcome:?}"
    );
    assert_eq!(mock_tob.published_count(), 0);
}

#[tokio::test]
async fn test_departing_dealer_retries_a_failed_reconstruction_instead_of_parking() {
    let mut rotation_setup = RotationTestSetup::new();
    let departing_idx = 4;
    let departing_addr = rotation_setup.setup.address(departing_idx);

    let mut dkg: Vec<(MpcOutput, Arc<dyn PublicMessagesStore>)> = Vec::new();
    for i in 0..5 {
        let (manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        dkg.push((output, Arc::clone(&manager.public_messages_store)));
    }
    rotation_setup.shrink_to_next_epoch(departing_idx);

    let mut peers = HashMap::new();
    for (i, (output, store)) in dkg.iter().enumerate().take(departing_idx) {
        let manager =
            rotation_setup.rotation_manager_at_target(i, output.clone(), Arc::clone(store));
        peers.insert(rotation_setup.setup.address(i), manager);
    }

    let (departing_output, departing_store) = dkg[departing_idx].clone();
    let departing = Arc::new(FairRwLock::new(rotation_setup.rotation_manager_at_target(
        departing_idx,
        departing_output,
        departing_store,
    )));

    let mock_p2p = MockP2PChannel::new(peers, departing_addr);

    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());
    let as_dealer_only = MpcManager::run_key_rotation(
        &departing,
        &[],
        &[],
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
        |_, _| panic!("failed predecessor preparation must not invoke capture"),
    )
    .await;
    assert!(
        as_dealer_only.is_err(),
        "a failed reconstruction must surface so the caller retries: {as_dealer_only:?}"
    );

    let (fallback, _) = MpcManager::prepare_previous_output(
        &departing,
        &[],
        &[],
        &mock_p2p,
        &test_metrics(),
        RotationRole::DealerAndParty,
    )
    .await
    .expect("the party path still falls back to the public-only output");
    assert!(fallback.key_shares.shares.is_empty());
}

#[tokio::test]
async fn test_run_key_rotation() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    // RotationTestSetup uses weights [30, 20, 40, 10, 20] (total = 120, f = 39, threshold = 42)
    // Dealers are validators 0, 1, 2, 4

    // Create test_manager (validator 0, weight=30) with memory store for message retrieval
    let (mut test_manager, test_dkg_output, _) =
        rotation_setup.create_rotation_dealer_with_memory_store(0);
    let test_addr = rotation_setup.setup.address(0);
    // In this test, DKG was done at epoch 100 (current epoch). The constructor's
    // post-rotation scan finds the immediate predecessor at 99, but
    // reconstruction needs the epoch at which DKG messages were actually
    // created (100), so override.
    test_manager.previous_epoch = rotation_setup.setup.epoch();
    test_manager.set_previous_output(test_dkg_output.clone());
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    // Create other managers for MockP2PChannel (validators 1-4)
    let mut other_managers_map = HashMap::new();
    for i in 1..5 {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.set_previous_output(output);
        other_managers_map.insert(rotation_setup.setup.address(i), manager);
    }
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    // Create rotation certificates covering < threshold share indices
    // so test_manager must run as dealer.
    // Validator 2 has weight=40 (40 share indices), which is < threshold (42).
    let mut rotation_certificates = Vec::new();
    {
        let mut other_managers = mock_p2p.managers.lock().unwrap();
        let validator_idx = 2; // weight = 40, just under the threshold of 42
        let addr = rotation_setup.setup.address(validator_idx);

        // First, get the data we need from manager 3
        let (rotation_messages, own_sig, epoch, _prev_output_3) = {
            let manager = other_managers.get_mut(&addr).unwrap();
            let prev_output = manager.previous_output().cloned().unwrap();
            let msgs = manager.create_rotation_messages(&prev_output, &mut rng);
            let rotation_messages = Messages::Rotation(msgs.clone());
            manager.current_rotation_messages.insert(addr, msgs);
            let own_sig = manager
                .try_sign_rotation_messages(&prev_output, addr, &rotation_messages)
                .unwrap();
            let epoch = manager.mpc_config.epoch;
            (rotation_messages, own_sig, epoch, prev_output)
        };

        // Sign with enough peers to clear the t+f quorum the reader-side check
        // enforces — the dealer's own weight of 1 is far below it. This is
        // about who signs, not which share indices the dealer covers, which is
        // what the test is exercising.
        let mut signatures = vec![MemberSignature::new(epoch, addr, own_sig)];
        for other_validator_idx in [1, 3, 4] {
            let other_addr = rotation_setup.setup.address(other_validator_idx);
            let other_manager = other_managers.get_mut(&other_addr).unwrap();
            let other_prev_output = other_manager.previous_output().cloned().unwrap();
            if let Messages::Rotation(ref msgs) = rotation_messages {
                other_manager
                    .current_rotation_messages
                    .insert(addr, msgs.clone());
            }
            let other_sig = other_manager
                .try_sign_rotation_messages(&other_prev_output, addr, &rotation_messages)
                .unwrap();
            signatures.push(MemberSignature::new(epoch, other_addr, other_sig));
        }

        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &rotation_messages,
            addr,
            signatures,
        )
        .unwrap();
        rotation_certificates.push(CertificateV1::Rotation(cert));
    }

    // Create mock TOB with rotation certificates
    let mut mock_tob = MockOrderedBroadcastChannel::new(rotation_certificates);

    let mut captured_previous = false;
    // Run key rotation
    let new_output = MpcManager::run_key_rotation(
        &test_manager,
        &rotation_setup.certificates(),
        &[],
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
        |epoch, output| {
            let manager = test_manager
                .try_write()
                .expect("callback must run outside the lock");
            assert_eq!(epoch, manager.previous_epoch);
            assert_eq!(output.threshold, test_dkg_output.threshold);
            assert_eq!(
                bcs::to_bytes(&output.key_shares).unwrap(),
                bcs::to_bytes(&test_dkg_output.key_shares).unwrap()
            );
            captured_previous = true;
        },
    )
    .await
    .unwrap()
    .into_output()
    .unwrap();
    assert!(captured_previous);

    assert_eq!(
        new_output.key_shares.shares.len(),
        25,
        "Should have shares equal to validator weight"
    );

    assert_eq!(
        new_output.threshold, test_dkg_output.threshold,
        "Threshold should be preserved after rotation"
    );

    assert_eq!(
        new_output.public_key, test_dkg_output.public_key,
        "Public key should be preserved after rotation"
    );

    assert_eq!(
        new_output.commitments.len(),
        100,
        "Should have commitments for all share indices"
    );

    let published = mock_tob.published.lock().unwrap();
    assert_eq!(
        published.len(),
        1,
        "Test manager should have published one rotation certificate"
    );
    match &published[0] {
        CertificateV1::Rotation(m) => {
            assert_eq!(
                m.message().dealer_address,
                test_addr,
                "Published certificate should be from test manager"
            );
        }
        _ => panic!("Expected rotation certificate"),
    }
}

#[tokio::test]
async fn test_run_key_rotation_skips_dealer_phase() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    // RotationTestSetup uses weights [30, 20, 40, 10, 20] (total = 120, threshold = 42)

    // Create test_manager (validator 0, weight=30) with memory store
    let (mut test_manager, test_dkg_output, _) =
        rotation_setup.create_rotation_dealer_with_memory_store(0);
    let test_addr = rotation_setup.setup.address(0);
    test_manager.previous_epoch = rotation_setup.setup.epoch();
    test_manager.set_previous_output(test_dkg_output.clone());
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    // Create other managers for MockP2PChannel (validators 1-4)
    let mut other_managers_map = HashMap::new();
    for i in 1..5 {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.set_previous_output(output);
        other_managers_map.insert(rotation_setup.setup.address(i), manager);
    }
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    // Create rotation certificates from validators 2 (weight=40) and 3 (weight=10).
    // Combined 50 share indices >= threshold (42) for the party phase.
    let mut rotation_certificates = Vec::new();
    {
        let mut other_managers = mock_p2p.managers.lock().unwrap();
        for &validator_idx in &[2, 3] {
            let addr = rotation_setup.setup.address(validator_idx);

            let (rotation_messages, own_sig, epoch) = {
                let manager = other_managers.get_mut(&addr).unwrap();
                let prev_output = manager.previous_output().cloned().unwrap();
                let msgs = manager.create_rotation_messages(&prev_output, &mut rng);
                let rotation_messages = Messages::Rotation(msgs.clone());
                manager.current_rotation_messages.insert(addr, msgs.clone());
                // Simulate RPC delivery: test_manager (validator 0) needs to
                // know about this dealer's messages so the dealer skip check
                // counts them under the robust filter (which excludes
                // dealers with empty rotation messages).
                test_manager
                    .write()
                    .unwrap()
                    .current_rotation_messages
                    .insert(addr, msgs);
                let own_sig = manager
                    .try_sign_rotation_messages(&prev_output, addr, &rotation_messages)
                    .unwrap();
                (rotation_messages, own_sig, manager.mpc_config.epoch)
            };

            let mut signatures = vec![MemberSignature::new(epoch, addr, own_sig)];
            for signer_idx in [1, 2, 3, 4] {
                let signer_addr = rotation_setup.setup.address(signer_idx);
                if signer_addr == addr {
                    continue;
                }
                let signer = other_managers.get_mut(&signer_addr).unwrap();
                let signer_prev = signer.previous_output().cloned().unwrap();
                if let Messages::Rotation(ref msgs) = rotation_messages {
                    signer.current_rotation_messages.insert(addr, msgs.clone());
                }
                let signer_sig = signer
                    .try_sign_rotation_messages(&signer_prev, addr, &rotation_messages)
                    .unwrap();
                signatures.push(MemberSignature::new(epoch, signer_addr, signer_sig));
            }

            let cert = create_rotation_test_certificate(
                rotation_setup.setup.committee(),
                &rotation_messages,
                addr,
                signatures,
            )
            .unwrap();
            rotation_certificates.push(CertificateV1::Rotation(cert));
        }
    }

    // 2 certs from validators 2 (weight=40) and 3 (weight=10).
    // certified_dealers() returns their addresses; run_key_rotation computes
    // weight using previous_committee: 40+10 = 50 >= threshold (42), so dealer skips.
    let mut mock_tob = MockOrderedBroadcastChannel::new(rotation_certificates);

    let new_output = MpcManager::run_key_rotation(
        &test_manager,
        &rotation_setup.certificates(),
        &[],
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
        |_, _| {},
    )
    .await
    .unwrap()
    .into_output()
    .unwrap();

    // Verify dealer did NOT publish (skipped)
    assert_eq!(
        mock_tob.published_count(),
        0,
        "Rotation dealer should be skipped when existing_weight >= threshold"
    );

    // Verify rotation completed successfully via party phase only
    assert_eq!(new_output.key_shares.shares.len(), 25);
    assert_eq!(new_output.public_key, test_dkg_output.public_key);
}

#[tokio::test]
async fn test_run_key_rotation_excludes_empty_messages_from_share_count() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    // weights [30, 20, 40, 10, 20] (total = 120, threshold = 42)

    let (mut test_manager, test_dkg_output, _) =
        rotation_setup.create_rotation_dealer_with_memory_store(0);
    let test_addr = rotation_setup.setup.address(0);
    test_manager.previous_epoch = rotation_setup.setup.epoch();
    test_manager.set_previous_output(test_dkg_output.clone());

    let mut other_managers_map = HashMap::new();
    for i in 1..5 {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.set_previous_output(output);
        other_managers_map.insert(rotation_setup.setup.address(i), manager);
    }
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    let validator_2_addr = rotation_setup.setup.address(2);
    let validator_1_addr = rotation_setup.setup.address(1);

    let mut rotation_certificates = Vec::new();
    {
        let mut other_managers = mock_p2p.managers.lock().unwrap();
        let (empty_rotation_messages, v2_own_sig, epoch) = {
            let manager = other_managers.get_mut(&validator_2_addr).unwrap();
            let empty_msgs = BTreeMap::new();
            let rotation_messages = Messages::Rotation(empty_msgs.clone());
            manager
                .current_rotation_messages
                .insert(validator_2_addr, empty_msgs);
            let prev_output = manager.previous_output().cloned().unwrap();
            let own_sig = manager
                .try_sign_rotation_messages(&prev_output, validator_2_addr, &rotation_messages)
                .unwrap();
            (rotation_messages, own_sig, manager.mpc_config.epoch)
        };
        let mut v2_signatures = vec![MemberSignature::new(epoch, validator_2_addr, v2_own_sig)];
        v2_signatures.extend(rotation_peer_signatures(
            &rotation_setup.setup,
            &mut other_managers,
            validator_2_addr,
            &empty_rotation_messages,
            epoch,
            &[1, 2, 3, 4],
        ));
        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &empty_rotation_messages,
            validator_2_addr,
            v2_signatures,
        )
        .unwrap();
        assert!(
            rotation_setup
                .setup
                .create_manager(0)
                .verify_certificate(CertificateV1::Rotation(cert.clone()))
                .is_ok(),
            "fixture precondition: validator 2's cert must verify"
        );
        rotation_certificates.push(CertificateV1::Rotation(cert));

        // Validator 1: valid rotation messages (weight=20).
        let (v1_rotation_messages, v1_own_sig, epoch) = {
            let manager = other_managers.get_mut(&validator_1_addr).unwrap();
            let prev_output = manager.previous_output().cloned().unwrap();
            let msgs = manager.create_rotation_messages(&prev_output, &mut rng);
            let rotation_messages = Messages::Rotation(msgs.clone());
            manager
                .current_rotation_messages
                .insert(validator_1_addr, msgs.clone());
            let own_sig = manager
                .try_sign_rotation_messages(&prev_output, validator_1_addr, &rotation_messages)
                .unwrap();
            (rotation_messages, own_sig, manager.mpc_config.epoch)
        };
        let mut v1_signatures = vec![MemberSignature::new(epoch, validator_1_addr, v1_own_sig)];
        v1_signatures.extend(rotation_peer_signatures(
            &rotation_setup.setup,
            &mut other_managers,
            validator_1_addr,
            &v1_rotation_messages,
            epoch,
            &[1, 2, 3, 4],
        ));
        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &v1_rotation_messages,
            validator_1_addr,
            v1_signatures,
        )
        .unwrap();
        rotation_certificates.push(CertificateV1::Rotation(cert));
    }

    // Populate test_manager's rotation_messages so the filter can inspect them.
    {
        // Validator 2: empty messages (the key scenario the filter must handle).
        test_manager
            .current_rotation_messages
            .insert(validator_2_addr, BTreeMap::new());
        // Validator 1: valid messages.
        let other_managers = mock_p2p.managers.lock().unwrap();
        let v1_msgs = other_managers[&validator_1_addr]
            .current_rotation_messages
            .get(&validator_1_addr)
            .unwrap()
            .clone();
        test_manager
            .current_rotation_messages
            .insert(validator_1_addr, v1_msgs);
    }
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    let mut mock_tob = MockOrderedBroadcastChannel::new(rotation_certificates);

    let new_output = MpcManager::run_key_rotation(
        &test_manager,
        &rotation_setup.certificates(),
        &[],
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
        |_, _| {},
    )
    .await
    .unwrap()
    .into_output()
    .unwrap();

    // Dealer MUST have published: the filter excluded the empty-messages dealer
    // (validator 2, weight=40) from the share count, leaving only
    // validator 1's 20 shares — below threshold 42.
    assert!(
        mock_tob.published_count() > 0,
        "Dealer phase must run when empty-messages dealers are excluded from share count"
    );
    assert_eq!(new_output.public_key, test_dkg_output.public_key);
}

#[tokio::test]
async fn test_run_key_rotation_recovers_from_hash_mismatch() {
    // Test that run_key_rotation_as_party retrieves the correct message and reprocesses
    // when the RPC handler previously stored outputs from a different message.
    // The test_manager is validator 0 (weight=30) and is NOT a dealer —
    // the TOB provides enough certs (validators 2+3, weight=40+10=50 >= threshold=42)
    // to skip the dealer phase. Validator 2's cert has a hash mismatch on test_manager.
    //
    // Key rotation preserves the vk regardless of which message is used (same secret),
    // so we compare key_shares instead — stale outputs produce wrong shares.
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    // weights [30, 20, 40, 10, 20] (total = 120, threshold = 42)

    // Create test_manager (validator 0, weight=30) with memory store
    let (mut test_manager, test_dkg_output, _) =
        rotation_setup.create_rotation_dealer_with_memory_store(0);
    let test_addr = rotation_setup.setup.address(0);
    test_manager.previous_epoch = rotation_setup.setup.epoch();
    test_manager.set_previous_output(test_dkg_output.clone());

    // Create other managers for MockP2PChannel (validators 1-4)
    let mut other_managers_map = HashMap::new();
    for i in 1..5 {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.set_previous_output(output);
        other_managers_map.insert(rotation_setup.setup.address(i), manager);
    }

    // Create rotation certificates from validators 2 (weight=40) and 3 (weight=10).
    // Combined weight = 50 >= threshold (42), so dealer phase is skipped.
    // Validator 2's cert has a hash mismatch on test_manager.
    let mut rotation_certificates = Vec::new();

    // Save correct rotation messages for building a reference output later.
    let mut correct_rotation_msgs: HashMap<Address, Messages> = HashMap::new();

    // Certificate for validator 2 (weight=40) — MISMATCHED on test_manager
    {
        let mut other_managers = other_managers_map.iter_mut().collect::<HashMap<_, _>>();
        let addr_2 = rotation_setup.setup.address(2);

        // Validator 2 creates two different rotation messages
        let (correct_messages, wrong_messages) = {
            let manager = other_managers.get_mut(&addr_2).unwrap();
            let prev_output = manager.previous_output().cloned().unwrap();
            let correct_msgs = manager.create_rotation_messages(&prev_output, &mut rng);
            let wrong_msgs = manager.create_rotation_messages(&prev_output, &mut rng);
            (
                Messages::Rotation(correct_msgs),
                Messages::Rotation(wrong_msgs),
            )
        };

        // test_manager processes the WRONG message (simulates RPC handler)
        {
            let prev_output = test_manager.previous_output().cloned().unwrap();
            if let Messages::Rotation(ref msgs) = wrong_messages {
                test_manager
                    .current_rotation_messages
                    .insert(addr_2, msgs.clone());
            }
            test_manager
                .try_sign_rotation_messages(&prev_output, addr_2, &wrong_messages)
                .unwrap();
        }

        // Other managers process the CORRECT message
        let epoch;
        let own_sig;
        {
            let manager = other_managers.get_mut(&addr_2).unwrap();
            let prev_output = manager.previous_output().cloned().unwrap();
            if let Messages::Rotation(ref msgs) = correct_messages {
                manager
                    .current_rotation_messages
                    .insert(addr_2, msgs.clone());
            }
            own_sig = manager
                .try_sign_rotation_messages(&prev_output, addr_2, &correct_messages)
                .unwrap();
            epoch = manager.mpc_config.epoch;
        }

        let mut signatures = vec![MemberSignature::new(epoch, addr_2, own_sig)];
        for signer_idx in [1, 2, 3, 4] {
            let signer_addr = rotation_setup.setup.address(signer_idx);
            if signer_addr == addr_2 {
                continue;
            }
            let signer = other_managers.get_mut(&signer_addr).unwrap();
            let signer_prev = signer.previous_output().cloned().unwrap();
            if let Messages::Rotation(msgs) = &correct_messages {
                signer
                    .current_rotation_messages
                    .insert(addr_2, msgs.clone());
            }
            let signature = signer
                .try_sign_rotation_messages(&signer_prev, addr_2, &correct_messages)
                .unwrap();
            signatures.push(MemberSignature::new(epoch, signer_addr, signature));
        }

        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &correct_messages,
            addr_2,
            signatures,
        )
        .unwrap();
        // Precondition: this cert must clear the reader-side check, so the
        // hash mismatch below is what drives the retrieval, not a rejection.
        assert!(
            rotation_setup
                .setup
                .create_manager(0)
                .verify_certificate(CertificateV1::Rotation(cert.clone()))
                .is_ok(),
            "fixture precondition: validator 2's cert must verify"
        );
        rotation_certificates.push(CertificateV1::Rotation(cert));
        correct_rotation_msgs.insert(addr_2, correct_messages);
    }

    // Certificate for validator 3 (weight=10) — clean, no mismatch
    {
        let mut other_managers = other_managers_map.iter_mut().collect::<HashMap<_, _>>();
        let addr_3 = rotation_setup.setup.address(3);

        let (rotation_messages, own_sig, epoch) = {
            let manager = other_managers.get_mut(&addr_3).unwrap();
            let prev_output = manager.previous_output().cloned().unwrap();
            let msgs = manager.create_rotation_messages(&prev_output, &mut rng);
            let rotation_messages = Messages::Rotation(msgs.clone());
            manager.current_rotation_messages.insert(addr_3, msgs);
            let own_sig = manager
                .try_sign_rotation_messages(&prev_output, addr_3, &rotation_messages)
                .unwrap();
            (rotation_messages, own_sig, manager.mpc_config.epoch)
        };

        let mut signatures = vec![MemberSignature::new(epoch, addr_3, own_sig)];
        for signer_idx in [1, 2, 3, 4] {
            let signer_addr = rotation_setup.setup.address(signer_idx);
            if signer_addr == addr_3 {
                continue;
            }
            let signer = other_managers.get_mut(&signer_addr).unwrap();
            let signer_prev = signer.previous_output().cloned().unwrap();
            if let Messages::Rotation(msgs) = &rotation_messages {
                signer
                    .current_rotation_messages
                    .insert(addr_3, msgs.clone());
            }
            let signature = signer
                .try_sign_rotation_messages(&signer_prev, addr_3, &rotation_messages)
                .unwrap();
            signatures.push(MemberSignature::new(epoch, signer_addr, signature));
        }

        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &rotation_messages,
            addr_3,
            signatures,
        )
        .unwrap();
        rotation_certificates.push(CertificateV1::Rotation(cert));
        correct_rotation_msgs.insert(addr_3, rotation_messages);
    }

    // Build expected key_shares from a reference validator 0 that processes correct messages.
    let expected_key_shares = {
        let (mut ref_manager, ref_dkg_output) = rotation_setup.create_receiver_with_memory_store(0);
        ref_manager.set_previous_output(ref_dkg_output.clone());
        for (dealer, msgs) in &correct_rotation_msgs {
            if let Messages::Rotation(rot_msgs) = msgs {
                ref_manager
                    .current_rotation_messages
                    .insert(*dealer, rot_msgs.clone());
            }
            ref_manager
                .try_sign_rotation_messages(&ref_dkg_output, *dealer, msgs)
                .unwrap();
        }
        // Collect certified share indices (same as party phase would)
        let prev_committee = ref_manager.previous_committee.as_ref().unwrap();
        let prev_nodes = ref_manager.previous_nodes.as_ref().unwrap();
        // Use TOB order (validator 2 then 3) to match party phase behavior.
        let mut certified_share_indices = Vec::new();
        for &addr in &[
            rotation_setup.setup.address(2),
            rotation_setup.setup.address(3),
        ] {
            let party_id = prev_committee.index_of(&addr).unwrap() as u16;
            certified_share_indices.extend(
                prev_nodes
                    .share_ids_of(party_id)
                    .unwrap()
                    .into_iter()
                    .map(|idx| (addr, idx)),
            );
        }
        ref_manager
            .complete_key_rotation(&ref_dkg_output, &certified_share_indices, &[])
            .unwrap()
            .key_shares
    };

    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(rotation_certificates);
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    let new_output = MpcManager::run_key_rotation(
        &test_manager,
        &rotation_setup.certificates(),
        &[],
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
        |_, _| {},
    )
    .await
    .unwrap()
    .into_output()
    .unwrap();

    // Compare key shares with the reference via serialization (SharesForNode
    // doesn't implement PartialEq). Without the delete-on-mismatch fix,
    // the stale rotation outputs produce different shares (vk is preserved but
    // shares are wrong, causing signing failures).
    assert_eq!(
        bcs::to_bytes(&new_output.key_shares).unwrap(),
        bcs::to_bytes(&expected_key_shares).unwrap(),
        "Key shares mismatch: test_manager used stale rotation output from wrong message"
    );
}

#[tokio::test]
async fn test_run_key_rotation_with_complaint_recovery() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    // RotationTestSetup uses weights [30, 20, 40, 10, 20] (total = 120, threshold = 42)

    let test_party_idx = 0; // weight=30, victim of cheating
    let cheating_dealer_idx = 2; // weight=40; party 0's 30 + this 40 clears threshold 42

    // Create test_manager (validator 0)
    let (mut test_manager, test_dkg_output, _) =
        rotation_setup.create_rotation_dealer_with_memory_store(test_party_idx);
    let test_addr = rotation_setup.setup.address(test_party_idx);
    test_manager.previous_epoch = rotation_setup.setup.epoch();
    test_manager.set_previous_output(test_dkg_output.clone());

    // Create cheating dealer (validator 3) to get DKG output and share values
    let (cheating_dealer_mgr, cheating_dkg_output, honest_rotation_messages) =
        rotation_setup.create_rotation_dealer_with_memory_store(cheating_dealer_idx);
    let cheating_dealer_addr = rotation_setup.setup.address(cheating_dealer_idx);

    // Replace the first share's rotation message with a cheating one
    let honest_map = match &honest_rotation_messages {
        Messages::Rotation(map) => map.clone(),
        _ => panic!("Expected rotation messages"),
    };
    let first_share_index = *honest_map.keys().next().unwrap();
    let share_value = cheating_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == first_share_index)
        .map(|s| s.value)
        .unwrap();
    let (_, cheating_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &cheating_dealer_mgr.current_session_id(),
        &cheating_dealer_addr,
        share_value,
        first_share_index,
        test_party_idx as u16,
        &mut rng,
    );
    let mut cheating_map = honest_map;
    cheating_map.insert(first_share_index, cheating_message);
    let cheating_rotation_messages = Messages::Rotation(cheating_map);

    // Collect signatures for the certificate before moving managers into MockP2P
    let epoch = cheating_dealer_mgr.mpc_config.epoch;

    // Signature from cheating dealer itself (validator 3)
    let cheating_dealer_sig = {
        let (mut mgr, output) =
            rotation_setup.create_receiver_with_memory_store(cheating_dealer_idx);
        mgr.set_previous_output(output.clone());
        if let Messages::Rotation(ref msgs) = cheating_rotation_messages {
            mgr.current_rotation_messages
                .insert(cheating_dealer_addr, msgs.clone());
        }
        mgr.try_sign_rotation_messages(&output, cheating_dealer_addr, &cheating_rotation_messages)
            .unwrap()
    };

    // Create other managers for MockP2P (validators 1-4), collecting all signatures
    // for the certificate. Recovery needs threshold (42) complaint responses from signers.
    let mut other_managers_map = HashMap::new();
    let mut signer_sigs = Vec::new();
    for i in 1..5 {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.set_previous_output(output.clone());
        // Store and process cheating messages (their shares are fine)
        if let Messages::Rotation(ref msgs) = cheating_rotation_messages {
            manager
                .current_rotation_messages
                .insert(cheating_dealer_addr, msgs.clone());
        }
        let sig = manager
            .try_sign_rotation_messages(&output, cheating_dealer_addr, &cheating_rotation_messages)
            .unwrap();
        // Skip cheating dealer (already has separate signature)
        if i != cheating_dealer_idx {
            signer_sigs.push(MemberSignature::new(
                epoch,
                rotation_setup.setup.address(i),
                sig,
            ));
        }
        other_managers_map.insert(rotation_setup.setup.address(i), manager);
    }
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    // Create rotation certificate with signatures from cheating dealer + validators 1-4
    let mut all_sigs = vec![MemberSignature::new(
        epoch,
        cheating_dealer_addr,
        cheating_dealer_sig,
    )];
    all_sigs.extend(signer_sigs);
    let rotation_certificates = {
        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &cheating_rotation_messages,
            cheating_dealer_addr,
            all_sigs,
        )
        .unwrap();
        vec![CertificateV1::Rotation(cert)]
    };

    let test_manager = Arc::new(FairRwLock::new(test_manager));
    let mut mock_tob = MockOrderedBroadcastChannel::new(rotation_certificates);

    // Run key rotation — should detect complaint and recover
    let new_output = MpcManager::run_key_rotation(
        &test_manager,
        &rotation_setup.certificates(),
        &[],
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
        |_, _| {},
    )
    .await
    .unwrap()
    .into_output()
    .unwrap();

    assert_eq!(
        new_output.key_shares.shares.len(),
        25,
        "Validator 0 (reduced weight=25) should have 25 shares"
    );
    assert_eq!(
        new_output.public_key, test_dkg_output.public_key,
        "Public key should be preserved after rotation"
    );
    assert_eq!(
        new_output.commitments.len(),
        100,
        "Should have commitments for all share indices"
    );

    // Verify complaint was resolved
    let mgr = test_manager.read().unwrap();
    assert!(
        !mgr.complaints_to_process.keys().any(|k| matches!(
            k,
            ComplaintsToProcessKey::Rotation { dealer, .. } if *dealer == cheating_dealer_addr
        )),
        "Rotation complaints should be removed after recovery"
    );
}

#[tokio::test]
async fn test_prepare_previous_output_for_new_member() {
    let rotation_setup = RotationTestSetup::new();
    // RotationTestSetup uses weights [30, 20, 40, 10, 20] (total = 120, threshold = 42)

    // Create existing members (validators 0-4) with completed DKG and previous_dkg_output set
    let mut existing_managers_map = HashMap::new();
    for i in 0..5 {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.set_previous_output(output);
        existing_managers_map.insert(rotation_setup.setup.address(i), manager);
    }

    // Get the expected public DKG output from an existing member
    let expected_output = existing_managers_map
        .values()
        .next()
        .unwrap()
        .previous_output()
        .unwrap();
    let expected_public_key = expected_output.public_key;
    let expected_threshold = expected_output.threshold;
    let expected_commitments_len = expected_output.commitments.len();

    // Create a new member that's in the current committee but NOT in previous
    let mut rng = rand::thread_rng();
    let new_member_addr = Address::new([99u8; 32]);
    let new_member_encryption_key = EncryptionPrivateKey::new(&mut rng);
    let new_member_signing_key = Bls12381PrivateKey::generate(&mut rng);

    let epoch = rotation_setup.setup.committee_set.epoch();

    // Build committee set: previous has 5 members, current has 6 (includes new member)
    let current_members: Vec<_> = rotation_setup
        .setup
        .committee()
        .members()
        .iter()
        .cloned()
        .chain(std::iter::once(CommitteeMember::new(
            new_member_addr,
            new_member_signing_key.public_key(),
            new_member_encryption_key.public_key(),
            2,
        )))
        .collect();
    let new_current_committee = Committee::new(
        current_members,
        epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let previous_committee = rotation_setup
        .setup
        .committee_set
        .committees()
        .range(..rotation_setup.setup.committee_set.epoch())
        .next_back()
        .map(|(_, c)| c.clone())
        .unwrap();

    let mut committees = BTreeMap::new();
    committees.insert(epoch - 1, previous_committee);
    committees.insert(epoch, new_current_committee.into());

    let mut new_committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    new_committee_set
        .set_epoch(epoch - 1)
        .set_pending_epoch_change(Some(epoch))
        .committees_mut()
        .extend(committees);

    // Create new member's MpcManager
    let new_member_manager = MpcManager::new(
        new_member_addr,
        &new_committee_set,
        epoch,
        ProtocolType::Dkg,
        Some(new_member_encryption_key),
        None,
        Some(new_member_signing_key),
        Arc::new(InMemoryPublicMessagesStore::new()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None, // test_corrupt_shares_for
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .unwrap();

    // Verify new member is NOT in previous committee
    assert!(
        new_member_manager
            .previous_committee
            .as_ref()
            .unwrap()
            .index_of(&new_member_addr)
            .is_none(),
        "New member should not be in previous committee"
    );

    // Create mock P2P channel with existing members
    let mock_p2p = MockP2PChannel::new(existing_managers_map, new_member_addr);

    // Call prepare_previous_output for new member
    let new_member_manager = Arc::new(FairRwLock::new(new_member_manager));
    let metrics = test_metrics();
    let (previous_output, is_member_of_previous_committee) = MpcManager::prepare_previous_output(
        &new_member_manager,
        &[],
        &[],
        &mock_p2p,
        &metrics,
        RotationRole::DealerAndParty,
    )
    .await
    .unwrap();

    // Verify is_member_of_previous_committee is false
    assert!(
        !is_member_of_previous_committee,
        "New member should not be identified as existing member"
    );

    // Verify the output was fetched from quorum (has correct public data)
    assert_eq!(
        previous_output.public_key, expected_public_key,
        "Public key should match"
    );
    assert_eq!(
        previous_output.threshold, expected_threshold,
        "Threshold should match"
    );
    assert_eq!(
        previous_output.commitments.len(),
        expected_commitments_len,
        "Commitments count should match"
    );

    // Verify key_shares is empty (new member has no previous shares)
    assert!(
        previous_output.key_shares.shares.is_empty(),
        "New member should have empty key_shares"
    );
}

#[tokio::test]
async fn test_prepare_previous_output_retrieves_missing_dkg_messages() {
    // Test that prepare_previous_output fetches DKG messages from peers
    // when they are missing from the local store (simulating a node that
    // missed SendMessages from some dealers during the previous DKG).
    let rotation_setup = RotationTestSetup::new();
    let epoch = rotation_setup.setup.epoch();

    // Create test manager (validator 0) with an EMPTY store — simulates
    // messages not persisted to DB.
    let (mut test_manager, test_dkg_output) = rotation_setup.create_receiver_with_memory_store(0);
    let test_addr = rotation_setup.setup.address(0);

    // RotationTestSetup creates DKG certs at epoch 100 (current) but sets
    // previous_committee to epoch 99. Since signers() checks epoch, we
    // override previous_committee to match the cert epoch so retrieval works.
    test_manager.previous_committee = Some(rotation_setup.setup.committee().clone());
    test_manager.public_messages_store = Arc::new(InMemoryPublicMessagesStore::new());
    test_manager.previous_epoch = epoch;
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    // Peers have the messages in their in-memory dkg_messages map.
    // create_receiver_with_memory_store clears dkg_messages after completing DKG,
    // so we restore them from the setup's dealer_messages.
    let mut other_managers_map = HashMap::new();
    for i in 1..5 {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.previous_epoch = epoch;
        manager.set_previous_output(output);
        for (j, msg) in rotation_setup.dealer_messages.iter().enumerate() {
            let dealer_addr = rotation_setup
                .setup
                .address(rotation_setup.dealer_indices[j]);
            if let Messages::Dkg(dkg_msg) = msg {
                manager
                    .current_dkg_messages
                    .insert(dealer_addr, dkg_msg.clone());
            }
        }
        other_managers_map.insert(rotation_setup.setup.address(i), manager);
    }
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    let previous_certs = rotation_setup.certificates();
    let metrics = test_metrics();
    let (previous_output, is_member) = MpcManager::prepare_previous_output(
        &test_manager,
        &previous_certs,
        &[],
        &mock_p2p,
        &metrics,
        RotationRole::DealerAndParty,
    )
    .await
    .expect("prepare_previous_output should succeed by retrieving missing DKG messages");

    assert!(is_member, "Validator 0 is in the previous committee");
    assert_eq!(
        previous_output.public_key, test_dkg_output.public_key,
        "Reconstructed public key should match original DKG output"
    );
    assert_eq!(
        previous_output.threshold, test_dkg_output.threshold,
        "Threshold should be preserved"
    );
    assert!(
        !previous_output.key_shares.shares.is_empty(),
        "Should have key shares after reconstruction"
    );
}

#[tokio::test]
async fn test_prepare_previous_output_refetches_diverged_dkg_message() {
    let rotation_setup = RotationTestSetup::new();
    let epoch = rotation_setup.setup.epoch();

    let (mut test_manager, test_dkg_output) = rotation_setup.create_receiver_with_memory_store(0);
    let test_addr = rotation_setup.setup.address(0);
    test_manager.previous_committee = Some(rotation_setup.setup.committee().clone());
    test_manager.public_messages_store = Arc::new(InMemoryPublicMessagesStore::new());
    test_manager.previous_epoch = epoch;

    let diverged_dealer = rotation_setup
        .setup
        .address(rotation_setup.dealer_indices[0]);
    let Messages::Dkg(certified_msg) = &rotation_setup.dealer_messages[0] else {
        panic!("expected a DKG message");
    };
    let Messages::Dkg(other_msg) = &rotation_setup.dealer_messages[1] else {
        panic!("expected a DKG message");
    };
    let certified_hash = Messages::Dkg(certified_msg.clone()).compute_hash();
    assert_ne!(
        Messages::Dkg(other_msg.clone()).compute_hash(),
        certified_hash,
        "Test precondition: the stored message must differ from the certified one",
    );
    test_manager
        .persist_and_cache_dkg_message(epoch, diverged_dealer, other_msg)
        .unwrap();
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    let mut other_managers_map = HashMap::new();
    for i in 1..5 {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.previous_epoch = epoch;
        manager.set_previous_output(output);
        for (j, msg) in rotation_setup.dealer_messages.iter().enumerate() {
            let dealer_addr = rotation_setup
                .setup
                .address(rotation_setup.dealer_indices[j]);
            if let Messages::Dkg(dkg_msg) = msg {
                manager
                    .current_dkg_messages
                    .insert(dealer_addr, dkg_msg.clone());
            }
        }
        other_managers_map.insert(rotation_setup.setup.address(i), manager);
    }
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    let previous_certs = rotation_setup.certificates();
    assert!(
        matches!(
            test_manager
                .read()
                .unwrap()
                .reconstruct_previous_output(&previous_certs, &HashMap::new()),
            Err(MpcError::StoredMessageDiverged { dealer }) if dealer == diverged_dealer
        ),
        "reconstruction must reject the diverged copy by variant, before any repair",
    );

    let (previous_output, is_member) = MpcManager::prepare_previous_output(
        &test_manager,
        &previous_certs,
        &[],
        &mock_p2p,
        &test_metrics(),
        RotationRole::DealerAndParty,
    )
    .await
    .expect("prepare_previous_output should succeed after re-fetching the diverged message");

    assert!(is_member, "Validator 0 is in the previous committee");
    assert!(
        !previous_output.key_shares.shares.is_empty(),
        "reconstruction must succeed on the re-fetched message; the new-member fallback would \
         leave this node with no previous shares and so unable to deal in the rotation",
    );
    assert_eq!(
        previous_output.public_key, test_dkg_output.public_key,
        "reconstruction must recover the original key, not merely produce some shares",
    );

    let stored = test_manager
        .read()
        .unwrap()
        .public_messages_store
        .get_dealer_message(epoch, &diverged_dealer)
        .unwrap()
        .expect("the re-fetched message is persisted");
    assert_eq!(
        stored_rows::dkg_message_hash(&stored),
        certified_hash,
        "the diverged copy must be replaced by the certified one",
    );
}

#[tokio::test]
async fn test_prepare_previous_output_retrieves_missing_rotation_messages() {
    // Test that prepare_previous_output fetches rotation messages from peers
    // when they are missing from the local store.
    let rotation_setup = RotationTestSetup::new();
    let epoch = rotation_setup.setup.epoch();

    // Create rotation dealers with KeyRotation session ID.
    let dealer_indices = [0usize, 1, 4];
    let mut dealers: Vec<(usize, MpcManager, MpcOutput)> = dealer_indices
        .iter()
        .map(|&i| {
            let (mut mgr, output) = rotation_setup.create_receiver_with_memory_store(i);
            mgr.set_previous_output(output.clone());
            (i, mgr, output)
        })
        .collect();

    // Each dealer creates rotation messages and we build certs.
    let mut rng = rand::thread_rng();
    let mut rotation_certs = Vec::new();
    let mut dealer_rotation_messages: HashMap<Address, RotationMessages> = HashMap::new();

    for idx in 0..dealers.len() {
        let dealer_addr = rotation_setup.setup.address(dealers[idx].0);
        let dkg_output = dealers[idx].2.clone();
        let msgs = dealers[idx]
            .1
            .create_rotation_messages(&dkg_output, &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());
        // Store in all dealers so signers can serve retrieval requests.
        for d in dealers.iter_mut() {
            d.1.current_rotation_messages
                .insert(dealer_addr, msgs.clone());
        }
        dealer_rotation_messages.insert(dealer_addr, msgs);

        // Sign with dealers 0 and 1.
        let out0 = dealers[0].2.clone();
        let out1 = dealers[1].2.clone();
        let sig0 = dealers[0]
            .1
            .try_sign_rotation_messages(&out0, dealer_addr, &rotation_messages)
            .unwrap();
        let sig1 = dealers[1]
            .1
            .try_sign_rotation_messages(&out1, dealer_addr, &rotation_messages)
            .unwrap();

        let mem_sig0 = MemberSignature::new(epoch, rotation_setup.setup.address(0), sig0);
        let mem_sig1 = MemberSignature::new(epoch, rotation_setup.setup.address(1), sig1);
        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &rotation_messages,
            dealer_addr,
            vec![mem_sig0, mem_sig1],
        )
        .unwrap();
        rotation_certs.push(VerifiedCertificateV1::new_unchecked(
            CertificateV1::Rotation(cert),
        ));
    }

    // Create test manager (validator 2) with EMPTY store.
    let (mut test_manager, test_dkg_output) = rotation_setup.create_receiver_with_memory_store(2);
    let test_addr = rotation_setup.setup.address(2);
    test_manager.public_messages_store = Arc::new(InMemoryPublicMessagesStore::new());
    test_manager.previous_committee = Some(rotation_setup.setup.committee().clone());
    test_manager.previous_epoch = epoch;
    test_manager.previous_reconfig_input = Some(test_manager.shape_params().current().clone());
    test_manager.set_previous_output(test_dkg_output.clone());
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    // Peers have rotation messages in their in-memory map.
    let mut other_managers_map = HashMap::new();
    // Use dealers as peers (they have the rotation messages).
    for (i, mgr, _) in dealers {
        other_managers_map.insert(rotation_setup.setup.address(i), mgr);
    }
    // Add remaining validators (3) that don't have rotation messages.
    let (mut mgr3, out3) = rotation_setup.create_receiver_with_memory_store(3);
    mgr3.set_previous_output(out3);
    other_managers_map.insert(rotation_setup.setup.address(3), mgr3);

    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    let metrics = test_metrics();
    let (previous_output, is_member) = MpcManager::prepare_previous_output(
        &test_manager,
        &rotation_certs,
        &[],
        &mock_p2p,
        &metrics,
        RotationRole::DealerAndParty,
    )
    .await
    .expect("prepare_previous_output should succeed by retrieving missing rotation messages");

    assert!(is_member, "Validator 2 is in the previous committee");
    assert_eq!(
        previous_output.public_key, test_dkg_output.public_key,
        "Public key should be preserved after rotation reconstruction"
    );
    assert!(
        !previous_output.key_shares.shares.is_empty(),
        "Should have key shares after reconstruction"
    );
}

#[tokio::test]
async fn test_prepare_previous_output_skips_repairs_past_the_reconstruction_prefix() {
    let rotation_setup = RotationTestSetup::new();
    let epoch = rotation_setup.setup.epoch();

    let dealer_indices = [0usize, 1, 4];
    let mut dealers: Vec<(usize, MpcManager, MpcOutput)> = dealer_indices
        .iter()
        .map(|&i| {
            let (mut mgr, output) = rotation_setup.create_receiver_with_memory_store(i);
            mgr.set_previous_output(output.clone());
            (i, mgr, output)
        })
        .collect();

    let mut rng = rand::thread_rng();
    let mut rotation_certs = Vec::new();
    let mut dealer_rotation_messages: HashMap<Address, RotationMessages> = HashMap::new();
    for idx in 0..dealers.len() {
        let dealer_addr = rotation_setup.setup.address(dealers[idx].0);
        let dkg_output = dealers[idx].2.clone();
        let msgs = dealers[idx]
            .1
            .create_rotation_messages(&dkg_output, &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());
        for d in dealers.iter_mut() {
            d.1.current_rotation_messages
                .insert(dealer_addr, msgs.clone());
        }
        dealer_rotation_messages.insert(dealer_addr, msgs);

        let out0 = dealers[0].2.clone();
        let out1 = dealers[1].2.clone();
        let sig0 = dealers[0]
            .1
            .try_sign_rotation_messages(&out0, dealer_addr, &rotation_messages)
            .unwrap();
        let sig1 = dealers[1]
            .1
            .try_sign_rotation_messages(&out1, dealer_addr, &rotation_messages)
            .unwrap();
        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &rotation_messages,
            dealer_addr,
            vec![
                MemberSignature::new(epoch, rotation_setup.setup.address(0), sig0),
                MemberSignature::new(epoch, rotation_setup.setup.address(1), sig1),
            ],
        )
        .unwrap();
        rotation_certs.push(VerifiedCertificateV1::new_unchecked(
            CertificateV1::Rotation(cert),
        ));
    }

    let past_prefix = rotation_setup.setup.address(dealer_indices[2]);
    let (mut test_manager, test_dkg_output) = rotation_setup.create_receiver_with_memory_store(2);
    let test_addr = rotation_setup.setup.address(2);
    test_manager.public_messages_store = Arc::new(InMemoryPublicMessagesStore::new());
    test_manager.previous_committee = Some(rotation_setup.setup.committee().clone());
    test_manager.previous_epoch = epoch;
    test_manager.previous_reconfig_input = Some(test_manager.shape_params().current().clone());
    test_manager.set_previous_output(test_dkg_output.clone());
    for (dealer, msgs) in &dealer_rotation_messages {
        if *dealer != past_prefix {
            test_manager
                .persist_and_cache_rotation_messages(epoch, *dealer, msgs)
                .unwrap();
        }
    }
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    let mut other_managers_map = HashMap::new();
    for (i, mgr, _) in dealers {
        other_managers_map.insert(rotation_setup.setup.address(i), mgr);
    }
    let (mut mgr3, out3) = rotation_setup.create_receiver_with_memory_store(3);
    mgr3.set_previous_output(out3);
    other_managers_map.insert(rotation_setup.setup.address(3), mgr3);
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    let (previous_output, _) = MpcManager::prepare_previous_output(
        &test_manager,
        &rotation_certs,
        &[],
        &mock_p2p,
        &test_metrics(),
        RotationRole::DealerAndParty,
    )
    .await
    .expect("the stored prefix is enough to reconstruct");

    assert_eq!(previous_output.public_key, test_dkg_output.public_key);
    assert!(!previous_output.key_shares.shares.is_empty());
    assert_eq!(
        mock_p2p.retrieve_calls(),
        0,
        "a message past the reconstruction prefix must not be fetched",
    );
}

#[tokio::test]
async fn test_prepare_previous_output_refetches_diverged_rotation_message() {
    let rotation_setup = RotationTestSetup::new();
    let epoch = rotation_setup.setup.epoch();

    let dealer_indices = [0usize, 1, 4];
    let mut dealers: Vec<(usize, MpcManager, MpcOutput)> = dealer_indices
        .iter()
        .map(|&i| {
            let (mut mgr, output) = rotation_setup.create_receiver_with_memory_store(i);
            mgr.set_previous_output(output.clone());
            (i, mgr, output)
        })
        .collect();

    let mut rng = rand::thread_rng();
    let mut rotation_certs = Vec::new();
    let mut certified: HashMap<Address, RotationMessages> = HashMap::new();

    for idx in 0..dealers.len() {
        let dealer_addr = rotation_setup.setup.address(dealers[idx].0);
        let dkg_output = dealers[idx].2.clone();
        let msgs = dealers[idx]
            .1
            .create_rotation_messages(&dkg_output, &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());
        for d in dealers.iter_mut() {
            d.1.current_rotation_messages
                .insert(dealer_addr, msgs.clone());
        }
        certified.insert(dealer_addr, msgs);

        let out0 = dealers[0].2.clone();
        let out1 = dealers[1].2.clone();
        let sig0 = dealers[0]
            .1
            .try_sign_rotation_messages(&out0, dealer_addr, &rotation_messages)
            .unwrap();
        let sig1 = dealers[1]
            .1
            .try_sign_rotation_messages(&out1, dealer_addr, &rotation_messages)
            .unwrap();
        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &rotation_messages,
            dealer_addr,
            vec![
                MemberSignature::new(epoch, rotation_setup.setup.address(0), sig0),
                MemberSignature::new(epoch, rotation_setup.setup.address(1), sig1),
            ],
        )
        .unwrap();
        rotation_certs.push(VerifiedCertificateV1::new_unchecked(
            CertificateV1::Rotation(cert),
        ));
    }

    let diverged_dealer = rotation_setup.setup.address(dealer_indices[0]);
    let dealer0_output = dealers[0].2.clone();
    let diverged = dealers[0]
        .1
        .create_rotation_messages(&dealer0_output, &mut rng);
    let certified_hash = Messages::Rotation(certified[&diverged_dealer].clone()).compute_hash();
    assert_ne!(
        Messages::Rotation(diverged.clone()).compute_hash(),
        certified_hash,
        "Test precondition: the stored deal must differ from the certified one",
    );

    let (mut test_manager, test_dkg_output) = rotation_setup.create_receiver_with_memory_store(2);
    let test_addr = rotation_setup.setup.address(2);
    test_manager.public_messages_store = Arc::new(InMemoryPublicMessagesStore::new());
    test_manager.previous_committee = Some(rotation_setup.setup.committee().clone());
    test_manager.previous_epoch = epoch;
    test_manager.previous_reconfig_input = Some(test_manager.shape_params().current().clone());
    test_manager.set_previous_output(test_dkg_output.clone());
    test_manager
        .persist_and_cache_rotation_messages(epoch, diverged_dealer, &diverged)
        .unwrap();
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    assert!(
        matches!(
            test_manager
                .read()
                .unwrap()
                .reconstruct_previous_output(&rotation_certs, &HashMap::new()),
            Err(MpcError::StoredMessageDiverged { dealer }) if dealer == diverged_dealer
        ),
        "reconstruction must reject the diverged copy by variant, before any repair",
    );

    let mut other_managers_map = HashMap::new();
    for (i, mgr, _) in dealers {
        other_managers_map.insert(rotation_setup.setup.address(i), mgr);
    }
    let (mut mgr3, out3) = rotation_setup.create_receiver_with_memory_store(3);
    mgr3.set_previous_output(out3);
    other_managers_map.insert(rotation_setup.setup.address(3), mgr3);
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    let (previous_output, is_member) = MpcManager::prepare_previous_output(
        &test_manager,
        &rotation_certs,
        &[],
        &mock_p2p,
        &test_metrics(),
        RotationRole::DealerAndParty,
    )
    .await
    .expect("prepare_previous_output should succeed after re-fetching the diverged message");

    assert!(is_member, "Validator 2 is in the previous committee");
    assert!(
        !previous_output.key_shares.shares.is_empty(),
        "reconstruction must succeed on the re-fetched message; the new-member fallback would \
         leave this node with no previous shares and so unable to deal in the rotation",
    );
    assert_eq!(
        previous_output.public_key, test_dkg_output.public_key,
        "reconstruction must recover the original key, not merely produce some shares",
    );

    let stored = test_manager
        .read()
        .unwrap()
        .public_messages_store
        .get_rotation_messages(epoch, &diverged_dealer)
        .unwrap()
        .expect("the re-fetched message is persisted");
    assert_eq!(
        stored_rows::rotation_messages_hash(&stored),
        certified_hash,
        "the diverged copy must be replaced by the certified one",
    );
}

#[tokio::test]
async fn test_prepare_previous_output_does_not_refetch_matching_messages() {
    let rotation_setup = RotationTestSetup::new();
    let epoch = rotation_setup.setup.epoch();

    let dealer_indices = [0usize, 1, 4];
    let mut dealers: Vec<(usize, MpcManager, MpcOutput)> = dealer_indices
        .iter()
        .map(|&i| {
            let (mut mgr, output) = rotation_setup.create_receiver_with_memory_store(i);
            mgr.set_previous_output(output.clone());
            (i, mgr, output)
        })
        .collect();

    let mut rng = rand::thread_rng();
    let mut rotation_certs = Vec::new();
    let mut certified: HashMap<Address, RotationMessages> = HashMap::new();

    for idx in 0..dealers.len() {
        let dealer_addr = rotation_setup.setup.address(dealers[idx].0);
        let dkg_output = dealers[idx].2.clone();
        let msgs = dealers[idx]
            .1
            .create_rotation_messages(&dkg_output, &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());
        for d in dealers.iter_mut() {
            d.1.current_rotation_messages
                .insert(dealer_addr, msgs.clone());
        }
        certified.insert(dealer_addr, msgs);

        let out0 = dealers[0].2.clone();
        let out1 = dealers[1].2.clone();
        let sig0 = dealers[0]
            .1
            .try_sign_rotation_messages(&out0, dealer_addr, &rotation_messages)
            .unwrap();
        let sig1 = dealers[1]
            .1
            .try_sign_rotation_messages(&out1, dealer_addr, &rotation_messages)
            .unwrap();
        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &rotation_messages,
            dealer_addr,
            vec![
                MemberSignature::new(epoch, rotation_setup.setup.address(0), sig0),
                MemberSignature::new(epoch, rotation_setup.setup.address(1), sig1),
            ],
        )
        .unwrap();
        rotation_certs.push(VerifiedCertificateV1::new_unchecked(
            CertificateV1::Rotation(cert),
        ));
    }

    let (mut test_manager, test_dkg_output) = rotation_setup.create_receiver_with_memory_store(2);
    let test_addr = rotation_setup.setup.address(2);
    test_manager.public_messages_store = Arc::new(InMemoryPublicMessagesStore::new());
    test_manager.previous_committee = Some(rotation_setup.setup.committee().clone());
    test_manager.previous_epoch = epoch;
    test_manager.previous_reconfig_input = Some(test_manager.shape_params().current().clone());
    test_manager.set_previous_output(test_dkg_output.clone());
    for (dealer_addr, msgs) in &certified {
        test_manager
            .persist_and_cache_rotation_messages(epoch, *dealer_addr, msgs)
            .unwrap();
    }
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    let mut other_managers_map = HashMap::new();
    for (i, mgr, _) in dealers {
        other_managers_map.insert(rotation_setup.setup.address(i), mgr);
    }
    let (mut mgr3, out3) = rotation_setup.create_receiver_with_memory_store(3);
    mgr3.set_previous_output(out3);
    other_managers_map.insert(rotation_setup.setup.address(3), mgr3);
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    let (previous_output, is_member) = MpcManager::prepare_previous_output(
        &test_manager,
        &rotation_certs,
        &[],
        &mock_p2p,
        &test_metrics(),
        RotationRole::DealerAndParty,
    )
    .await
    .expect("prepare_previous_output should succeed from the stored messages alone");

    assert!(is_member, "Validator 2 is in the previous committee");
    assert_eq!(
        previous_output.public_key, test_dkg_output.public_key,
        "reconstruction must recover the original key from the stored messages",
    );
    assert_eq!(
        mock_p2p.retrieve_calls(),
        0,
        "a message matching its certificate must never be re-fetched",
    );
}

#[tokio::test(start_paused = true)]
async fn test_prepare_previous_output_adopts_only_the_on_chain_key() {
    use fastcrypto::groups::GroupElement;
    struct StaggeredChannel {
        immediate: HashMap<Address, PublicMpcOutput>,
        delayed: HashMap<Address, PublicMpcOutput>,
    }
    #[async_trait::async_trait]
    impl P2PChannel for StaggeredChannel {
        async fn send_messages(
            &self,
            _party: &Address,
            _request: &SendMessagesRequest,
        ) -> ChannelResult<SendMessagesResponse> {
            unimplemented!()
        }
        async fn retrieve_messages(
            &self,
            _party: &Address,
            _request: &RetrieveMessagesRequest,
        ) -> ChannelResult<proto::RetrieveMessagesResponse> {
            unimplemented!()
        }
        async fn complain(
            &self,
            _party: &Address,
            _request: &ComplainRequest,
            _response_limit: Option<usize>,
        ) -> ChannelResult<proto::ComplainResponse> {
            unimplemented!()
        }
        async fn get_public_mpc_output(
            &self,
            party: &Address,
            _request: &GetPublicMpcOutputRequest,
            _response_limit: usize,
        ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
            if let Some(output) = self.immediate.get(party) {
                return Ok(proto::GetPublicMpcOutputResponse::from(
                    &GetPublicMpcOutputResponse {
                        output: output.clone(),
                    },
                ));
            }
            if let Some(output) = self.delayed.get(party) {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                return Ok(proto::GetPublicMpcOutputResponse::from(
                    &GetPublicMpcOutputResponse {
                        output: output.clone(),
                    },
                ));
            }
            Err(ChannelError::RequestFailed("no output".into()))
        }
        async fn get_partial_signatures(
            &self,
            _party: &Address,
            _request: &GetPartialSignaturesRequest,
        ) -> ChannelResult<GetPartialSignaturesResponse> {
            unimplemented!()
        }
    }

    let rotation_setup = RotationTestSetup::new();
    let (mut test_manager, test_dkg_output) = rotation_setup.create_receiver_with_memory_store(0);
    test_manager.previous_committee = Some(rotation_setup.setup.committee().clone());
    test_manager.previous_epoch = rotation_setup.setup.epoch();
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    let rebuilt = PublicMpcOutput::from_mpc_output(&test_dkg_output);
    let onchain = PublicMpcOutput {
        public_key: G::generator(),
        ..rebuilt.clone()
    };
    let address = |i: usize| rotation_setup.setup.address(i);
    let channel = StaggeredChannel {
        immediate: HashMap::from([(address(2), rebuilt.clone()), (address(3), rebuilt.clone())]),
        delayed: HashMap::from([(address(0), onchain.clone()), (address(1), onchain.clone())]),
    };
    let previous_certs = rotation_setup.certificates();

    let (previous, _) = MpcManager::prepare_previous_output(
        &test_manager,
        &previous_certs,
        &bcs::to_bytes(&rebuilt.public_key).unwrap(),
        &channel,
        &test_metrics(),
        RotationRole::DealerAndParty,
    )
    .await
    .unwrap();
    assert_eq!(previous.public_key, rebuilt.public_key);
    assert!(!previous.key_shares.shares.is_empty());

    let (previous, _) = MpcManager::prepare_previous_output(
        &test_manager,
        &previous_certs,
        &bcs::to_bytes(&onchain.public_key).unwrap(),
        &channel,
        &test_metrics(),
        RotationRole::DealerAndParty,
    )
    .await
    .unwrap();
    assert_eq!(PublicMpcOutput::from_mpc_output(&previous), onchain);
    assert!(previous.key_shares.shares.is_empty());
}

#[test]
fn test_complete_key_rotation_refuses_a_key_the_chain_does_not_hold() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    let dealt: Vec<(Address, Messages)> = [2usize, 3]
        .into_iter()
        .map(|i| {
            let (dealer, dkg_output) = rotation_setup.create_receiver_with_memory_store(i);
            let msgs = dealer.create_rotation_messages(&dkg_output, &mut rng);
            (rotation_setup.setup.address(i), Messages::Rotation(msgs))
        })
        .collect();
    let (mut party, dkg_output) = rotation_setup.create_receiver_with_memory_store(0);
    let mut certified_share_indices = Vec::new();
    for (dealer, messages) in &dealt {
        if let Messages::Rotation(msgs) = messages {
            party
                .current_rotation_messages
                .insert(*dealer, msgs.clone());
        }
        party
            .try_sign_rotation_messages(&dkg_output, *dealer, messages)
            .unwrap();
        let party_id = party
            .previous_committee
            .as_ref()
            .unwrap()
            .index_of(dealer)
            .unwrap() as u16;
        certified_share_indices.extend(
            party
                .previous_nodes
                .as_ref()
                .unwrap()
                .share_ids_of(party_id)
                .unwrap()
                .into_iter()
                .map(|idx| (*dealer, idx)),
        );
    }
    let onchain_key = bcs::to_bytes(&dkg_output.public_key).unwrap();
    let mut other_key = onchain_key.clone();
    other_key[0] ^= 0xff;

    let err = party
        .complete_key_rotation(&dkg_output, &certified_share_indices, &other_key)
        .unwrap_err();
    assert!(
        matches!(&err, MpcError::ProtocolFailed(msg) if msg.contains("on-chain key")),
        "{err:?}"
    );
    party
        .complete_key_rotation(&dkg_output, &certified_share_indices, &onchain_key)
        .unwrap();
}

#[tokio::test]
async fn test_prepare_previous_output_stops_repairing_at_an_unrepairable_prefix_dealer() {
    let rotation_setup = RotationTestSetup::new();
    let epoch = rotation_setup.setup.epoch();

    let dealer_indices = [0usize, 1, 4];
    let mut dealers: Vec<(usize, MpcManager, MpcOutput)> = dealer_indices
        .iter()
        .map(|&i| {
            let (mut mgr, output) = rotation_setup.create_receiver_with_memory_store(i);
            mgr.set_previous_output(output.clone());
            (i, mgr, output)
        })
        .collect();

    let mut rng = rand::thread_rng();
    let mut rotation_certs = Vec::new();
    let mut certified: HashMap<Address, RotationMessages> = HashMap::new();

    for idx in 0..dealers.len() {
        let dealer_addr = rotation_setup.setup.address(dealers[idx].0);
        let dkg_output = dealers[idx].2.clone();
        let msgs = dealers[idx]
            .1
            .create_rotation_messages(&dkg_output, &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());
        for d in dealers.iter_mut() {
            d.1.current_rotation_messages
                .insert(dealer_addr, msgs.clone());
        }
        certified.insert(dealer_addr, msgs);

        let out0 = dealers[0].2.clone();
        let out1 = dealers[1].2.clone();
        let sig0 = dealers[0]
            .1
            .try_sign_rotation_messages(&out0, dealer_addr, &rotation_messages)
            .unwrap();
        let sig1 = dealers[1]
            .1
            .try_sign_rotation_messages(&out1, dealer_addr, &rotation_messages)
            .unwrap();
        let cert = create_rotation_test_certificate(
            rotation_setup.setup.committee(),
            &rotation_messages,
            dealer_addr,
            vec![
                MemberSignature::new(epoch, rotation_setup.setup.address(0), sig0),
                MemberSignature::new(epoch, rotation_setup.setup.address(1), sig1),
            ],
        )
        .unwrap();
        rotation_certs.push(VerifiedCertificateV1::new_unchecked(
            CertificateV1::Rotation(cert),
        ));
    }

    let unrepairable = rotation_setup.setup.address(dealer_indices[0]);
    let repairable = rotation_setup.setup.address(dealer_indices[1]);

    for d in dealers.iter_mut() {
        d.1.current_rotation_messages.remove(&unrepairable);
    }

    let out_first = dealers[0].2.clone();
    let diverged_first = dealers[0].1.create_rotation_messages(&out_first, &mut rng);
    let out_later = dealers[1].2.clone();
    let diverged_later = dealers[1].1.create_rotation_messages(&out_later, &mut rng);
    let repairable_certified_hash =
        Messages::Rotation(certified[&repairable].clone()).compute_hash();
    assert_ne!(
        Messages::Rotation(diverged_later.clone()).compute_hash(),
        repairable_certified_hash,
        "Test precondition: the later dealer's stored deal must differ from its certified one",
    );

    let (mut test_manager, test_dkg_output) = rotation_setup.create_receiver_with_memory_store(2);
    let test_addr = rotation_setup.setup.address(2);
    test_manager.public_messages_store = Arc::new(InMemoryPublicMessagesStore::new());
    test_manager.previous_committee = Some(rotation_setup.setup.committee().clone());
    test_manager.previous_epoch = epoch;
    test_manager.previous_reconfig_input = Some(test_manager.shape_params().current().clone());
    test_manager.set_previous_output(test_dkg_output.clone());
    test_manager
        .persist_and_cache_rotation_messages(epoch, unrepairable, &diverged_first)
        .unwrap();
    test_manager
        .persist_and_cache_rotation_messages(epoch, repairable, &diverged_later)
        .unwrap();
    let test_manager = Arc::new(FairRwLock::new(test_manager));

    let mut other_managers_map = HashMap::new();
    for (i, mgr, _) in dealers {
        other_managers_map.insert(rotation_setup.setup.address(i), mgr);
    }
    let (mut mgr3, out3) = rotation_setup.create_receiver_with_memory_store(3);
    mgr3.set_previous_output(out3);
    other_managers_map.insert(rotation_setup.setup.address(3), mgr3);
    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    let _ = MpcManager::prepare_previous_output(
        &test_manager,
        &rotation_certs,
        &[],
        &mock_p2p,
        &test_metrics(),
        RotationRole::DealerAndParty,
    )
    .await;

    let stored_later = test_manager
        .read()
        .unwrap()
        .public_messages_store
        .get_rotation_messages(epoch, &repairable)
        .unwrap()
        .expect("the later dealer's message is still present");
    assert_ne!(
        stored_rows::rotation_messages_hash(&stored_later),
        repairable_certified_hash,
        "reconstruction fails on the unrepairable dealer first, so the walk must stop there",
    );
}

#[test]
fn test_process_certified_rotation_message_skips_processed_shares() {
    let rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();

    // Create receiver (party 2 with weight=40)
    let (mut receiver_manager, receiver_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(2);

    // Create rotation dealer (party 0 with weight=30, so 30 rotation messages)
    let (_, dealer_dkg_output, rotation_messages) = rotation_setup.create_rotation_dealer(0);
    let rotation_dealer_addr = rotation_setup.setup.address(0);

    // Verify we have enough rotation messages for this test
    let rotation_map = match &rotation_messages {
        Messages::Rotation(map) => map,
        Messages::Dkg(_) | Messages::NonceGenerationAvid(_) | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected rotation messages")
        }
    };
    assert!(
        rotation_map.len() >= 3,
        "Need at least 3 rotation messages for this test"
    );

    // Store rotation messages in receiver's state
    receiver_manager
        .current_rotation_messages
        .insert(rotation_dealer_addr, rotation_map.clone());

    // Process all shares to get valid outputs
    receiver_manager
        .try_sign_rotation_messages(
            &receiver_dkg_output,
            rotation_dealer_addr,
            &rotation_messages,
        )
        .unwrap();

    // Setup test scenario with 3 shares:
    // - Share 1: Keep output (should be skipped - already processed)
    // - Share 2: Remove output (should be re-processed)
    // - Share 3: Remove output, add complaint (should be skipped - pending complaint)
    let mut share_indices: Vec<_> = rotation_map.keys().copied().collect();
    share_indices.sort();
    let share1_index = share_indices[0];
    let share2_index = share_indices[1];
    let share3_index = share_indices[2];

    // Rotation: outputs keyed by share index
    let share1_original_output = receiver_manager
        .dealer_outputs
        .get(&DealerOutputsKey::Rotation(
            rotation_dealer_addr,
            share1_index,
        ))
        .expect("Share 1 should have output")
        .clone();

    // Remove share 2's output (will be re-processed)
    receiver_manager
        .dealer_outputs
        .remove(&DealerOutputsKey::Rotation(
            rotation_dealer_addr,
            share2_index,
        ));

    // Remove share 3's output and add a complaint
    receiver_manager
        .dealer_outputs
        .remove(&DealerOutputsKey::Rotation(
            rotation_dealer_addr,
            share3_index,
        ));

    // Create a real complaint using a cheating message for share 3
    let share3_value = dealer_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == share3_index)
        .map(|s| s.value)
        .unwrap();
    let cheating_msg = create_cheating_rotation_message(
        &rotation_setup.setup,
        &receiver_manager.current_session_id(),
        &rotation_dealer_addr,
        share3_value,
        share3_index,
        2, // Corrupt receiver's share (party_id = 2)
        &mut rng,
    );
    let session_id = receiver_manager
        .current_session_id()
        .rotation_session_id(&rotation_dealer_addr, share3_index);
    let receiver = avss::Receiver::new(
        receiver_manager.mpc_config.nodes.clone(),
        receiver_manager.party_id().unwrap(),
        Parameters {
            t: receiver_manager.mpc_config.threshold,
            f: receiver_manager.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        None,
        receiver_manager.encryption_key().unwrap().inner().clone(),
    )
    .unwrap();
    let complaint = match receiver
        .process_message(&cheating_msg.1, &mut rand::thread_rng())
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint from corrupted share"),
    };
    let epoch = receiver_manager.mpc_config.epoch;
    receiver_manager.complaints_to_process.insert(
        ComplaintsToProcessKey::Rotation {
            epoch,
            dealer: rotation_dealer_addr,
            share_index: share3_index,
        },
        ProtocolComplaint::Avss(complaint),
    );

    let outputs_before = receiver_manager.dealer_outputs.len();
    let owned_share_indices = receiver_manager
        .previous_share_ids_of(&rotation_dealer_addr)
        .unwrap();

    // Call process_certified_rotation_message
    receiver_manager
        .process_certified_rotation_message(
            &rotation_dealer_addr,
            &dealer_dkg_output,
            &owned_share_indices,
        )
        .unwrap();

    // Verify share 1: output unchanged (skipped because already had output)
    // Rotation: outputs keyed by share index
    let share1_output_after = receiver_manager
        .dealer_outputs
        .get(&DealerOutputsKey::Rotation(
            rotation_dealer_addr,
            share1_index,
        ))
        .expect("Share 1 should still have output");
    assert_eq!(
        share1_output_after.my_shares.shares.len(),
        share1_original_output.my_shares.shares.len(),
        "Share 1 output should not be overwritten"
    );

    // Verify share 2: was re-processed (new output created)
    assert!(
        receiver_manager
            .dealer_outputs
            .contains_key(&DealerOutputsKey::Rotation(
                rotation_dealer_addr,
                share2_index
            )),
        "Share 2 should be re-processed"
    );

    // Verify share 3: NOT processed (skipped due to complaint)
    assert!(
        !receiver_manager
            .dealer_outputs
            .contains_key(&DealerOutputsKey::Rotation(
                rotation_dealer_addr,
                share3_index
            )),
        "Share 3 should not have output (skipped due to complaint)"
    );
    assert!(
        receiver_manager
            .complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Rotation {
                epoch: receiver_manager.mpc_config.epoch,
                dealer: rotation_dealer_addr,
                share_index: share3_index,
            }),
        "Share 3 complaint should still exist"
    );

    // Verify only one new output was added (share 2)
    assert_eq!(
        receiver_manager.dealer_outputs.len() - outputs_before,
        1,
        "Only share 2 should be added"
    );
}

#[tokio::test]
async fn test_recover_rotation_shares_via_complaint_success() {
    let rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();
    // RotationTestSetup uses weights [30, 20, 40, 10, 20] (total = 120, threshold = 42)

    // Create test party (validator 2, weight=40) - this party will be the victim
    let test_party_idx = 2;
    let (mut test_manager, _test_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(test_party_idx);
    let test_addr = rotation_setup.setup.address(test_party_idx);

    // Create rotation dealer (validator 0, weight=30)
    let dealer_idx = 0;
    let (mut dealer_manager, dealer_dkg_output, valid_rotation_messages) =
        rotation_setup.create_rotation_dealer_with_memory_store(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);
    dealer_manager.set_previous_output(dealer_dkg_output.clone());

    // Get the rotation messages map
    let valid_rotation_map = match &valid_rotation_messages {
        Messages::Rotation(map) => map.clone(),
        Messages::Dkg(_) | Messages::NonceGenerationAvid(_) | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected rotation messages")
        }
    };

    // Get the share index and value for the first rotation message
    let first_share_index = *valid_rotation_map.keys().next().unwrap();
    let share_value = dealer_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == first_share_index)
        .map(|s| s.value)
        .unwrap();

    // Create a cheating rotation message that corrupts the share for test_party_idx
    // Use the test_manager's session_id which is the base session_id for rotation
    let (cheating_share_index, cheating_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &test_manager.current_session_id(),
        &dealer_addr,
        share_value,
        first_share_index,
        test_party_idx as u16, // Corrupt the test party's share
        &mut rng,
    );

    // Create rotation messages with the cheating message replacing the first valid one
    let mut cheating_map = valid_rotation_map.clone();
    cheating_map.insert(cheating_share_index, cheating_message.clone());
    let cheating_messages = Messages::Rotation(cheating_map);

    // Store the cheating messages in test manager
    let cheating_map_ref = match &cheating_messages {
        Messages::Rotation(m) => m,
        _ => unreachable!(),
    };
    test_manager
        .current_rotation_messages
        .insert(dealer_addr, cheating_map_ref.clone());

    // Test party processes cheating message with their CORRECT key, generating a complaint
    let session_id = test_manager
        .current_session_id()
        .rotation_session_id(&dealer_addr, first_share_index);
    let receiver = avss::Receiver::new(
        test_manager.mpc_config.nodes.clone(),
        test_manager.party_id().unwrap(),
        Parameters {
            t: test_manager.mpc_config.threshold,
            f: test_manager.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        None, // No expected commitment
        test_manager.encryption_key().unwrap().inner().clone(),
    )
    .unwrap();
    let valid_complaint = match receiver
        .process_message(&cheating_message, &mut rand::thread_rng())
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint from corrupted share"),
    };

    let epoch = test_manager.mpc_config.epoch;
    test_manager.complaints_to_process.insert(
        ComplaintsToProcessKey::Rotation {
            epoch,
            dealer: dealer_addr,
            share_index: first_share_index,
        },
        ProtocolComplaint::Avss(valid_complaint),
    );

    // Create other managers who have the cheating messages and can respond to complaints
    // These parties CAN decrypt their shares correctly (only test party's share is corrupted)
    let mut other_managers_map = HashMap::new();
    for i in [1usize, 3, 4] {
        let (mut manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        manager.set_previous_output(output.clone());
        // Store the cheating messages - other parties can still process them
        manager
            .current_rotation_messages
            .insert(dealer_addr, cheating_map_ref.clone());
        // Other parties process and get valid outputs (their shares are not corrupted)
        manager
            .try_sign_rotation_messages(&output, dealer_addr, &cheating_messages)
            .unwrap();
        other_managers_map.insert(rotation_setup.setup.address(i), manager);
    }

    // Add dealer to other managers (dealer also has the cheating message since they created it)
    dealer_manager
        .current_rotation_messages
        .insert(dealer_addr, cheating_map_ref.clone());
    dealer_manager
        .try_sign_rotation_messages(&dealer_dkg_output, dealer_addr, &cheating_messages)
        .unwrap();
    other_managers_map.insert(dealer_addr, dealer_manager);

    let mock_p2p = MockP2PChannel::new(other_managers_map, test_addr);

    // Get signers (parties who can respond to complaint)
    let signers: Vec<Address> = [0usize, 1, 3, 4]
        .iter()
        .map(|&i| rotation_setup.setup.address(i))
        .collect();

    assert!(
        test_manager
            .complaints_to_process
            .contains_key(&ComplaintsToProcessKey::Rotation {
                epoch: test_manager.mpc_config.epoch,
                dealer: dealer_addr,
                share_index: first_share_index,
            }),
        "Should have complaint before recovery"
    );
    assert!(
        !test_manager
            .dealer_outputs
            .contains_key(&DealerOutputsKey::Rotation(dealer_addr, first_share_index)),
        "Should not have output before recovery"
    );

    let test_manager = Arc::new(FairRwLock::new(test_manager));

    // Call recover_rotation_shares_via_complaints
    let result = MpcManager::recover_rotation_shares_via_complaints(
        &test_manager,
        &dealer_addr,
        cheating_map_ref,
        signers,
        &mock_p2p,
        rotation_setup.setup.epoch(),
        &test_metrics(),
    )
    .await;

    // Recovery should succeed
    assert!(
        result.is_ok(),
        "Recovery should succeed: {:?}",
        result.err()
    );

    let recovered = result.unwrap();
    assert!(
        recovered.contains_key(&first_share_index),
        "Recovered output should be returned for the share index"
    );
    {
        let mgr = test_manager.read().unwrap();
        assert!(
            !mgr.dealer_outputs
                .contains_key(&DealerOutputsKey::Rotation(dealer_addr, first_share_index)),
            "recover_rotation_shares_via_complaints must not touch the global dealer_outputs"
        );
        assert!(
            mgr.complaints_to_process
                .contains_key(&ComplaintsToProcessKey::Rotation {
                    epoch: mgr.mpc_config.epoch,
                    dealer: dealer_addr,
                    share_index: first_share_index,
                }),
            "recover_rotation_shares_via_complaints must leave the complaint for the caller to clear atomically"
        );
    }
}

#[test]
fn test_rotation_complaints_are_scoped_to_the_epoch_in_their_key() {
    let rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();

    let test_party_idx = 2;
    let (mut test_manager, _test_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(test_party_idx);

    let dealer_idx = 0;
    let (_dealer_manager, dealer_dkg_output, valid_rotation_messages) =
        rotation_setup.create_rotation_dealer_with_memory_store(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let valid_rotation_map = match &valid_rotation_messages {
        Messages::Rotation(map) => map.clone(),
        Messages::Dkg(_) | Messages::NonceGenerationAvid(_) | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected rotation messages")
        }
    };

    let first_share_index = *valid_rotation_map.keys().next().unwrap();
    let share_value = dealer_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == first_share_index)
        .map(|s| s.value)
        .unwrap();

    let (_cheating_share_index, cheating_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &test_manager.current_session_id(),
        &dealer_addr,
        share_value,
        first_share_index,
        test_party_idx as u16,
        &mut rng,
    );

    let session_id = test_manager
        .current_session_id()
        .rotation_session_id(&dealer_addr, first_share_index);
    let receiver = avss::Receiver::new(
        test_manager.mpc_config.nodes.clone(),
        test_manager.party_id().unwrap(),
        Parameters {
            t: test_manager.mpc_config.threshold,
            f: test_manager.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        None,
        test_manager.encryption_key().unwrap().inner().clone(),
    )
    .unwrap();
    let complaint = match receiver
        .process_message(&cheating_message, &mut rng)
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint from corrupted share"),
    };

    let epoch = test_manager.mpc_config.epoch;
    let previous_epoch = epoch - 1;

    test_manager.complaints_to_process.insert(
        ComplaintsToProcessKey::Rotation {
            epoch: previous_epoch,
            dealer: dealer_addr,
            share_index: first_share_index,
        },
        ProtocolComplaint::Avss(complaint.clone()),
    );

    let contexts = test_manager
        .prepare_rotation_complain_requests(&dealer_addr, &valid_rotation_map, epoch)
        .unwrap();
    assert!(
        contexts.is_empty(),
        "the current epoch must not consume a complaint keyed to the previous epoch"
    );

    test_manager.complaints_to_process.insert(
        ComplaintsToProcessKey::Rotation {
            epoch,
            dealer: dealer_addr,
            share_index: first_share_index,
        },
        ProtocolComplaint::Avss(complaint),
    );

    let contexts = test_manager
        .prepare_rotation_complain_requests(&dealer_addr, &valid_rotation_map, epoch)
        .unwrap();
    assert_eq!(
        contexts.len(),
        1,
        "the current epoch must still consume a complaint keyed to it"
    );
    assert_eq!(contexts[0].request.epoch, epoch);
    assert_eq!(contexts[0].request.share_index, Some(first_share_index));
}

#[test]
fn base_session_id_for_epoch_honours_both_arguments() {
    let setup = TestSetup::new(4);
    let manager = setup.create_manager(0);
    let epoch = manager.mpc_config.epoch;

    assert_eq!(
        manager.base_session_id_for_epoch(epoch, &ProtocolType::KeyRotation),
        SessionId::new(TEST_CHAIN_ID, epoch, &ProtocolType::KeyRotation),
        "the manager's cached Dkg id must not stand in for another protocol"
    );
    assert_eq!(
        manager.base_session_id_for_epoch(epoch + 7, &ProtocolType::Dkg),
        SessionId::new(TEST_CHAIN_ID, epoch + 7, &ProtocolType::Dkg),
        "a non-current epoch must use the epoch passed, not previous_epoch"
    );
}

#[test]
fn test_handle_complain_request_success() {
    let rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();

    // Create victim party (validator 2, weight=40) who will generate a complaint
    let victim_idx = 2;
    let (victim_manager, victim_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(victim_idx);

    // Create rotation dealer (validator 0, weight=30)
    let dealer_idx = 0;
    let (_, dealer_dkg_output, valid_rotation_messages) =
        rotation_setup.create_rotation_dealer_with_memory_store(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    // Get the rotation messages map
    let valid_rotation_map = match &valid_rotation_messages {
        Messages::Rotation(map) => map.clone(),
        Messages::Dkg(_) | Messages::NonceGenerationAvid(_) | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected rotation messages")
        }
    };

    // Get share info for the first rotation message
    let first_share_index = *valid_rotation_map.keys().next().unwrap();
    let share_value = dealer_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == first_share_index)
        .map(|s| s.value)
        .unwrap();

    // Create a cheating rotation message that corrupts the share for victim
    let (cheating_share_index, cheating_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &victim_manager.current_session_id(),
        &dealer_addr,
        share_value,
        first_share_index,
        victim_idx as u16,
        &mut rng,
    );

    // Create rotation messages with the cheating message
    let mut cheating_map = valid_rotation_map.clone();
    cheating_map.insert(cheating_share_index, cheating_message.clone());
    let cheating_messages = Messages::Rotation(cheating_map);

    // Victim processes cheating message and generates a complaint
    let session_id = victim_manager
        .current_session_id()
        .rotation_session_id(&dealer_addr, first_share_index);
    let commitment = victim_dkg_output
        .commitments
        .get(&first_share_index)
        .copied();
    let receiver = avss::Receiver::new(
        victim_manager.mpc_config.nodes.clone(),
        victim_manager.party_id().unwrap(),
        Parameters {
            t: victim_manager.mpc_config.threshold,
            f: victim_manager.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        commitment,
        victim_manager.encryption_key().unwrap().inner().clone(),
    )
    .unwrap();
    let complaint = match receiver
        .process_message(&cheating_message, &mut rand::thread_rng())
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint from corrupted share"),
    };

    // Create responder party (validator 1) who can handle the complaint
    let responder_idx = 1;
    let (mut responder_manager, responder_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(responder_idx);
    responder_manager.set_previous_output(responder_dkg_output.clone());

    // Responder stores the cheating messages
    if let Messages::Rotation(ref msgs) = cheating_messages {
        responder_manager
            .current_rotation_messages
            .insert(dealer_addr, msgs.clone());
    }

    // Responder processes and gets valid outputs (their shares are not corrupted)
    responder_manager
        .try_sign_rotation_messages(&responder_dkg_output, dealer_addr, &cheating_messages)
        .unwrap();

    // Create the complaint request for a specific share index.
    let request = ComplainRequest {
        dealer: dealer_addr,
        share_index: Some(first_share_index),
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
        protocol_type: ProtocolTypeIndicator::KeyRotation,
        epoch: responder_manager.mpc_config.epoch,
    };

    // Handle the complaint request
    let result = responder_manager
        .handle_complain_request(rotation_setup.setup.address(victim_idx), &request);

    assert!(
        result.is_ok(),
        "Should successfully handle complaint: {:?}",
        result.err()
    );
    let response = result.unwrap();
    // Response carries only the responder's shares for the complained share index.
    match &response {
        ComplaintResponse::Rotation(_) => {}
        ComplaintResponse::Dkg(_) | ComplaintResponse::NonceGenerationAvid(_) => {
            panic!("Expected rotation complaint response")
        }
    };

    // Verify response is cached keyed by (dealer, share_index)
    assert!(
        responder_manager
            .complaint_responses
            .contains_key(&ComplaintResponsesKey::Rotation {
                dealer: dealer_addr,
                share_index: first_share_index,
            }),
        "Response should be cached"
    );

    let served_from_cache = responder_manager
        .handle_complain_request(rotation_setup.setup.address(victim_idx), &request);
    assert!(
        served_from_cache.is_ok(),
        "Repeat request must still be served from cache: {:?}",
        served_from_cache.err()
    );

    // Share-index discrimination: the same complaint must NOT validate against
    // a different share_index's AVSS instance.
    if let Some(&other_share_index) = valid_rotation_map.keys().find(|&&k| k != first_share_index) {
        let mismatched_request = ComplainRequest {
            share_index: Some(other_share_index),
            ..request.clone()
        };
        let mismatched_result = responder_manager.handle_complain_request(
            rotation_setup.setup.address(victim_idx),
            &mismatched_request,
        );
        assert!(
            mismatched_result.is_err(),
            "Complaint authored against share_index {first_share_index} must not validate \
             against share_index {other_share_index}"
        );
    }
}

#[test]
fn test_handle_complain_request_rejects_dealer_that_does_not_own_the_share_index() {
    let rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();

    let victim_idx = 2;
    let (victim_manager, victim_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(victim_idx);

    let dealer_idx = 0;
    let (_, dealer_dkg_output, valid_rotation_messages) =
        rotation_setup.create_rotation_dealer_with_memory_store(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let valid_rotation_map = match &valid_rotation_messages {
        Messages::Rotation(map) => map.clone(),
        Messages::Dkg(_) | Messages::NonceGenerationAvid(_) | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected rotation messages")
        }
    };
    let first_share_index = *valid_rotation_map.keys().next().unwrap();
    let share_value = dealer_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == first_share_index)
        .map(|s| s.value)
        .unwrap();

    let (cheating_share_index, cheating_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &victim_manager.current_session_id(),
        &dealer_addr,
        share_value,
        first_share_index,
        victim_idx as u16,
        &mut rng,
    );
    let mut cheating_map = valid_rotation_map.clone();
    cheating_map.insert(cheating_share_index, cheating_message.clone());
    let cheating_messages = Messages::Rotation(cheating_map);

    let session_id = victim_manager
        .current_session_id()
        .rotation_session_id(&dealer_addr, first_share_index);
    let commitment = victim_dkg_output
        .commitments
        .get(&first_share_index)
        .copied();
    let receiver = avss::Receiver::new(
        victim_manager.mpc_config.nodes.clone(),
        victim_manager.party_id().unwrap(),
        Parameters {
            t: victim_manager.mpc_config.threshold,
            f: victim_manager.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        commitment,
        victim_manager.encryption_key().unwrap().inner().clone(),
    )
    .unwrap();
    let complaint = match receiver
        .process_message(&cheating_message, &mut rand::thread_rng())
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint from corrupted share"),
    };

    let responder_idx = 1;
    let (mut responder_manager, responder_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(responder_idx);
    responder_manager.set_previous_output(responder_dkg_output.clone());

    if let Messages::Rotation(ref msgs) = cheating_messages {
        responder_manager
            .current_rotation_messages
            .insert(dealer_addr, msgs.clone());
    }
    responder_manager
        .try_sign_rotation_messages(&responder_dkg_output, dealer_addr, &cheating_messages)
        .unwrap();

    let attacker_addr = rotation_setup.setup.address(3);
    assert_ne!(attacker_addr, dealer_addr);
    if let Messages::Rotation(ref msgs) = cheating_messages {
        responder_manager
            .current_rotation_messages
            .insert(attacker_addr, msgs.clone());
    }

    let request = ComplainRequest {
        dealer: attacker_addr,
        share_index: Some(first_share_index),
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
        protocol_type: ProtocolTypeIndicator::KeyRotation,
        epoch: responder_manager.mpc_config.epoch,
    };

    let err = match responder_manager
        .handle_complain_request(rotation_setup.setup.address(victim_idx), &request)
    {
        Ok(_) => panic!(
            "must reject a complaint naming a dealer that does not own share_index \
             {first_share_index}"
        ),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains(&format!("does not belong to dealer {attacker_addr}")),
        "expected the complaint arm's ownership rejection naming {attacker_addr}, got: {err}"
    );
}

#[test]
fn test_rotation_output_lookup_is_not_shared_across_dealers() {
    let rotation_setup = RotationTestSetup::new();

    let dealer_idx = 0;
    let (_, dealer_dkg_output, rotation_messages) =
        rotation_setup.create_rotation_dealer_with_memory_store(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let rotation_map = match &rotation_messages {
        Messages::Rotation(map) => map.clone(),
        Messages::Dkg(_) | Messages::NonceGenerationAvid(_) | Messages::AvidNonceRetrieval(_) => {
            panic!("Expected rotation messages")
        }
    };
    let share_index = *rotation_map.keys().next().unwrap();
    let dealer_message = rotation_map.get(&share_index).unwrap().clone();

    let responder_idx = 1;
    let (mut responder_manager, responder_dkg_output) =
        rotation_setup.create_receiver_with_memory_store(responder_idx);
    responder_manager.set_previous_output(responder_dkg_output.clone());
    responder_manager
        .current_rotation_messages
        .insert(dealer_addr, rotation_map.clone());
    responder_manager
        .try_sign_rotation_messages(&responder_dkg_output, dealer_addr, &rotation_messages)
        .unwrap();

    let cached = responder_manager
        .dealer_outputs
        .get(&DealerOutputsKey::Rotation(dealer_addr, share_index))
        .expect("the dealing dealer's output must be cached")
        .clone();

    let own_session_id = responder_manager
        .current_session_id()
        .rotation_session_id(&dealer_addr, share_index);
    let own_ciphertexts = stored_rows::avss_ciphertexts(
        &responder_manager.shape_params(),
        responder_manager.mpc_config.epoch,
        &dealer_addr,
        &bcs::to_bytes(&dealer_message).unwrap(),
    )
    .unwrap();
    let own_lookup = responder_manager
        .get_or_derive_rotation_output(
            &dealer_addr,
            share_index,
            &dealer_message,
            &own_ciphertexts,
            responder_manager.mpc_config.epoch,
            &own_session_id,
        )
        .expect("the dealing dealer's own lookup must succeed");
    assert_eq!(
        bcs::to_bytes(&own_lookup).unwrap(),
        bcs::to_bytes(&cached).unwrap(),
        "the dealing dealer's lookup must return its own cached output"
    );

    let other_dealer = rotation_setup.setup.address(3);
    assert_ne!(other_dealer, dealer_addr);
    assert!(
        !responder_manager
            .dealer_outputs
            .contains_key(&DealerOutputsKey::Rotation(other_dealer, share_index)),
        "share index {share_index} must not resolve for a dealer that did not deal it"
    );

    let claimed_secret = dealer_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == share_index)
        .map(|s| s.value)
        .unwrap();
    let (_, other_dealer_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &responder_manager.current_session_id(),
        &other_dealer,
        claimed_secret,
        share_index,
        4,
        &mut rand::thread_rng(),
    );
    let other_session_id = responder_manager
        .current_session_id()
        .rotation_session_id(&other_dealer, share_index);
    let other_ciphertexts = stored_rows::avss_ciphertexts(
        &responder_manager.shape_params(),
        responder_manager.mpc_config.epoch,
        &other_dealer,
        &bcs::to_bytes(&other_dealer_message).unwrap(),
    )
    .unwrap();
    let derived = responder_manager
        .get_or_derive_rotation_output(
            &other_dealer,
            share_index,
            &other_dealer_message,
            &other_ciphertexts,
            responder_manager.mpc_config.epoch,
            &other_session_id,
        )
        .expect("a message authored under the claiming dealer's own session must derive");
    assert_ne!(
        bcs::to_bytes(&derived).unwrap(),
        bcs::to_bytes(&cached).unwrap(),
        "a lookup naming {other_dealer} returned the output dealt by {dealer_addr}"
    );
}

/// Shared store that can be cloned and reused across manager restarts.
#[derive(Clone)]
struct SharedMemoryStore {
    inner: Arc<std::sync::Mutex<InMemoryPublicMessagesStore>>,
}

impl SharedMemoryStore {
    fn new() -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(InMemoryPublicMessagesStore::new())),
        }
    }
}

impl PublicMessagesStore for SharedMemoryStore {
    fn store_dealer_message(
        &self,
        _epoch: u64,
        dealer: &Address,
        message: &avss::Message,
    ) -> anyhow::Result<()> {
        self.inner
            .lock()
            .unwrap()
            .store_dealer_message(0, dealer, message)
    }

    fn get_dealer_message(&self, epoch: u64, dealer: &Address) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner.lock().unwrap().get_dealer_message(epoch, dealer)
    }

    fn list_all_dealer_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        self.inner.lock().unwrap().list_all_dealer_messages()
    }

    fn store_rotation_messages(
        &self,
        _epoch: u64,
        dealer: &Address,
        messages: &RotationMessages,
    ) -> anyhow::Result<()> {
        self.inner
            .lock()
            .unwrap()
            .store_rotation_messages(0, dealer, messages)
    }

    fn get_rotation_messages(
        &self,
        epoch: u64,
        dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner
            .lock()
            .unwrap()
            .get_rotation_messages(epoch, dealer)
    }

    fn list_all_rotation_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        self.inner.lock().unwrap().list_all_rotation_messages()
    }

    fn store_avid_round_state(
        &self,
        _epoch: u64,
        batch_index: u32,
        dealer: &Address,
        state: &AvidRoundState,
    ) -> anyhow::Result<()> {
        self.inner
            .lock()
            .unwrap()
            .store_avid_round_state(0, batch_index, dealer, state)
    }

    fn get_avid_round_state(
        &self,
        epoch: u64,
        batch_index: u32,
        dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner
            .lock()
            .unwrap()
            .get_avid_round_state(epoch, batch_index, dealer)
    }

    fn list_avid_round_states(&self, batch_index: u32) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        self.inner
            .lock()
            .unwrap()
            .list_avid_round_states(batch_index)
    }

    fn store_avid_held_echoes(
        &self,
        epoch: u64,
        batch_index: u32,
        dealer: &Address,
        held: &HeldAvidEchoes,
    ) -> anyhow::Result<()> {
        self.inner
            .lock()
            .unwrap()
            .store_avid_held_echoes(epoch, batch_index, dealer, held)
    }

    fn get_avid_held_echoes(
        &self,
        epoch: u64,
        batch_index: u32,
        dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner
            .lock()
            .unwrap()
            .get_avid_held_echoes(epoch, batch_index, dealer)
    }

    fn store_avid_dealer_builder(
        &self,
        epoch: u64,
        batch_index: u32,
        builder: &batch_avss_avid::AvssMessageBuilder,
    ) -> anyhow::Result<()> {
        self.inner
            .lock()
            .unwrap()
            .store_avid_dealer_builder(epoch, batch_index, builder)
    }

    fn get_avid_dealer_builder(
        &self,
        epoch: u64,
        batch_index: u32,
    ) -> anyhow::Result<Option<batch_avss_avid::AvssMessageBuilder>> {
        self.inner
            .lock()
            .unwrap()
            .get_avid_dealer_builder(epoch, batch_index)
    }
}

#[test]
fn test_dealer_restart_reuses_stored_rotation_messages() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    let dealer_index = 0;
    let dealer_addr = rotation_setup.setup.address(dealer_index);

    // Create a shared store that persists across "restarts"
    let shared_store = SharedMemoryStore::new();

    // Phase 1: Create dealer, generate rotation messages, store them
    let original_messages = {
        let mut dealer_manager = rotation_setup
            .setup
            .create_manager_with_store(dealer_index, Arc::new(shared_store.clone()));

        // Process DKG messages to complete initial DKG
        for (i, message) in rotation_setup.dealer_messages.iter().enumerate() {
            let addr = rotation_setup
                .setup
                .address(rotation_setup.dealer_indices[i]);
            receive_dealer_messages(&mut dealer_manager, message, addr).unwrap();
        }
        let dkg_output = dealer_manager
            .complete_dkg(rotation_setup.certificates.keys().copied())
            .unwrap();

        // Clear DKG state to prepare for rotation
        dealer_manager.current_dkg_messages.clear();
        dealer_manager.dealer_outputs.clear();
        rotation_setup.install_previous_committee(&mut dealer_manager);
        rotation_setup.switch_to_rotation(&mut dealer_manager);

        // Create and store rotation messages
        let msgs = dealer_manager.create_rotation_messages(&dkg_output, &mut rng);
        dealer_manager
            .persist_and_cache_rotation_messages(
                dealer_manager.mpc_config.epoch,
                dealer_addr,
                &msgs,
            )
            .unwrap();

        // Return the messages for comparison
        msgs
    };
    // dealer_manager is dropped here, simulating a crash/restart

    // Phase 2: Create new manager with same store, verify messages are loaded
    let mut new_dealer_manager = rotation_setup
        .setup
        .create_manager_with_store(dealer_index, Arc::new(shared_store.clone()));

    // Process DKG messages again (needed for DKG output)
    for (i, message) in rotation_setup.dealer_messages.iter().enumerate() {
        let addr = rotation_setup
            .setup
            .address(rotation_setup.dealer_indices[i]);
        receive_dealer_messages(&mut new_dealer_manager, message, addr).unwrap();
    }
    let dkg_output = new_dealer_manager
        .complete_dkg(rotation_setup.certificates.keys().copied())
        .unwrap();
    new_dealer_manager.current_dkg_messages.clear();
    new_dealer_manager.dealer_outputs.clear();
    rotation_setup.install_previous_committee(&mut new_dealer_manager);
    rotation_setup.switch_to_rotation(&mut new_dealer_manager);

    // Load rotation messages from store (simulating restart recovery)
    let stored_messages: RotationMessages = bcs::from_bytes(
        &shared_store
            .get_rotation_messages(0, &dealer_addr)
            .unwrap()
            .expect("Rotation messages should be in store"),
    )
    .unwrap();

    // Verify the stored messages match the original
    assert_eq!(
        stored_messages.len(),
        original_messages.len(),
        "Should have same number of rotation messages"
    );
    for (share_index, original_msg) in &original_messages {
        let stored_msg = stored_messages
            .get(share_index)
            .expect("Should have message for share index");
        // Compare message hashes (messages contain random elements, so compare hashes)
        let original_hash =
            Messages::Rotation(std::iter::once((*share_index, original_msg.clone())).collect())
                .compute_hash();
        let stored_hash =
            Messages::Rotation(std::iter::once((*share_index, stored_msg.clone())).collect())
                .compute_hash();
        assert_eq!(
            original_hash, stored_hash,
            "Stored message should match original for share index {}",
            share_index
        );
    }

    // Load into rotation_messages (what would happen on restart)
    new_dealer_manager
        .current_rotation_messages
        .insert(dealer_addr, stored_messages.clone());

    // Verify the manager would reuse these messages
    match new_dealer_manager
        .current_rotation_messages
        .get(&dealer_addr)
    {
        Some(msgs) => {
            assert_eq!(
                msgs.len(),
                original_messages.len(),
                "Loaded messages should match original"
            );
        }
        None => panic!("Expected rotation messages to be loaded"),
    }

    // Verify we can sign with the loaded messages
    let rotation_messages = Messages::Rotation(stored_messages);
    let signature =
        new_dealer_manager.try_sign_rotation_messages(&dkg_output, dealer_addr, &rotation_messages);
    assert!(
        signature.is_ok(),
        "Should be able to sign with loaded messages: {:?}",
        signature.err()
    );
}

#[test]
fn test_party_restart_uses_stored_rotation_messages() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    // RotationTestSetup uses weights [30, 20, 40, 10, 20] (total = 120, threshold = 42)

    let party_index = 3; // Not a dealer in rotation (dealers are 0, 1, 2)

    // Phase 1: Create rotation messages from dealers
    // First, complete DKG for each dealer to get their DKG outputs
    let mut dealer_dkg_outputs = Vec::new();
    let mut rotation_messages_map = HashMap::new();

    for dealer_idx in [0usize, 1, 2] {
        let dealer_addr = rotation_setup.setup.address(dealer_idx);
        let mut dealer_manager = rotation_setup.setup.create_manager(dealer_idx);

        // Complete DKG for dealer
        for (i, message) in rotation_setup.dealer_messages.iter().enumerate() {
            let addr = rotation_setup
                .setup
                .address(rotation_setup.dealer_indices[i]);
            receive_dealer_messages(&mut dealer_manager, message, addr).unwrap();
        }
        let dealer_dkg_output = dealer_manager
            .complete_dkg(rotation_setup.certificates.keys().copied())
            .unwrap();

        // Create rotation messages
        let rotation_msgs = dealer_manager.create_rotation_messages(&dealer_dkg_output, &mut rng);
        rotation_messages_map.insert(dealer_addr, rotation_msgs);
        dealer_dkg_outputs.push((dealer_idx, dealer_dkg_output));
    }

    // Phase 2: Pre-populate store with rotation messages (simulating what was stored before restart)
    let shared_store = SharedMemoryStore::new();
    for (dealer_addr, rotation_msgs) in &rotation_messages_map {
        shared_store
            .inner
            .lock()
            .unwrap()
            .store_rotation_messages(0, dealer_addr, rotation_msgs)
            .unwrap();
    }

    // Phase 3: Create party manager with pre-populated store (simulating restart)
    let mut party_manager = rotation_setup
        .setup
        .create_manager_with_store(party_index, Arc::new(shared_store.clone()));
    // No `switch_to_rotation`: this manager runs DKG below, which derives
    // against the Dkg base. Verified — switching here fails the test.
    rotation_setup.install_previous_committee(&mut party_manager);

    // Verify rotation messages were loaded from store
    for dealer_addr in rotation_messages_map.keys() {
        assert!(
            party_manager
                .current_rotation_messages
                .contains_key(dealer_addr),
            "Rotation messages for dealer {:?} should be loaded from store",
            dealer_addr
        );
    }

    // Phase 4: Complete DKG (needed to get previous_output for key rotation)
    for (i, message) in rotation_setup.dealer_messages.iter().enumerate() {
        let addr = rotation_setup
            .setup
            .address(rotation_setup.dealer_indices[i]);
        receive_dealer_messages(&mut party_manager, message, addr).unwrap();
    }
    let dkg_output = party_manager
        .complete_dkg(rotation_setup.certificates.keys().copied())
        .unwrap();

    // Clear DKG outputs but keep rotation messages (they were loaded from store)
    party_manager.dealer_outputs.clear();

    // Phase 5: Process rotation messages and complete key rotation
    // The rotation messages are already in dealer_messages (loaded from store)
    // We need to process them to populate dealer_outputs
    for (dealer_addr, rotation_msgs) in &rotation_messages_map {
        for (share_index, message) in rotation_msgs {
            let output_key = DealerOutputsKey::Rotation(*dealer_addr, *share_index);
            let complaint_key = ComplaintsToProcessKey::Rotation {
                epoch: party_manager.mpc_config.epoch,
                dealer: *dealer_addr,
                share_index: *share_index,
            };
            if party_manager.dealer_outputs.contains_key(&output_key) {
                continue;
            }
            let session_id = party_manager
                .current_session_id()
                .rotation_session_id(dealer_addr, *share_index);
            party_manager
                .process_and_store_message(
                    party_manager.mpc_config.nodes.clone(),
                    party_manager.party_id().unwrap(),
                    party_manager.mpc_config.threshold,
                    &session_id,
                    message,
                    None,
                    output_key,
                    complaint_key,
                )
                .unwrap();
        }
    }

    // Get certified share indices
    let certified_share_indices: Vec<(Address, ShareIndex)> = party_manager
        .dealer_outputs
        .keys()
        .filter_map(|k| match k {
            DealerOutputsKey::Rotation(dealer, idx) => Some((*dealer, *idx)),
            _ => None,
        })
        .collect();

    // Complete key rotation using stored messages
    let rotation_output = party_manager
        .complete_key_rotation(&dkg_output, &certified_share_indices, &[])
        .unwrap();

    // Verify the output is valid (public key should be derivable)
    assert!(
        !rotation_output.key_shares.shares.is_empty(),
        "Should have key shares from rotation"
    );
    assert_eq!(
        rotation_output.threshold, dkg_output.threshold,
        "Rotation output threshold should match DKG threshold"
    );
}

#[test]
fn test_reconstruct_previous_dkg_output_with_shifted_party_ids() {
    let mut rng = rand::thread_rng();

    // Previous committee: 5 members with weights [30, 20, 40, 10, 20]
    // (total=120, threshold=42). Dealers: 0, 1, 2, 4 (total weight=110 >= threshold).
    let rotation_setup = RotationTestSetup::new();
    let epoch = rotation_setup.setup.epoch(); // = 100

    // Complete DKG for all 5 members, storing messages in InMemoryPublicMessagesStore.
    // We need the DKG certificates and the stored messages for reconstruction.
    let mut dkg_outputs = Vec::new();
    let mut stores = Vec::new();
    for i in 0..5 {
        let (manager, output) = rotation_setup.create_receiver_with_memory_store(i);
        dkg_outputs.push(output);
        stores.push(manager.public_messages_store);
    }

    let expected_public_key = dkg_outputs[0].public_key;
    let certificates = rotation_setup.certificates();

    // Create a new member that, when inserted before existing members, shifts party_ids.
    // Previous committee order: addr_0=[0;32], addr_1=[1;32], addr_2=[2;32], addr_3=[3;32], addr_4=[4;32]
    // party_ids:                     0            1            2            3            4
    //
    // Insert new member between addr_1 and addr_2:
    // Target committee order:  addr_0, addr_1, new_addr, addr_2, addr_3, addr_4
    // party_ids:                  0       1        2        3        4        5
    //
    // addr_4's party_id shifts from 4 (previous) to 5 (target).
    let new_member_addr = Address::new([99u8; 32]);
    let new_member_encryption_key = EncryptionPrivateKey::new(&mut rng);
    let new_member_signing_key = Bls12381PrivateKey::generate(&mut rng);

    let previous_members: Vec<_> = rotation_setup.setup.committee().members().to_vec();
    let mut target_members: Vec<_> = previous_members.clone();
    // Insert new member at position 2 to shift members 2, 3, 4
    target_members.insert(
        2,
        CommitteeMember::new(
            new_member_addr,
            new_member_signing_key.public_key(),
            new_member_encryption_key.public_key(),
            2,
        ),
    );

    let target_epoch = epoch + 1;
    let previous_committee = Committee::new(
        previous_members,
        epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let target_committee = Committee::new(
        target_members,
        target_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );

    // Build CommitteeSet simulating a live reconfig:
    // epoch = 100 (current), pending_epoch_change = 101 (target)
    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut committees = BTreeMap::new();
    committees.insert(epoch, previous_committee);
    committees.insert(target_epoch, target_committee);
    committee_set
        .set_epoch(epoch)
        .set_pending_epoch_change(Some(target_epoch))
        .set_committees(committees);

    // Test with a shifted member (addr_4, previous party_id=4, target party_id=5).
    let shifted_member_index = 4usize;
    let shifted_addr = rotation_setup.setup.address(shifted_member_index);
    assert_eq!(
        committee_set
            .committees()
            .get(&target_epoch)
            .unwrap()
            .index_of(&shifted_addr),
        Some(5), // shifted from 4 to 5
        "Party ID should be shifted in target committee"
    );

    // Create an InMemoryPublicMessagesStore with the DKG messages from the original DKG.
    let store = InMemoryPublicMessagesStore::new();
    for (i, &dealer_idx) in rotation_setup.dealer_indices.iter().enumerate() {
        let dealer_addr = rotation_setup.setup.address(dealer_idx);
        let msg = match &rotation_setup.dealer_messages[i] {
            Messages::Dkg(m) => m,
            _ => panic!("Expected DKG message"),
        };
        store.store_dealer_message(0, &dealer_addr, msg).unwrap();
    }

    // Create MpcManager for the shifted member with the target committee.
    let manager = MpcManager::new(
        shifted_addr,
        &committee_set,
        target_epoch,
        ProtocolType::Dkg,
        Some(rotation_setup.setup.encryption_keys[shifted_member_index].clone()),
        Some(rotation_setup.setup.encryption_keys[shifted_member_index].clone()),
        Some(rotation_setup.setup.signing_keys[shifted_member_index].duplicate()),
        Arc::new(store),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None, // test_corrupt_shares_for
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .unwrap();

    // Verify the party_id shift
    assert_eq!(
        manager.party_id().unwrap(),
        5,
        "Target party_id should be 5"
    );
    assert_eq!(
        manager
            .previous_committee
            .as_ref()
            .unwrap()
            .index_of(&shifted_addr),
        Some(4),
        "Previous party_id should be 4"
    );

    // This would panic with "index out of bounds: the len is 5 but the index is 5"
    // if previous committee parameters were not used for decryption.
    let reconstructed = unwrap_reconstruction_success(
        manager
            .reconstruct_previous_output(&certificates, &HashMap::new())
            .unwrap(),
    );

    // Verify the reconstructed output matches the original DKG
    assert_eq!(
        reconstructed.public_key, expected_public_key,
        "Reconstructed public key should match original DKG"
    );
    assert_eq!(
        reconstructed.threshold, dkg_outputs[shifted_member_index].threshold,
        "Reconstructed threshold should match"
    );
    assert_eq!(
        reconstructed.key_shares.shares.len(),
        dkg_outputs[shifted_member_index].key_shares.shares.len(),
        "Should have same number of key shares"
    );
}

#[test]
fn test_reconstruct_previous_dkg_output_stops_at_threshold() {
    let mut rng = rand::thread_rng();

    // 5 members with weight 3 each. Total=15, f=floor(15*3333/10000)=4, threshold=15-2*4=7.
    // Each dealer has weight 3, so 3 dealers (weight 9) meet threshold.
    let weights = [3u16, 3, 3, 3, 3];
    let setup = TestSetup::with_weights(&weights);
    let epoch = setup.epoch(); // 100

    // Create 4 dealers (indices 0..4), each generates a DKG message.
    let dealer_indices: Vec<usize> = vec![0, 1, 2, 3];
    let mut dealer_managers: Vec<_> = dealer_indices
        .iter()
        .map(|&i| setup.create_manager(i))
        .collect();
    let dealer_messages: Vec<Messages> = dealer_managers
        .iter()
        .map(|dm| Messages::Dkg(dm.create_dealer_message(&mut rng)))
        .collect();

    // Every member (including a 5th non-dealer) receives all dealer messages.
    // We use member 4 as our reconstruction target.
    let target_index = 4usize;
    let mut target_manager = setup.create_manager(target_index);
    for (i, msg) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_indices[i]);
        receive_dealer_messages(&mut target_manager, msg, dealer_addr).unwrap();
        // Also have each dealer receive all messages (needed for certificate signing)
        for dm in dealer_managers.iter_mut() {
            let _ = receive_dealer_messages(dm, msg, dealer_addr);
        }
    }

    // Complete DKG with threshold subset (dealers 0,1,2 — weight 9 >= 7).
    let threshold_dealers: Vec<Address> =
        vec![setup.address(0), setup.address(1), setup.address(2)];
    let key_threshold = target_manager
        .complete_dkg(threshold_dealers.iter().copied())
        .unwrap()
        .public_key;

    // Complete DKG with all 4 dealers for comparison.
    let all_dealers: Vec<Address> = dealer_indices.iter().map(|&i| setup.address(i)).collect();
    // Reset outputs so we can call complete_dkg again with all dealers.
    target_manager.dealer_outputs.clear();
    for &i in &dealer_indices {
        target_manager
            .process_certified_dkg_message(setup.address(i))
            .unwrap();
    }
    let key_all = target_manager
        .complete_dkg(all_dealers.iter().copied())
        .unwrap()
        .public_key;

    // Sanity: adding extra dealers changes the public key.
    assert_ne!(
        key_threshold, key_all,
        "DKG is additive: different dealer sets must produce different keys"
    );

    // Create certificates for all 4 dealers (signed by dealers 0 and 1).
    let committee = setup.committee();
    let mut certificates = Vec::new();
    for (i, msg) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_indices[i]);
        let sigs: Vec<MemberSignature> = [0usize, 1, 2]
            .iter()
            .map(|&signer_idx| {
                setup.signing_keys[signer_idx].sign(
                    TEST_HASHI_ID,
                    epoch,
                    setup.address(signer_idx),
                    &DealerMessagesHash {
                        dealer_address: dealer_addr,
                        messages_hash: msg.compute_hash(),
                    },
                )
            })
            .collect();
        let cert = create_test_certificate(committee, msg, dealer_addr, sigs).unwrap();
        certificates.push(VerifiedCertificateV1::new_unchecked(CertificateV1::Dkg(
            cert,
        )));
    }

    // Set up CommitteeSet for reconstruction: epoch=100 is "previous",
    // pending_epoch_change=101 is "target".
    let target_epoch = epoch + 1;
    let members: Vec<_> = committee.members().to_vec();
    let previous_committee = Committee::new(
        members.clone(),
        epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let target_committee = Committee::new(
        members,
        target_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );

    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut committees = BTreeMap::new();
    committees.insert(epoch, previous_committee);
    committees.insert(target_epoch, target_committee);
    committee_set
        .set_epoch(epoch)
        .set_pending_epoch_change(Some(target_epoch))
        .set_committees(committees);

    // Create InMemoryPublicMessagesStore with all 4 dealer messages.
    let store = InMemoryPublicMessagesStore::new();
    for (i, msg) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_indices[i]);
        let Messages::Dkg(inner) = msg else {
            unreachable!()
        };
        store.store_dealer_message(0, &dealer_addr, inner).unwrap();
    }

    // Create manager for member 4 at target epoch.
    let manager = MpcManager::new(
        setup.address(target_index),
        &committee_set,
        target_epoch,
        ProtocolType::Dkg,
        Some(setup.encryption_keys[target_index].clone()),
        Some(setup.encryption_keys[target_index].clone()),
        Some(setup.signing_keys[target_index].duplicate()),
        Arc::new(store),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None, // test_corrupt_shares_for
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .unwrap();

    // Pass all 4 certificates. Without the threshold fix, this would use all 4
    // dealers and produce key_all. With the fix, it stops at threshold (2 dealers)
    // and produces key_threshold.
    let reconstructed = unwrap_reconstruction_success(
        manager
            .reconstruct_previous_output(&certificates, &HashMap::new())
            .unwrap(),
    );

    assert_eq!(
        reconstructed.public_key, key_threshold,
        "Reconstruction must stop at threshold and match the live DKG key"
    );
    assert_ne!(
        reconstructed.public_key, key_all,
        "Reconstruction must NOT use extra dealers beyond threshold"
    );
}

#[test]
fn test_reconstruct_previous_dkg_output_uses_previous_encryption_key() {
    let mut rng = rand::thread_rng();

    let weights = [3u16, 3, 3, 3, 3];
    let setup = TestSetup::with_weights(&weights);
    let epoch = setup.epoch();

    // Run DKG at `epoch` with the original encryption keys.
    let dealer_indices: Vec<usize> = vec![0, 1, 2, 3];
    let mut dealer_managers: Vec<_> = dealer_indices
        .iter()
        .map(|&i| setup.create_manager(i))
        .collect();
    let dealer_messages: Vec<Messages> = dealer_managers
        .iter()
        .map(|dm| Messages::Dkg(dm.create_dealer_message(&mut rng)))
        .collect();

    let target_index = 4usize;
    let mut target_manager = setup.create_manager(target_index);
    for (i, msg) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_indices[i]);
        receive_dealer_messages(&mut target_manager, msg, dealer_addr).unwrap();
        for dm in dealer_managers.iter_mut() {
            let _ = receive_dealer_messages(dm, msg, dealer_addr);
        }
    }
    let threshold_dealers: Vec<Address> =
        vec![setup.address(0), setup.address(1), setup.address(2)];
    let expected_public_key = target_manager
        .complete_dkg(threshold_dealers.iter().copied())
        .unwrap()
        .public_key;

    // Build certificates and committee_set for the rotation target epoch.
    let committee = setup.committee();
    let mut certificates = Vec::new();
    for (i, msg) in dealer_messages.iter().enumerate() {
        let dealer_addr = setup.address(dealer_indices[i]);
        let sigs: Vec<MemberSignature> = [0usize, 1, 2]
            .iter()
            .map(|&signer_idx| {
                setup.signing_keys[signer_idx].sign(
                    TEST_HASHI_ID,
                    epoch,
                    setup.address(signer_idx),
                    &DealerMessagesHash {
                        dealer_address: dealer_addr,
                        messages_hash: msg.compute_hash(),
                    },
                )
            })
            .collect();
        let cert = create_test_certificate(committee, msg, dealer_addr, sigs).unwrap();
        certificates.push(VerifiedCertificateV1::new_unchecked(CertificateV1::Dkg(
            cert,
        )));
    }

    let target_epoch = epoch + 1;
    let members: Vec<_> = committee.members().to_vec();
    let previous_committee = Committee::new(
        members.clone(),
        epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let target_committee = Committee::new(
        members,
        target_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut committees = BTreeMap::new();
    committees.insert(epoch, previous_committee);
    committees.insert(target_epoch, target_committee);
    committee_set
        .set_epoch(epoch)
        .set_pending_epoch_change(Some(target_epoch))
        .set_committees(committees);

    let build_store = || {
        let s = InMemoryPublicMessagesStore::new();
        for (i, msg) in dealer_messages.iter().enumerate() {
            let dealer_addr = setup.address(dealer_indices[i]);
            let Messages::Dkg(inner) = msg else {
                unreachable!()
            };
            s.store_dealer_message(0, &dealer_addr, inner).unwrap();
        }
        s
    };

    let prev_key = setup.encryption_keys[target_index].clone();
    // With `previous_encryption_key = Some(prev_key)`: reconstruction succeeds.
    let manager_with_prev = MpcManager::new(
        setup.address(target_index),
        &committee_set,
        target_epoch,
        ProtocolType::Dkg,
        Some(prev_key.clone()),
        Some(prev_key.clone()),
        Some(setup.signing_keys[target_index].duplicate()),
        Arc::new(build_store()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .unwrap();
    let reconstructed = unwrap_reconstruction_success(
        manager_with_prev
            .reconstruct_previous_output(&certificates, &HashMap::new())
            .unwrap(),
    );
    assert_eq!(
        reconstructed.public_key, expected_public_key,
        "Reconstruction with previous_encryption_key should succeed and match the original DKG"
    );

    // With `previous_encryption_key = None`: reconstruction errors loudly
    // rather than silently using the wrong key.
    let manager_without_prev = MpcManager::new(
        setup.address(target_index),
        &committee_set,
        target_epoch,
        ProtocolType::Dkg,
        Some(prev_key),
        None,
        Some(setup.signing_keys[target_index].duplicate()),
        Arc::new(build_store()),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .unwrap();
    let result = manager_without_prev.reconstruct_previous_output(&certificates, &HashMap::new());
    let Err(err) = result else {
        panic!("missing previous_encryption_key must error, got Ok");
    };
    assert!(
        matches!(&err, MpcError::InvalidConfig(msg) if msg.contains("previous encryption key")),
        "expected InvalidConfig about previous encryption key, got: {err:?}",
    );
}

#[test]
fn test_recover_current_dkg() {
    let mut rng = rand::thread_rng();
    let weights = [3u16, 3, 3, 3, 3];
    let setup = TestSetup::with_weights(&weights);
    let epoch = setup.epoch();

    let dealer_indices: Vec<usize> = vec![0, 1, 2, 3];
    let dealer_managers: Vec<_> = dealer_indices
        .iter()
        .map(|&i| setup.create_manager(i))
        .collect();
    let dealer_messages: Vec<Messages> = dealer_managers
        .iter()
        .map(|dm| Messages::Dkg(dm.create_dealer_message(&mut rng)))
        .collect();

    let target_index = 4usize;
    let mut target_manager = setup.create_manager(target_index);
    for (i, msg) in dealer_messages.iter().enumerate() {
        receive_dealer_messages(&mut target_manager, msg, setup.address(dealer_indices[i]))
            .unwrap();
    }
    let expected_public_key = target_manager
        .complete_dkg([setup.address(0), setup.address(1), setup.address(2)].into_iter())
        .unwrap()
        .public_key;

    let committee = setup.committee();
    let certificates: Vec<VerifiedCertificateV1> = dealer_messages
        .iter()
        .enumerate()
        .map(|(i, msg)| {
            let dealer_addr = setup.address(dealer_indices[i]);
            let sigs: Vec<MemberSignature> = [0usize, 1, 2]
                .iter()
                .map(|&s| {
                    setup.signing_keys[s].sign(
                        TEST_HASHI_ID,
                        epoch,
                        setup.address(s),
                        &DealerMessagesHash {
                            dealer_address: dealer_addr,
                            messages_hash: msg.compute_hash(),
                        },
                    )
                })
                .collect();
            VerifiedCertificateV1::new_unchecked(CertificateV1::Dkg(
                create_test_certificate(committee, msg, dealer_addr, sigs).unwrap(),
            ))
        })
        .collect();

    let target_committee = Committee::new(
        committee.members().to_vec(),
        epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut committees = BTreeMap::new();
    committees.insert(epoch, target_committee);
    committee_set.set_epoch(epoch).set_committees(committees);

    let build_store = |src_for: &dyn Fn(usize) -> usize| {
        let s = InMemoryPublicMessagesStore::new();
        for i in 0..dealer_messages.len() {
            let dealer_addr = setup.address(dealer_indices[i]);
            let Messages::Dkg(inner) = &dealer_messages[src_for(i)] else {
                unreachable!()
            };
            s.store_dealer_message(epoch, &dealer_addr, inner).unwrap();
        }
        s
    };
    let make_manager = |store: Arc<dyn PublicMessagesStore>| {
        MpcManager::new(
            setup.address(target_index),
            &committee_set,
            epoch,
            ProtocolType::Dkg,
            Some(setup.encryption_keys[target_index].clone()),
            // genesis: no previous encryption key
            None,
            Some(setup.signing_keys[target_index].duplicate()),
            store,
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None,
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .unwrap()
    };
    let identity = |i: usize| i;
    let onchain_key = bcs::to_bytes(&expected_public_key).unwrap();
    let req = GetPublicMpcOutputRequest { epoch };

    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store(
        &identity,
    )))));
    let MpcOutputRecoveryOutcome::Recovered(output) =
        MpcManager::reconstruct_current_dkg_output(&mgr, &certificates, &onchain_key)
    else {
        panic!("expected Recovered from clean local DKG messages");
    };
    assert_eq!(output.public_key, expected_public_key);
    assert!(
        mgr.read().unwrap().decoded_public_output(&req).is_ok(),
        "Recovered must commit current_output (served for the current epoch)"
    );

    // vk mismatch (reconstruction disagrees with on-chain) → Suspicious; never committed.
    let mut wrong_key = onchain_key.clone();
    wrong_key[0] ^= 0xff;
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store(
        &identity,
    )))));
    assert!(matches!(
        MpcManager::reconstruct_current_dkg_output(&mgr, &certificates, &wrong_key),
        MpcOutputRecoveryOutcome::Suspicious(_)
    ));
    assert!(
        mgr.read().unwrap().decoded_public_output(&req).is_err(),
        "Suspicious must not commit current_output"
    );

    let swap0 = |i: usize| if i == 0 { 1 } else { i };
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store(&swap0)))));
    assert!(matches!(
        MpcManager::reconstruct_current_dkg_output(&mgr, &certificates, &onchain_key),
        MpcOutputRecoveryOutcome::NotApplicable
    ));

    {
        let guard = mgr.read().unwrap();
        let context = crate::mpc::types::DkgReconstructionContext {
            committee: &guard.committee,
            nodes: &guard.mpc_config.nodes,
            party_id: guard.party_id().unwrap(),
            encryption_key: guard.encryption_key().unwrap(),
            output_threshold: guard.mpc_config.threshold,
            output_max_faulty: guard.mpc_config.max_faulty,
            epoch: guard.mpc_config.epoch,
        };
        assert!(
            matches!(
                guard.reconstruct_dkg_output_locally(&context, &certificates, &HashMap::new()),
                Err(MpcError::StoredMessageDiverged { .. })
            ),
            "the hash check, not a downstream AVSS failure, must reject the swapped message",
        );
    }

    // Missing local messages → NotApplicable (fall through to live).
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(
        InMemoryPublicMessagesStore::new(),
    ))));
    assert!(matches!(
        MpcManager::reconstruct_current_dkg_output(&mgr, &certificates, &onchain_key),
        MpcOutputRecoveryOutcome::NotApplicable
    ));

    // No authenticated on-chain key yet → NotApplicable.
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store(
        &identity,
    )))));
    assert!(matches!(
        MpcManager::reconstruct_current_dkg_output(&mgr, &certificates, &[]),
        MpcOutputRecoveryOutcome::NotApplicable
    ));
}

#[test]
fn test_recover_current_dkg_not_applicable_on_certified_dealer_complaint() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[3u16, 3, 3, 3, 3]);
    let epoch = setup.epoch();
    let target_index = 4usize;

    // Dealer 0 deals a cheating message that corrupts the target's (party 4) share but is
    // otherwise well-formed; the committee certifies it, and only the victim detects the
    // bad share on decrypt. Dealers 1..4 are honest. The cheater is first so it is always
    // processed (before the threshold weight is reached and the loop stops).
    let dealer_indices = [0usize, 1, 2, 3];
    let dealer_messages: Vec<Messages> = dealer_indices
        .iter()
        .map(|&i| {
            if i == 0 {
                Messages::Dkg(create_cheating_message(
                    &setup,
                    0,
                    target_index as u16,
                    &mut rng,
                ))
            } else {
                Messages::Dkg(setup.create_manager(i).create_dealer_message(&mut rng))
            }
        })
        .collect();

    let committee = setup.committee();
    let certificates: Vec<VerifiedCertificateV1> = dealer_messages
        .iter()
        .enumerate()
        .map(|(i, msg)| {
            let dealer_addr = setup.address(dealer_indices[i]);
            let sigs: Vec<MemberSignature> = [0usize, 1]
                .iter()
                .map(|&s| {
                    setup.signing_keys[s].sign(
                        TEST_HASHI_ID,
                        epoch,
                        setup.address(s),
                        &DealerMessagesHash {
                            dealer_address: dealer_addr,
                            messages_hash: msg.compute_hash(),
                        },
                    )
                })
                .collect();
            VerifiedCertificateV1::new_unchecked(CertificateV1::Dkg(
                create_test_certificate(committee, msg, dealer_addr, sigs).unwrap(),
            ))
        })
        .collect();

    let target_committee = Committee::new(
        committee.members().to_vec(),
        epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut committees = BTreeMap::new();
    committees.insert(epoch, target_committee);
    committee_set.set_epoch(epoch).set_committees(committees);

    let store = InMemoryPublicMessagesStore::new();
    for (i, msg) in dealer_messages.iter().enumerate() {
        let Messages::Dkg(inner) = msg else {
            unreachable!()
        };
        store
            .store_dealer_message(epoch, &setup.address(dealer_indices[i]), inner)
            .unwrap();
    }

    let manager = MpcManager::new(
        setup.address(target_index),
        &committee_set,
        epoch,
        ProtocolType::Dkg,
        Some(setup.encryption_keys[target_index].clone()),
        None,
        Some(setup.signing_keys[target_index].duplicate()),
        Arc::new(store),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .unwrap();
    let mgr = Arc::new(FairRwLock::new(manager));

    let onchain_key = vec![0u8; 33];
    assert!(
        matches!(
            MpcManager::reconstruct_current_dkg_output(&mgr, &certificates, &onchain_key),
            MpcOutputRecoveryOutcome::NotApplicable
        ),
        "a certified dealer whose message decrypts to a complaint must be NotApplicable \
         (fall through to the live path), not Suspicious"
    );
    assert!(
        mgr.read()
            .unwrap()
            .decoded_public_output(&GetPublicMpcOutputRequest { epoch })
            .is_err(),
        "declining recovery must not commit current_output"
    );
}

#[test]
fn test_reconstruct_previous_rotation_output_with_shifted_party_ids() {
    let mut rng = rand::thread_rng();

    // Step 1: Complete DKG at epoch 100 with 5 members, weights [30, 20, 40, 10, 20]
    let rotation_setup = RotationTestSetup::new();
    let dkg_epoch = rotation_setup.setup.epoch(); // = 100
    // RotationTestSetup uses weights [30, 20, 40, 10, 20] (total=120, threshold=42)

    // Get DKG outputs for all 5 members
    let mut dkg_outputs = Vec::new();
    for i in 0..5 {
        let (_, output) = rotation_setup.create_receiver_with_completed_dkg(i);
        dkg_outputs.push(output);
    }
    let expected_public_key = dkg_outputs[0].public_key;

    // Step 2: Set up key rotation at epoch 101 with same 5 members.
    // Create a committee set for the rotation epoch:
    //   committees: {100: 5-member, 101: 5-member (same)}, epoch=100, pending=101
    let rotation_epoch = dkg_epoch + 1;
    let members: Vec<_> = rotation_setup.setup.committee().members().to_vec();
    let committee_at_100 = Committee::new(
        members.clone(),
        dkg_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let committee_at_101 = Committee::new(
        members.clone(),
        rotation_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );

    let mut rotation_committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut rotation_committees = BTreeMap::new();
    rotation_committees.insert(dkg_epoch, committee_at_100);
    rotation_committees.insert(rotation_epoch, committee_at_101);
    rotation_committee_set
        .set_epoch(dkg_epoch)
        .set_pending_epoch_change(Some(rotation_epoch))
        .set_committees(rotation_committees);

    // Create rotation MpcManagers at epoch 101 with KeyRotation protocol type.
    // Dealers: indices 0, 1, 4 (total weight = 30+20+20 = 70 >= threshold 42).
    let dealer_indices = [0usize, 1, 4];
    let mut rotation_certificates = Vec::new();
    let mut rotation_messages_by_dealer: Vec<(Address, Messages)> = Vec::new();

    for &dealer_idx in &dealer_indices {
        let dealer_addr = rotation_setup.setup.address(dealer_idx);
        let mut dealer_manager = MpcManager::new(
            dealer_addr,
            &rotation_committee_set,
            rotation_epoch,
            ProtocolType::KeyRotation,
            Some(rotation_setup.setup.encryption_keys[dealer_idx].clone()),
            None,
            Some(rotation_setup.setup.signing_keys[dealer_idx].duplicate()),
            Arc::new(InMemoryPublicMessagesStore::new()),
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None, // test_corrupt_shares_for
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .unwrap();
        dealer_manager.set_previous_output(dkg_outputs[dealer_idx].clone());

        // Create rotation messages (encrypted for epoch 101's nodes)
        let msgs = dealer_manager.create_rotation_messages(&dkg_outputs[dealer_idx], &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());
        dealer_manager
            .current_rotation_messages
            .insert(dealer_addr, msgs);

        // Self-sign
        let own_sig = dealer_manager
            .try_sign_rotation_messages(&dkg_outputs[dealer_idx], dealer_addr, &rotation_messages)
            .unwrap();

        // Get another validator's signature
        let other_idx = if dealer_idx == 0 { 1 } else { 0 };
        let other_addr = rotation_setup.setup.address(other_idx);
        let mut other_manager = MpcManager::new(
            other_addr,
            &rotation_committee_set,
            rotation_epoch,
            ProtocolType::KeyRotation,
            Some(rotation_setup.setup.encryption_keys[other_idx].clone()),
            None,
            Some(rotation_setup.setup.signing_keys[other_idx].duplicate()),
            Arc::new(InMemoryPublicMessagesStore::new()),
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None, // test_corrupt_shares_for
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .unwrap();
        other_manager.set_previous_output(dkg_outputs[other_idx].clone());
        let other_sig = other_manager
            .try_sign_rotation_messages(&dkg_outputs[other_idx], dealer_addr, &rotation_messages)
            .unwrap();

        // Create rotation certificate
        let epoch_for_cert = dealer_manager.mpc_config.epoch;
        let committee_for_cert = rotation_committee_set
            .committees()
            .get(&rotation_epoch)
            .unwrap();
        let cert = create_rotation_test_certificate(
            committee_for_cert,
            &rotation_messages,
            dealer_addr,
            vec![
                MemberSignature::new(epoch_for_cert, dealer_addr, own_sig),
                MemberSignature::new(epoch_for_cert, other_addr, other_sig),
            ],
        )
        .unwrap();
        rotation_certificates.push(VerifiedCertificateV1::new_unchecked(
            CertificateV1::Rotation(cert),
        ));
        rotation_messages_by_dealer.push((dealer_addr, rotation_messages));
    }

    // Step 3: Create a 6-member target committee for epoch 102 with a new member
    // inserted at position 2, shifting members 2, 3, 4.
    let new_member_addr = Address::new([99u8; 32]);
    let new_member_encryption_key = EncryptionPrivateKey::new(&mut rng);
    let new_member_signing_key = Bls12381PrivateKey::generate(&mut rng);

    let mut target_members: Vec<_> = members.clone();
    target_members.insert(
        2,
        CommitteeMember::new(
            new_member_addr,
            new_member_signing_key.public_key(),
            new_member_encryption_key.public_key(),
            2,
        ),
    );

    let target_epoch = dkg_epoch + 2;
    let dkg_epoch_committee = Committee::new(
        members.clone(),
        dkg_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let previous_committee = Committee::new(
        members,
        rotation_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let target_committee = Committee::new(
        target_members,
        target_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );

    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut committees = BTreeMap::new();
    committees.insert(dkg_epoch, dkg_epoch_committee);
    committees.insert(rotation_epoch, previous_committee);
    committees.insert(target_epoch, target_committee);
    committee_set
        .set_epoch(rotation_epoch)
        .set_pending_epoch_change(Some(target_epoch))
        .set_committees(committees);

    // Test with a shifted member (addr_4, previous party_id=4, target party_id=5).
    let shifted_member_index = 4usize;
    let shifted_addr = rotation_setup.setup.address(shifted_member_index);

    // Create an InMemoryPublicMessagesStore with the rotation messages
    let store = InMemoryPublicMessagesStore::new();
    for (dealer_addr, messages) in &rotation_messages_by_dealer {
        let rotation_msgs = match messages {
            Messages::Rotation(m) => m,
            _ => panic!("Expected rotation messages"),
        };
        store
            .store_rotation_messages(0, dealer_addr, rotation_msgs)
            .unwrap();
    }

    // Create MpcManager for the shifted member at epoch 102
    let manager = MpcManager::new(
        shifted_addr,
        &committee_set,
        target_epoch,
        ProtocolType::KeyRotation,
        Some(rotation_setup.setup.encryption_keys[shifted_member_index].clone()),
        Some(rotation_setup.setup.encryption_keys[shifted_member_index].clone()),
        Some(rotation_setup.setup.signing_keys[shifted_member_index].duplicate()),
        Arc::new(store),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None, // test_corrupt_shares_for
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .unwrap();

    // Verify the party_id shift
    assert_eq!(
        manager.party_id().unwrap(),
        5,
        "Target party_id should be 5"
    );
    assert_eq!(
        manager
            .previous_committee
            .as_ref()
            .unwrap()
            .index_of(&shifted_addr),
        Some(4),
        "Previous party_id should be 4"
    );

    // This would panic with index-out-of-bounds if previous committee parameters were not used for decryption.
    let reconstructed = unwrap_reconstruction_success(
        manager
            .reconstruct_previous_output(&rotation_certificates, &HashMap::new())
            .unwrap(),
    );

    // Verify the reconstructed output has valid data
    assert_eq!(
        reconstructed.public_key, expected_public_key,
        "Reconstructed public key should match original DKG"
    );
    assert!(
        !reconstructed.key_shares.shares.is_empty(),
        "Should have key shares from rotation reconstruction"
    );
}

#[test]
fn test_recover_current_rotation() {
    let mut rng = rand::thread_rng();

    // Epoch 100: DKG with 5 members, weights [30, 20, 40, 10, 20]; dealers 0, 1, 2, 4.
    let rotation_setup = RotationTestSetup::new();
    let dkg_epoch = rotation_setup.setup.epoch();
    let rotation_epoch = dkg_epoch + 1;
    let dkg_outputs: Vec<MpcOutput> = (0..5)
        .map(|i| rotation_setup.create_receiver_with_completed_dkg(i).1)
        .collect();
    let expected_public_key = dkg_outputs[0].public_key;

    // Committee set with epochs 100 (DKG) and 101 (rotation), same 5 members.
    let members: Vec<_> = rotation_setup.setup.committee().members().to_vec();
    let committee_at = |epoch| {
        Committee::new(
            members.clone(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        )
    };
    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut committees = BTreeMap::new();
    committees.insert(dkg_epoch, committee_at(dkg_epoch));
    committees.insert(rotation_epoch, committee_at(rotation_epoch));
    committee_set
        .set_epoch(dkg_epoch)
        .set_pending_epoch_change(Some(rotation_epoch))
        .set_committees(committees);

    // Epoch 101 rotation: dealers 0, 1, 4 reshare their epoch-100 shares; build certs.
    let rotation_dealer_indices = [0usize, 1, 4];
    let mut rotation_certificates = Vec::new();
    let mut rotation_messages_by_dealer: Vec<(Address, RotationMessages)> = Vec::new();
    let new_rotation_manager = |idx: usize| {
        let mut m = MpcManager::new(
            rotation_setup.setup.address(idx),
            &committee_set,
            rotation_epoch,
            ProtocolType::KeyRotation,
            Some(rotation_setup.setup.encryption_keys[idx].clone()),
            Some(rotation_setup.setup.encryption_keys[idx].clone()),
            Some(rotation_setup.setup.signing_keys[idx].duplicate()),
            Arc::new(InMemoryPublicMessagesStore::new()),
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None,
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .unwrap();
        m.set_previous_output(dkg_outputs[idx].clone());
        m
    };
    for &dealer_idx in &rotation_dealer_indices {
        let dealer_addr = rotation_setup.setup.address(dealer_idx);
        let mut dealer_manager = new_rotation_manager(dealer_idx);
        let msgs = dealer_manager.create_rotation_messages(&dkg_outputs[dealer_idx], &mut rng);
        let rotation_messages = Messages::Rotation(msgs.clone());

        let own_sig = dealer_manager
            .try_sign_rotation_messages(&dkg_outputs[dealer_idx], dealer_addr, &rotation_messages)
            .unwrap();
        let other_idx = if dealer_idx == 0 { 1 } else { 0 };
        let other_addr = rotation_setup.setup.address(other_idx);
        let mut other_manager = new_rotation_manager(other_idx);
        let other_sig = other_manager
            .try_sign_rotation_messages(&dkg_outputs[other_idx], dealer_addr, &rotation_messages)
            .unwrap();

        let committee_for_cert = committee_set.committees().get(&rotation_epoch).unwrap();
        let cert = create_rotation_test_certificate(
            committee_for_cert,
            &rotation_messages,
            dealer_addr,
            vec![
                MemberSignature::new(rotation_epoch, dealer_addr, own_sig),
                MemberSignature::new(rotation_epoch, other_addr, other_sig),
            ],
        )
        .unwrap();
        rotation_certificates.push(VerifiedCertificateV1::new_unchecked(
            CertificateV1::Rotation(cert),
        ));
        rotation_messages_by_dealer.push((dealer_addr, msgs));
    }

    // Receiver = member 3, recovering at epoch 101. Its store holds both the epoch-101
    // rotation messages (for current_output) and the epoch-100 DKG messages (for
    // previous_output); the InMemory store keys by dealer, with separate maps per type.
    let receiver_index = 3usize;
    let build_store_from = |dealers: &[(Address, RotationMessages)]| {
        let store = InMemoryPublicMessagesStore::new();
        for (dealer_addr, msgs) in dealers {
            store
                .store_rotation_messages(rotation_epoch, dealer_addr, msgs)
                .unwrap();
        }
        for (i, message) in rotation_setup.dealer_messages.iter().enumerate() {
            let dealer_addr = rotation_setup
                .setup
                .address(rotation_setup.dealer_indices[i]);
            let Messages::Dkg(inner) = message else {
                unreachable!()
            };
            store
                .store_dealer_message(dkg_epoch, &dealer_addr, inner)
                .unwrap();
        }
        store
    };
    let build_store = || build_store_from(&rotation_messages_by_dealer);
    let make_manager = |store: Arc<dyn PublicMessagesStore>| {
        MpcManager::new(
            rotation_setup.setup.address(receiver_index),
            &committee_set,
            rotation_epoch,
            ProtocolType::KeyRotation,
            Some(rotation_setup.setup.encryption_keys[receiver_index].clone()),
            Some(rotation_setup.setup.encryption_keys[receiver_index].clone()),
            Some(rotation_setup.setup.signing_keys[receiver_index].duplicate()),
            store,
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None,
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .unwrap()
    };
    let dkg_certs = rotation_setup.certificates();
    let onchain_key = bcs::to_bytes(&expected_public_key).unwrap();
    let current_req = GetPublicMpcOutputRequest {
        epoch: rotation_epoch,
    };
    let previous_req = GetPublicMpcOutputRequest { epoch: dkg_epoch };

    // Recovered: both outputs reconstructed (key preserved across the rotation) and
    // committed — current_output for the rotation epoch, previous_output for epoch N-1.
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store()))));
    let MpcOutputRecoveryOutcome::Recovered(output) =
        MpcManager::reconstruct_current_rotation_output(
            &mgr,
            &rotation_certificates,
            &dkg_certs,
            &onchain_key,
        )
    else {
        panic!("expected Recovered from clean local rotation + previous DKG messages");
    };
    assert_eq!(
        output.public_key, expected_public_key,
        "rotation must preserve the key"
    );
    assert!(
        mgr.read()
            .unwrap()
            .decoded_public_output(&current_req)
            .is_ok(),
        "current_output must be committed for the rotation epoch"
    );
    assert!(
        mgr.read()
            .unwrap()
            .decoded_public_output(&previous_req)
            .is_ok(),
        "previous_output must be committed (epoch N-1 key for new-member bootstrap)"
    );

    // Wrong on-chain key → Suspicious; neither output committed.
    let mut wrong_key = onchain_key.clone();
    wrong_key[0] ^= 0xff;
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store()))));
    assert!(matches!(
        MpcManager::reconstruct_current_rotation_output(
            &mgr,
            &rotation_certificates,
            &dkg_certs,
            &wrong_key
        ),
        MpcOutputRecoveryOutcome::Suspicious(_)
    ));
    assert!(
        mgr.read()
            .unwrap()
            .decoded_public_output(&current_req)
            .is_err(),
        "Suspicious must not commit current_output"
    );

    // No authenticated on-chain key yet → NotApplicable.
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store()))));
    assert!(matches!(
        MpcManager::reconstruct_current_rotation_output(
            &mgr,
            &rotation_certificates,
            &dkg_certs,
            &[]
        ),
        MpcOutputRecoveryOutcome::NotApplicable
    ));
    let crossing_idx = 1usize;
    let (crossing_addr, crossing_msgs) = rotation_messages_by_dealer[crossing_idx].clone();
    let mut tampered = crossing_msgs.clone();
    let first = *crossing_msgs.keys().next().unwrap();
    let last = *crossing_msgs.keys().last().unwrap();
    assert_ne!(
        first, last,
        "the crossing dealer must own more than one share index"
    );
    tampered.insert(last, crossing_msgs.get(&first).unwrap().clone());
    let tampered_messages = Messages::Rotation(tampered.clone());
    let crossing_cert = create_rotation_test_certificate(
        committee_set.committees().get(&rotation_epoch).unwrap(),
        &tampered_messages,
        crossing_addr,
        (0..2)
            .map(|i| {
                let addr = rotation_setup.setup.address(i);
                let signed = rotation_setup.setup.signing_keys[i].sign(
                    TEST_HASHI_ID,
                    rotation_epoch,
                    addr,
                    &DealerMessagesHash {
                        dealer_address: crossing_addr,
                        messages_hash: tampered_messages.compute_hash(),
                    },
                );
                MemberSignature::new(rotation_epoch, addr, signed.signature().clone())
            })
            .collect(),
    )
    .unwrap();
    let mut certs_with_tampered = rotation_certificates.clone();
    certs_with_tampered[crossing_idx] =
        VerifiedCertificateV1::new_unchecked(CertificateV1::Rotation(crossing_cert));
    let mut dealers_with_tampered = rotation_messages_by_dealer.clone();
    dealers_with_tampered[crossing_idx] = (crossing_addr, tampered);
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store_from(
        &dealers_with_tampered,
    )))));
    let MpcOutputRecoveryOutcome::Recovered(output) =
        MpcManager::reconstruct_current_rotation_output(
            &mgr,
            &certs_with_tampered,
            &dkg_certs,
            &onchain_key,
        )
    else {
        panic!("an unusable share past the threshold must not be walked");
    };
    assert_eq!(output.public_key, expected_public_key);

    let (_, prefix_dealers) = rotation_messages_by_dealer.split_last().unwrap();
    let mgr = Arc::new(FairRwLock::new(make_manager(Arc::new(build_store_from(
        prefix_dealers,
    )))));
    let MpcOutputRecoveryOutcome::Recovered(output) =
        MpcManager::reconstruct_current_rotation_output(
            &mgr,
            &rotation_certificates,
            &dkg_certs,
            &onchain_key,
        )
    else {
        panic!("a dealer past the threshold prefix must not be walked");
    };
    assert_eq!(output.public_key, expected_public_key);
}

#[test]
fn test_recover_current_rotation_not_applicable_on_certified_dealer_complaint() {
    let mut rng = rand::thread_rng();
    let rotation_setup = RotationTestSetup::new();
    let dkg_epoch = rotation_setup.setup.epoch();
    let rotation_epoch = dkg_epoch + 1;
    let dkg_outputs: Vec<MpcOutput> = (0..5)
        .map(|i| rotation_setup.create_receiver_with_completed_dkg(i).1)
        .collect();

    let members: Vec<_> = rotation_setup.setup.committee().members().to_vec();
    let committee_at = |epoch| {
        Committee::new(
            members.clone(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        )
    };
    let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
    let mut committees = BTreeMap::new();
    committees.insert(dkg_epoch, committee_at(dkg_epoch));
    committees.insert(rotation_epoch, committee_at(rotation_epoch));
    committee_set
        .set_epoch(dkg_epoch)
        .set_pending_epoch_change(Some(rotation_epoch))
        .set_committees(committees);

    let new_rotation_manager = |idx: usize| {
        let mut m = MpcManager::new(
            rotation_setup.setup.address(idx),
            &committee_set,
            rotation_epoch,
            ProtocolType::KeyRotation,
            Some(rotation_setup.setup.encryption_keys[idx].clone()),
            Some(rotation_setup.setup.encryption_keys[idx].clone()),
            Some(rotation_setup.setup.signing_keys[idx].duplicate()),
            Arc::new(InMemoryPublicMessagesStore::new()),
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None,
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .unwrap();
        m.set_previous_output(dkg_outputs[idx].clone());
        m
    };

    // Dealer 0 reshares but corrupts the reshare destined for the recovering node
    // (member 3); the committee still certifies it (only the victim detects the bad share).
    let dealer_idx = 0usize;
    let receiver_index = 3usize;
    let dealer_addr = rotation_setup.setup.address(dealer_idx);
    let receiver_addr = rotation_setup.setup.address(receiver_index);
    let receiver_party_id = committee_at(rotation_epoch)
        .index_of(&receiver_addr)
        .unwrap() as u16;
    let base_session_id = SessionId::new(TEST_CHAIN_ID, rotation_epoch, &ProtocolType::KeyRotation);

    let mut dealer_manager = new_rotation_manager(dealer_idx);
    let honest_msgs = dealer_manager.create_rotation_messages(&dkg_outputs[dealer_idx], &mut rng);
    let first_share_index = *honest_msgs.keys().next().unwrap();
    let share_value = dkg_outputs[dealer_idx]
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == first_share_index)
        .map(|s| s.value)
        .unwrap();
    let (cheating_share_index, cheating_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &base_session_id,
        &dealer_addr,
        share_value,
        first_share_index,
        receiver_party_id,
        &mut rng,
    );
    let mut cheating_map = honest_msgs.clone();
    cheating_map.insert(cheating_share_index, cheating_message);
    let cheating_messages = Messages::Rotation(cheating_map.clone());

    // Certify the cheating messages with two non-victim validators (their own shares verify).
    let own_sig = dealer_manager
        .try_sign_rotation_messages(&dkg_outputs[dealer_idx], dealer_addr, &cheating_messages)
        .unwrap();
    let signer_idx = 1usize;
    let signer_addr = rotation_setup.setup.address(signer_idx);
    let mut signer = new_rotation_manager(signer_idx);
    let signer_sig = signer
        .try_sign_rotation_messages(&dkg_outputs[signer_idx], dealer_addr, &cheating_messages)
        .unwrap();
    let cert = create_rotation_test_certificate(
        committee_set.committees().get(&rotation_epoch).unwrap(),
        &cheating_messages,
        dealer_addr,
        vec![
            MemberSignature::new(rotation_epoch, dealer_addr, own_sig),
            MemberSignature::new(rotation_epoch, signer_addr, signer_sig),
        ],
    )
    .unwrap();

    // Receiver (member 3) at epoch 101 with the certified-but-cheating rotation messages.
    let store = InMemoryPublicMessagesStore::new();
    store
        .store_rotation_messages(rotation_epoch, &dealer_addr, &cheating_map)
        .unwrap();
    let manager = MpcManager::new(
        receiver_addr,
        &committee_set,
        rotation_epoch,
        ProtocolType::KeyRotation,
        Some(rotation_setup.setup.encryption_keys[receiver_index].clone()),
        Some(rotation_setup.setup.encryption_keys[receiver_index].clone()),
        Some(rotation_setup.setup.signing_keys[receiver_index].duplicate()),
        Arc::new(store),
        TEST_CHAIN_ID,
        TEST_HASHI_ID,
        None,
        TEST_BATCH_SIZE_PER_WEIGHT,
        None,
        ComplaintResponsePolicy::AllowAll,
        &test_metrics(),
    )
    .unwrap();
    let mgr = Arc::new(FairRwLock::new(manager));

    // The complaint surfaces during the current-output reconstruction (before previous), so
    // previous certs are unused; a non-empty on-chain key avoids the empty-key early return.
    assert!(
        matches!(
            MpcManager::reconstruct_current_rotation_output(
                &mgr,
                &[VerifiedCertificateV1::new_unchecked(
                    CertificateV1::Rotation(cert)
                )],
                &[],
                &[0u8; 33]
            ),
            MpcOutputRecoveryOutcome::NotApplicable
        ),
        "a certified rotation dealer whose reshare decrypts to a complaint must be \
         NotApplicable (fall through to the live path), not Suspicious"
    );
}

/// Send a message via handle_send_messages_request and assert success.
fn send_and_assert_ok(
    receiver: &mut MpcManager,
    dealer_address: Address,
    messages: &Messages,
) -> SendMessagesResponse {
    let request = SendMessagesRequest {
        messages: messages.clone(),
    };
    let response = receiver
        .handle_send_messages_request(dealer_address, &request)
        .unwrap();
    assert!(!response.signature.as_ref().is_empty());
    response
}

/// Send a message and assert it returns an equivocation error.
fn send_and_assert_equivocation(
    receiver: &mut MpcManager,
    dealer_address: Address,
    messages: &Messages,
) {
    let request = SendMessagesRequest {
        messages: messages.clone(),
    };
    let result = receiver.handle_send_messages_request(dealer_address, &request);
    assert!(result.is_err());
    match result.unwrap_err() {
        MpcError::InvalidMessage { sender, reason } => {
            assert_eq!(sender, dealer_address);
            assert!(
                reason.contains("different messages"),
                "Expected equivocation error, got: {}",
                reason
            );
        }
        other => panic!("Expected InvalidMessage error, got: {:?}", other),
    }
}

/// Retrieve a dealer's messages and verify hash matches.
fn retrieve_and_verify_hash(
    manager: &MpcManager,
    dealer_address: Address,
    expected_messages: &Messages,
) {
    let (protocol_type, batch_index) = match expected_messages {
        Messages::Dkg(_) => (ProtocolTypeIndicator::Dkg, None),
        Messages::Rotation(_) => (ProtocolTypeIndicator::KeyRotation, None),
        Messages::NonceGenerationAvid(avid) => (
            ProtocolTypeIndicator::NonceGeneration,
            Some(avid.batch_index),
        ),
        Messages::AvidNonceRetrieval(_) => panic!("retrieval messages are response-only"),
    };
    let request = RetrieveMessagesRequest {
        dealer: dealer_address,
        protocol_type,
        epoch: manager.mpc_config.epoch,
        batch_index,
    };
    let response = manager
        .handle_retrieve_messages_request(Address::ZERO, &request)
        .unwrap();
    assert_eq!(
        response.messages.compute_hash(),
        expected_messages.compute_hash(),
    );
}

/// Complain and assert "No message from dealer" error.
fn complain_and_assert_no_message(
    manager: &mut MpcManager,
    dealer_address: Address,
    complaint: ProtocolComplaint,
    share_index: Option<ShareIndex>,
    batch_index: Option<u32>,
    protocol_type: ProtocolTypeIndicator,
) {
    let request = ComplainRequest {
        dealer: dealer_address,
        share_index,
        batch_index,
        complaint,
        protocol_type,
        epoch: manager.mpc_config.epoch,
    };
    // The "No message from dealer" error fires before the accuser is resolved, so any
    // committee member (here, the handling node itself) is an acceptable caller.
    let caller = manager.address;
    let result = manager.handle_complain_request(caller, &request);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(matches!(err, MpcError::NotFound(_)));
    assert!(
        err.to_string().contains("No message from dealer"),
        "Expected 'No message from dealer', got: {}",
        err
    );
}

#[test]
fn test_handle_send_messages_request_rotation() {
    let rotation_setup = RotationTestSetup::new();

    // Create rotation dealer (party 0)
    let dealer_idx = 0;
    let (_, dealer_dkg_output, rotation_messages) =
        rotation_setup.create_rotation_dealer(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    // Create receiver (party 2) with completed DKG
    let receiver_idx = 2;
    let (mut receiver, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(receiver_idx);
    receiver.set_previous_output(receiver_dkg_output);

    let _ = dealer_dkg_output;
    let response = send_and_assert_ok(&mut receiver, dealer_addr, &rotation_messages);
    assert!(!response.signature.as_ref().is_empty());
}

#[test]
fn test_handle_send_messages_request_rotation_idempotent() {
    let rotation_setup = RotationTestSetup::new();

    let dealer_idx = 0;
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let receiver_idx = 2;
    let (mut receiver, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(receiver_idx);
    receiver.set_previous_output(receiver_dkg_output);

    let response1 = send_and_assert_ok(&mut receiver, dealer_addr, &rotation_messages);
    // Second call with identical request → cached response
    let request = SendMessagesRequest {
        messages: rotation_messages.clone(),
    };
    let response2 = receiver
        .handle_send_messages_request(dealer_addr, &request)
        .unwrap();
    assert_eq!(response1.signature, response2.signature);
}

#[test]
fn test_handle_send_messages_request_rotation_equivocation() {
    let rotation_setup = RotationTestSetup::new();

    let dealer_idx = 0;
    let (_, _, rotation_messages1) = rotation_setup.create_rotation_dealer(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    // Create a second, different rotation dealer message from the same party
    let (_, _, rotation_messages2) = rotation_setup.create_rotation_dealer(dealer_idx);

    let receiver_idx = 2;
    let (mut receiver, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(receiver_idx);
    receiver.set_previous_output(receiver_dkg_output);

    // First succeeds
    send_and_assert_ok(&mut receiver, dealer_addr, &rotation_messages1);
    // Second with different messages → equivocation error
    send_and_assert_equivocation(&mut receiver, dealer_addr, &rotation_messages2);
}

#[test]
fn test_handle_retrieve_messages_request_rotation_success() {
    let rotation_setup = RotationTestSetup::new();

    let dealer_idx = 0;
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let receiver_idx = 2;
    let (mut receiver, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(receiver_idx);
    receiver.set_previous_output(receiver_dkg_output);

    send_and_assert_ok(&mut receiver, dealer_addr, &rotation_messages);
    retrieve_and_verify_hash(&receiver, dealer_addr, &rotation_messages);
}

#[test]
fn test_handle_retrieve_messages_request_rotation_serves_cached_bytes() {
    let rotation_setup = RotationTestSetup::new();
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(0);
    let dealer_addr = rotation_setup.setup.address(0);
    let (mut receiver, receiver_dkg_output) = rotation_setup.create_receiver_with_completed_dkg(2);
    receiver.set_previous_output(receiver_dkg_output);
    send_and_assert_ok(&mut receiver, dealer_addr, &rotation_messages);

    let request = RetrieveMessagesRequest {
        dealer: dealer_addr,
        protocol_type: ProtocolTypeIndicator::KeyRotation,
        epoch: receiver.mpc_config.epoch,
        batch_index: None,
    };
    let RetrieveOutcome::Ready(reply) = receiver.begin_retrieve(Address::ZERO, &request).unwrap()
    else {
        panic!("expected a cache hit");
    };
    let response = reply.to_proto(&receiver.shape_params(), &request).unwrap();
    let Some(proto::retrieve_messages_response::Messages::RotationMessages(served)) =
        response.messages
    else {
        panic!("expected rotation messages");
    };
    let Messages::Rotation(expected) = &rotation_messages else {
        unreachable!()
    };
    let cached = receiver
        .current_rotation_messages
        .get_entry(&dealer_addr)
        .unwrap()
        .bytes()
        .as_ptr_range();
    assert_eq!(served.len(), expected.len());
    let served = served.iter().collect::<Result<HashMap<_, _>, _>>().unwrap();
    for (index, message) in expected.iter() {
        let value = served[&u32::from(index.get())].value.as_ref().unwrap();
        assert_eq!(&value[..], bcs::to_bytes(message).unwrap());
        assert!(cached.contains(&value.as_ptr()) && value.as_ptr_range().end <= cached.end);
    }
}

#[test]
fn rotation_messages_round_trip_as_a_map() {
    let rotation_setup = RotationTestSetup::new();
    let (_, _, messages) = rotation_setup.create_rotation_dealer(0);
    let request = SendMessagesRequest {
        messages: messages.clone(),
    };
    let map = request.to_proto(rotation_setup.setup.epoch());

    assert!(matches!(
        map.messages,
        Some(proto::send_messages_request::Messages::RotationMessages(_))
    ));
    let decoded = SendMessagesRequest::try_from(&map).unwrap();
    assert_eq!(decoded.messages.compute_hash(), messages.compute_hash());
}

#[test]
fn test_handle_complain_request_rotation_no_message_from_dealer() {
    let rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();

    let dealer_idx = 0;
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let share_index = match &rotation_messages {
        Messages::Rotation(map) => *map.keys().next().unwrap(),
        _ => unreachable!(),
    };

    // Create receiver with completed DKG but WITHOUT receiving dealer message
    let receiver_idx = 2;
    let (mut receiver, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(receiver_idx);
    receiver.set_previous_output(receiver_dkg_output.clone());

    // Build a complaint using wrong key
    let session_id = receiver
        .current_session_id()
        .rotation_session_id(&dealer_addr, share_index);
    let commitment = receiver_dkg_output.commitments.get(&share_index).copied();
    let wrong_key = EncryptionPrivateKey::new(&mut rng);
    let Messages::Rotation(map) = &rotation_messages else {
        unreachable!()
    };
    let msg = map.get(&share_index).unwrap();
    let avss_receiver = avss::Receiver::new(
        receiver.mpc_config.nodes.clone(),
        receiver.party_id().unwrap(),
        Parameters {
            t: receiver.mpc_config.threshold,
            f: receiver.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        commitment,
        wrong_key.inner().clone(),
    )
    .unwrap();
    let complaint = match avss_receiver
        .process_message(msg, &mut rand::thread_rng())
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint with wrong key"),
    };

    complain_and_assert_no_message(
        &mut receiver,
        dealer_addr,
        ProtocolComplaint::Avss(complaint),
        Some(share_index),
        None,
        ProtocolTypeIndicator::KeyRotation,
    );
}

#[test]
fn test_handle_complain_request_rotation_rederives_output_rejects_invalid_proof() {
    let rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();

    let dealer_idx = 0;
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let share_index = match &rotation_messages {
        Messages::Rotation(map) => *map.keys().next().unwrap(),
        _ => unreachable!(),
    };

    let receiver_idx = 2;
    let (mut receiver, receiver_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(receiver_idx);
    receiver.set_previous_output(receiver_dkg_output.clone());

    // Insert rotation messages but do NOT process them (no dealer_outputs)
    if let Messages::Rotation(ref msgs) = rotation_messages {
        receiver
            .current_rotation_messages
            .insert(dealer_addr, msgs.clone());
    }

    // Build complaint
    let session_id = receiver
        .current_session_id()
        .rotation_session_id(&dealer_addr, share_index);
    let commitment = receiver_dkg_output.commitments.get(&share_index).copied();
    let wrong_key = EncryptionPrivateKey::new(&mut rng);
    let Messages::Rotation(map) = &rotation_messages else {
        unreachable!()
    };
    let msg = map.get(&share_index).unwrap();
    let avss_receiver = avss::Receiver::new(
        receiver.mpc_config.nodes.clone(),
        receiver.party_id().unwrap(),
        Parameters {
            t: receiver.mpc_config.threshold,
            f: receiver.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        commitment,
        wrong_key.inner().clone(),
    )
    .unwrap();
    let complaint = match avss_receiver
        .process_message(msg, &mut rand::thread_rng())
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint with wrong key"),
    };

    let request = ComplainRequest {
        dealer: dealer_addr,
        share_index: Some(share_index),
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
        protocol_type: ProtocolTypeIndicator::KeyRotation,
        epoch: receiver.mpc_config.epoch,
    };
    // Handler re-derives the output from the message (cross-epoch fallback).
    // The complaint proof was generated with a wrong key and doesn't match
    // the re-derived output, so handle_complaint correctly rejects it.
    let result =
        receiver.handle_complain_request(rotation_setup.setup.address(receiver_idx), &request);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), MpcError::CryptoError(_)));
}

#[test]
fn test_handle_complain_request_rotation_caches_response() {
    let rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();

    // Create victim party who will generate a complaint
    let victim_idx = 2;
    let (victim_manager, victim_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(victim_idx);

    // Create rotation dealer with a cheating message
    let dealer_idx = 0;
    let (_, dealer_dkg_output, valid_rotation_messages) =
        rotation_setup.create_rotation_dealer(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let valid_rotation_map = match &valid_rotation_messages {
        Messages::Rotation(map) => map.clone(),
        _ => unreachable!(),
    };
    let first_share_index = *valid_rotation_map.keys().next().unwrap();
    let share_value = dealer_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == first_share_index)
        .map(|s| s.value)
        .unwrap();

    let (cheating_share_index, cheating_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &victim_manager.current_session_id(),
        &dealer_addr,
        share_value,
        first_share_index,
        victim_idx as u16,
        &mut rng,
    );

    let mut cheating_map = valid_rotation_map.clone();
    cheating_map.insert(cheating_share_index, cheating_message.clone());
    let cheating_messages = Messages::Rotation(cheating_map);

    // Victim builds complaint
    let session_id = victim_manager
        .current_session_id()
        .rotation_session_id(&dealer_addr, first_share_index);
    let commitment = victim_dkg_output
        .commitments
        .get(&first_share_index)
        .copied();
    let receiver = avss::Receiver::new(
        victim_manager.mpc_config.nodes.clone(),
        victim_manager.party_id().unwrap(),
        Parameters {
            t: victim_manager.mpc_config.threshold,
            f: victim_manager.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        commitment,
        victim_manager.encryption_key().unwrap().inner().clone(),
    )
    .unwrap();
    let complaint = match receiver
        .process_message(&cheating_message, &mut rand::thread_rng())
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint from corrupted share"),
    };

    // Responder processes the cheating messages successfully (their shares are valid)
    let responder_idx = 1;
    let (mut responder, responder_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(responder_idx);
    responder.set_previous_output(responder_dkg_output.clone());
    if let Messages::Rotation(ref msgs) = cheating_messages {
        responder
            .current_rotation_messages
            .insert(dealer_addr, msgs.clone());
    }
    responder
        .try_sign_rotation_messages(&responder_dkg_output, dealer_addr, &cheating_messages)
        .unwrap();

    let request = ComplainRequest {
        dealer: dealer_addr,
        share_index: Some(first_share_index),
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint.clone()),
        protocol_type: ProtocolTypeIndicator::KeyRotation,
        epoch: responder.mpc_config.epoch,
    };
    let accuser = rotation_setup.setup.address(victim_idx);

    // First call computes and caches
    let response1 = responder
        .handle_complain_request(accuser, &request)
        .unwrap();
    assert_eq!(responder.complaint_responses.len(), 1);

    // Second call returns cached
    let response2 = responder
        .handle_complain_request(accuser, &request)
        .unwrap();
    assert_eq!(
        bcs::to_bytes(&response1).unwrap(),
        bcs::to_bytes(&response2).unwrap(),
        "Second call should return cached response"
    );
    assert_eq!(responder.complaint_responses.len(), 1);
}

#[test]
fn a_rotation_complaint_decodes_only_the_complained_entry() {
    use fastcrypto::groups::secp256k1::POINT_SIZE_IN_BYTES;
    let mut rotation_setup = RotationTestSetup::new();
    let mut rng = rand::thread_rng();

    let victim_idx = 2;
    let (victim_manager, victim_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(victim_idx);
    let responder_idx = 1;
    let (_, responder_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(responder_idx);
    let dealer_idx = 0;
    let (_, dealer_dkg_output, valid_rotation_messages) =
        rotation_setup.create_rotation_dealer(dealer_idx);
    let dealer_addr = rotation_setup.setup.address(dealer_idx);

    let mut rotation_map = match valid_rotation_messages {
        Messages::Rotation(map) => map,
        _ => unreachable!(),
    };
    let mut share_indices = rotation_map.keys().copied();
    let corrupted_share_index = share_indices.next().unwrap();
    let complained_share_index = share_indices.next().unwrap();
    let share_value = dealer_dkg_output
        .key_shares
        .shares
        .iter()
        .find(|s| s.index == complained_share_index)
        .map(|s| s.value)
        .unwrap();
    let (_, cheating_message) = create_cheating_rotation_message(
        &rotation_setup.setup,
        &victim_manager.current_session_id(),
        &dealer_addr,
        share_value,
        complained_share_index,
        victim_idx as u16,
        &mut rng,
    );
    rotation_map.insert(complained_share_index, cheating_message.clone());

    let session_id = victim_manager
        .current_session_id()
        .rotation_session_id(&dealer_addr, complained_share_index);
    let receiver = avss::Receiver::new(
        victim_manager.mpc_config.nodes.clone(),
        victim_manager.party_id().unwrap(),
        Parameters {
            t: victim_manager.mpc_config.threshold,
            f: victim_manager.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        victim_dkg_output
            .commitments
            .get(&complained_share_index)
            .copied(),
        victim_manager.encryption_key().unwrap().inner().clone(),
    )
    .unwrap();
    let complaint = match receiver
        .process_message(&cheating_message, &mut rng)
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(c) => c,
        _ => panic!("Expected complaint from corrupted share"),
    };

    let previous_epoch = rotation_setup.setup.committee_set.epoch();
    let target_epoch = rotation_setup.shrink_to_next_epoch(3);
    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let db = Arc::new(crate::db::Database::open(tmpdir.path()).unwrap());
    let mut responder = rotation_setup.rotation_manager_at_target(
        responder_idx,
        responder_dkg_output,
        Arc::new(crate::storage::EpochPublicMessagesStore::new(
            db.clone(),
            target_epoch,
        )),
    );

    let mut row = bcs::to_bytes(&rotation_map).unwrap();
    let entries = stored_rows::rotation_entries(
        &responder.shape_params(),
        previous_epoch,
        &dealer_addr,
        &row,
    )
    .unwrap();
    let point = entries[&corrupted_share_index].start + 1;
    row[point..point + POINT_SIZE_IN_BYTES].fill(0xFF);
    let (_, rotation_keyspace) = db
        .backup_keyspaces()
        .into_iter()
        .find(|(name, _)| *name == "rotation_messages")
        .unwrap();
    rotation_keyspace
        .insert(
            [
                previous_epoch.to_be_bytes().as_slice(),
                dealer_addr.as_bytes(),
            ]
            .concat(),
            row,
        )
        .unwrap();

    let request = ComplainRequest {
        dealer: dealer_addr,
        share_index: Some(complained_share_index),
        batch_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
        protocol_type: ProtocolTypeIndicator::KeyRotation,
        epoch: previous_epoch,
    };
    let response = responder
        .handle_complain_request(rotation_setup.setup.address(victim_idx), &request)
        .unwrap();
    assert!(matches!(response, ComplaintResponse::Rotation(_)));
}

const PADDED_DEALER: usize = 0;
const PADDED_DEPARTING: usize = 1;
const PADDED_ACCUSER: usize = 2;
const PADDED_RESPONDER: usize = 4;

#[derive(serde::Serialize, serde::Deserialize)]
struct PaddableAvssMessage {
    feldman_commitment: Poly<G>,
    c: EncryptionGroupElement,
    c_hat: EncryptionGroupElement,
    encs: Vec<Vec<u8>>,
    proof: DdhTupleNizk<EncryptionGroupElement>,
}

fn pad_ciphertext(message: &avss::Message, party: usize) -> avss::Message {
    let mut paddable: PaddableAvssMessage =
        bcs::from_bytes(&bcs::to_bytes(message).unwrap()).unwrap();
    paddable.encs[party].push(0);
    bcs::from_bytes(&bcs::to_bytes(&paddable).unwrap()).unwrap()
}

fn complaint_from(
    accuser: &MpcManager,
    session_id: &SessionId,
    commitment: Option<G>,
    message: &avss::Message,
) -> avss::Complaint {
    let receiver = avss::Receiver::new(
        accuser.mpc_config.nodes.clone(),
        accuser.party_id().unwrap(),
        Parameters {
            t: accuser.mpc_config.threshold,
            f: accuser.mpc_config.max_faulty,
        },
        session_id.to_vec(),
        commitment,
        accuser.encryption_key().unwrap().inner().clone(),
    )
    .unwrap();
    match receiver
        .process_message(message, &mut rand::thread_rng())
        .unwrap()
    {
        avss::ProcessedMessage::Complaint(complaint) => complaint,
        avss::ProcessedMessage::Valid(_) => panic!("expected a complaint"),
    }
}

struct PaddedComplaintFixture {
    rotation_setup: RotationTestSetup,
    responder_dkg_output: MpcOutput,
    protocol_type: ProtocolTypeIndicator,
    dealer: Address,
    share_index: Option<ShareIndex>,
    rotation_map: RotationMessages,
    honest: avss::Message,
    valid_complaint: avss::Complaint,
    invalid_complaint: avss::Complaint,
    previous_epoch: u64,
}

impl PaddedComplaintFixture {
    fn rotation() -> Self {
        let mut rotation_setup = RotationTestSetup::new();
        let (_, responder_dkg_output) =
            rotation_setup.create_receiver_with_completed_dkg(PADDED_RESPONDER);
        let (accuser, accuser_dkg_output) =
            rotation_setup.create_receiver_with_completed_dkg(PADDED_ACCUSER);
        let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(PADDED_DEALER);
        let Messages::Rotation(rotation_map) = rotation_messages else {
            panic!("expected rotation messages");
        };
        let dealer = rotation_setup.setup.address(PADDED_DEALER);
        let mut share_indices = rotation_map.keys().copied();
        let share_index = share_indices.next().unwrap();
        let other_share_index = share_indices.next().unwrap();
        let complaint_about = |index: ShareIndex| {
            complaint_from(
                &accuser,
                &accuser
                    .current_session_id()
                    .rotation_session_id(&dealer, index),
                accuser_dkg_output.commitments.get(&index).copied(),
                &pad_ciphertext(&rotation_map[&index], PADDED_ACCUSER),
            )
        };
        let valid_complaint = complaint_about(share_index);
        let invalid_complaint = complaint_about(other_share_index);
        let honest = rotation_map[&share_index].clone();
        let previous_epoch = rotation_setup.setup.committee_set.epoch();
        rotation_setup.shrink_to_next_epoch(PADDED_DEPARTING);
        Self {
            rotation_setup,
            responder_dkg_output,
            protocol_type: ProtocolTypeIndicator::KeyRotation,
            dealer,
            share_index: Some(share_index),
            rotation_map,
            honest,
            valid_complaint,
            invalid_complaint,
            previous_epoch,
        }
    }

    fn dkg() -> Self {
        let mut rotation_setup = RotationTestSetup::new();
        let (_, responder_dkg_output) =
            rotation_setup.create_receiver_with_completed_dkg(PADDED_RESPONDER);
        let accuser = rotation_setup.setup.create_manager(PADDED_ACCUSER);
        let dkg_message = |dealer_idx: usize| {
            let position = rotation_setup
                .dealer_indices
                .iter()
                .position(|&idx| idx == dealer_idx)
                .unwrap();
            match &rotation_setup.dealer_messages[position] {
                Messages::Dkg(message) => message.clone(),
                _ => panic!("expected a DKG message"),
            }
        };
        let complaint_about = |dealer_idx: usize| {
            complaint_from(
                &accuser,
                &accuser
                    .current_session_id()
                    .dealer_session_id(&rotation_setup.setup.address(dealer_idx)),
                None,
                &pad_ciphertext(&dkg_message(dealer_idx), PADDED_ACCUSER),
            )
        };
        let valid_complaint = complaint_about(PADDED_DEALER);
        let invalid_complaint = complaint_about(PADDED_DEPARTING);
        let honest = dkg_message(PADDED_DEALER);
        let dealer = rotation_setup.setup.address(PADDED_DEALER);
        let previous_epoch = rotation_setup.setup.committee_set.epoch();
        rotation_setup.shrink_to_next_epoch(PADDED_DEPARTING);
        Self {
            rotation_setup,
            responder_dkg_output,
            protocol_type: ProtocolTypeIndicator::Dkg,
            dealer,
            share_index: None,
            rotation_map: RotationMessages::new(),
            honest,
            valid_complaint,
            invalid_complaint,
            previous_epoch,
        }
    }

    fn responder_with(&self, entry: avss::Message) -> MpcManager {
        let store = Arc::new(InMemoryPublicMessagesStore::new());
        match self.share_index {
            Some(share_index) => {
                let mut rotation_map = self.rotation_map.clone();
                rotation_map.insert(share_index, entry);
                store
                    .store_rotation_messages(self.previous_epoch, &self.dealer, &rotation_map)
                    .unwrap();
            }
            None => store
                .store_dealer_message(self.previous_epoch, &self.dealer, &entry)
                .unwrap(),
        }
        self.rotation_setup.rotation_manager_at_target(
            PADDED_RESPONDER,
            self.responder_dkg_output.clone(),
            store,
        )
    }

    fn complain(
        &self,
        responder: &mut MpcManager,
        complaint: &avss::Complaint,
    ) -> MpcResult<ComplaintResponse> {
        responder.handle_complain_request(
            self.rotation_setup.setup.address(PADDED_ACCUSER),
            &ComplainRequest {
                dealer: self.dealer,
                share_index: self.share_index,
                batch_index: None,
                complaint: ProtocolComplaint::Avss(complaint.clone()),
                protocol_type: self.protocol_type,
                epoch: self.previous_epoch,
            },
        )
    }
}

#[test]
fn a_padded_own_ciphertext_is_refused_by_its_length() {
    for fixture in [
        PaddedComplaintFixture::rotation(),
        PaddedComplaintFixture::dkg(),
    ] {
        let mut responder =
            fixture.responder_with(pad_ciphertext(&fixture.honest, PADDED_RESPONDER));
        let result = fixture.complain(&mut responder, &fixture.valid_complaint);
        assert!(
            matches!(&result, Err(MpcError::NotFound(reason)) if reason == WRONG_LENGTH_OWN_CIPHERTEXT),
            "{:?}: {result:?}",
            fixture.protocol_type
        );
    }
}

#[test]
fn a_cached_rotation_row_with_a_padded_own_ciphertext_is_refused_by_its_length() {
    let rotation_setup = RotationTestSetup::new();
    let (accuser, accuser_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(PADDED_ACCUSER);
    let (mut responder, responder_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(PADDED_RESPONDER);
    responder.set_previous_output(responder_dkg_output);
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(PADDED_DEALER);
    let Messages::Rotation(mut rotation_map) = rotation_messages else {
        panic!("expected rotation messages");
    };
    let dealer = rotation_setup.setup.address(PADDED_DEALER);
    let share_index = *rotation_map.keys().next().unwrap();
    let complaint = complaint_from(
        &accuser,
        &accuser
            .current_session_id()
            .rotation_session_id(&dealer, share_index),
        accuser_dkg_output.commitments.get(&share_index).copied(),
        &pad_ciphertext(&rotation_map[&share_index], PADDED_ACCUSER),
    );
    let padded = pad_ciphertext(&rotation_map[&share_index], PADDED_RESPONDER);
    rotation_map.insert(share_index, padded);
    responder
        .current_rotation_messages
        .insert(dealer, rotation_map);
    let result = responder.handle_complain_request(
        rotation_setup.setup.address(PADDED_ACCUSER),
        &ComplainRequest {
            dealer,
            share_index: Some(share_index),
            batch_index: None,
            complaint: ProtocolComplaint::Avss(complaint),
            protocol_type: ProtocolTypeIndicator::KeyRotation,
            epoch: responder.mpc_config.epoch,
        },
    );
    assert!(
        matches!(&result, Err(MpcError::NotFound(reason)) if reason == WRONG_LENGTH_OWN_CIPHERTEXT),
        "{result:?}"
    );
}

#[test]
fn a_responder_holding_its_output_answers_although_its_own_ciphertext_is_padded() {
    let rotation_setup = RotationTestSetup::new();
    let (accuser, accuser_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(PADDED_ACCUSER);
    let (mut responder, responder_dkg_output) =
        rotation_setup.create_receiver_with_completed_dkg(PADDED_RESPONDER);
    responder.set_previous_output(responder_dkg_output.clone());
    let (_, _, rotation_messages) = rotation_setup.create_rotation_dealer(PADDED_DEALER);
    let dealer = rotation_setup.setup.address(PADDED_DEALER);
    responder
        .try_sign_rotation_messages(&responder_dkg_output, dealer, &rotation_messages)
        .unwrap();
    let Messages::Rotation(mut rotation_map) = rotation_messages else {
        panic!("expected rotation messages");
    };
    let share_index = *rotation_map.keys().next().unwrap();
    let complaint = complaint_from(
        &accuser,
        &accuser
            .current_session_id()
            .rotation_session_id(&dealer, share_index),
        accuser_dkg_output.commitments.get(&share_index).copied(),
        &pad_ciphertext(&rotation_map[&share_index], PADDED_ACCUSER),
    );
    let padded = pad_ciphertext(
        &pad_ciphertext(&rotation_map[&share_index], PADDED_ACCUSER),
        PADDED_RESPONDER,
    );
    rotation_map.insert(share_index, padded);
    responder
        .current_rotation_messages
        .insert(dealer, rotation_map);
    let result = responder.handle_complain_request(
        rotation_setup.setup.address(PADDED_ACCUSER),
        &ComplainRequest {
            dealer,
            share_index: Some(share_index),
            batch_index: None,
            complaint: ProtocolComplaint::Avss(complaint),
            protocol_type: ProtocolTypeIndicator::KeyRotation,
            epoch: responder.mpc_config.epoch,
        },
    );
    assert!(
        matches!(&result, Ok(ComplaintResponse::Rotation(_))),
        "{result:?}"
    );
}

#[test]
fn a_padded_accuser_ciphertext_is_answered_only_with_a_valid_proof() {
    for fixture in [
        PaddedComplaintFixture::rotation(),
        PaddedComplaintFixture::dkg(),
    ] {
        let mut responder = fixture.responder_with(pad_ciphertext(&fixture.honest, PADDED_ACCUSER));
        let rejected = fixture.complain(&mut responder, &fixture.invalid_complaint);
        assert!(
            matches!(
                &rejected,
                Err(MpcError::CryptoError(reason)) if reason.starts_with(WRONG_LENGTH_ACCUSER_CIPHERTEXT)
            ),
            "{:?}: {rejected:?}",
            fixture.protocol_type
        );
        let answered = fixture.complain(&mut responder, &fixture.valid_complaint);
        assert!(
            answered.is_ok(),
            "{:?}: {answered:?}",
            fixture.protocol_type
        );
    }
}

#[test]
fn a_padded_accuser_ciphertext_is_not_answered_from_another_dealings_output() {
    let fixture = PaddedComplaintFixture::dkg();
    let mut responder = fixture.responder_with(pad_ciphertext(&fixture.honest, PADDED_ACCUSER));
    let Ok(ComplaintResponse::Dkg(answered)) =
        fixture.complain(&mut responder, &fixture.valid_complaint)
    else {
        panic!("expected a DKG complaint response");
    };
    let position = fixture
        .rotation_setup
        .dealer_indices
        .iter()
        .position(|&idx| idx == PADDED_DEPARTING)
        .unwrap();
    let Messages::Dkg(other_dealing) = &fixture.rotation_setup.dealer_messages[position] else {
        panic!("expected a DKG message");
    };
    let other: PaddableAvssMessage =
        bcs::from_bytes(&bcs::to_bytes(other_dealing).unwrap()).unwrap();
    responder.dealer_outputs.insert(
        DealerOutputsKey::Dkg(fixture.dealer),
        avss::AvssOutput {
            feldman_commitment: other.feldman_commitment,
            my_shares: answered.shares,
        },
    );
    let result = fixture.complain(&mut responder, &fixture.valid_complaint);
    assert!(
        matches!(
            &result,
            Err(MpcError::CryptoError(reason)) if reason == WRONG_LENGTH_OUTPUT_FOR_ANOTHER_DEALING
        ),
        "{result:?}"
    );
}

#[test]
fn an_honest_accuser_ciphertext_keeps_todays_complaint_check() {
    for fixture in [
        PaddedComplaintFixture::rotation(),
        PaddedComplaintFixture::dkg(),
    ] {
        let mut responder = fixture.responder_with(fixture.honest.clone());
        let result = fixture.complain(&mut responder, &fixture.valid_complaint);
        assert!(
            matches!(
                &result,
                Err(MpcError::CryptoError(reason))
                    if *reason == FastCryptoError::InvalidProof.to_string()
            ),
            "{:?}: {result:?}",
            fixture.protocol_type
        );
    }
}

#[test]
fn test_required_nonce_weight_is_the_privacy_threshold_floor() {
    const THRESHOLD: u16 = 52;
    const MAX_FAULTY: u16 = 20;

    let setup = TestSetup::with_weights(&[25, 25, 25, 25]);
    let mut mgr = setup.create_manager(0);
    mgr.mpc_config.threshold = THRESHOLD;
    mgr.mpc_config.max_faulty = MAX_FAULTY;
    let total_weight = mgr.mpc_config.nodes.total_weight() as u32;

    assert_eq!(
        mgr.required_nonce_weight(),
        total_weight - MAX_FAULTY as u32
    );
    assert!(mgr.required_nonce_weight() >= mgr.mpc_config.threshold as u32);
    assert!(2 * MAX_FAULTY as u32 + 1 < mgr.mpc_config.threshold as u32);
}

fn valid_dealer_submission(
    setup: &TestSetup,
    dealer_idx: usize,
    timestamp_ms: u64,
) -> (Address, hashi_types::move_types::DealerSubmissionV1) {
    let all: Vec<usize> = (0..setup.signing_keys.len()).collect();
    valid_dealer_submission_signed_by(setup, dealer_idx, timestamp_ms, &all)
}

fn valid_dealer_submission_signed_by(
    setup: &TestSetup,
    dealer_idx: usize,
    timestamp_ms: u64,
    signer_indices: &[usize],
) -> (Address, hashi_types::move_types::DealerSubmissionV1) {
    let dealer = setup.address(dealer_idx);
    let hash_bytes = [7u8; 32];
    let target = DealerMessagesHash {
        dealer_address: dealer,
        messages_hash: hash_bytes.into(),
    };
    let committee = setup.committee();
    let epoch = committee.epoch();
    let mut aggregator = committee.signature_aggregator(TEST_HASHI_ID, target.clone());
    for &i in signer_indices {
        aggregator
            .add_signature(setup.signing_keys[i].sign(
                TEST_HASHI_ID,
                epoch,
                setup.address(i),
                &target,
            ))
            .unwrap();
    }
    let signed = aggregator.finish().unwrap();
    (
        dealer,
        hashi_types::move_types::DealerSubmissionV1 {
            message: hashi_types::move_types::DealerMessagesHashV1 {
                dealer_address: dealer,
                messages_hash: hash_bytes.to_vec(),
            },
            signature: hashi_types::move_types::CommitteeSignature {
                epoch,
                signature: signed.signature_bytes().to_vec(),
                signers_bitmap: signed.signers_bitmap_bytes().to_vec(),
            },
            timestamp_ms,
        },
    )
}

#[test]
fn test_certified_nonce_dealers_window_extends_past_floor() {
    let setup = TestSetup::with_weights(&[25, 25, 25, 25]);
    let mut mgr = setup.create_manager(0);
    mgr.mpc_config.max_faulty = 25;

    let cert = |i: usize, timestamp_ms: u64| valid_dealer_submission(&setup, i, timestamp_ms);
    let certs = vec![
        cert(0, 1_000),
        cert(1, 1_100),
        cert(2, 1_200),
        cert(3, 1_500),
    ];

    let certs = VerifiedNonceCerts::unclassified(certs);

    mgr.mpc_config.nonce_accumulation_window_ms = 0;
    assert_eq!(mgr.window_certified_nonce_dealers(&certs).0.len(), 3);

    mgr.mpc_config.nonce_accumulation_window_ms = 700;
    let certified = mgr.window_certified_nonce_dealers(&certs).0;
    assert_eq!(certified.len(), 4);
    assert!(certified.contains(&setup.address(3)));

    let beyond = VerifiedNonceCerts::unclassified(vec![
        cert(0, 1_000),
        cert(1, 1_100),
        cert(2, 1_200),
        cert(3, 2_000),
    ]);
    assert_eq!(mgr.window_certified_nonce_dealers(&beyond).0.len(), 3);
}

#[test]
fn test_nonce_window_cut_survives_a_later_append() {
    let setup = TestSetup::with_weights(&[25, 25, 25, 25]);
    let mut mgr = setup.create_manager(0);
    mgr.mpc_config.max_faulty = 25;
    mgr.mpc_config.nonce_accumulation_window_ms = 0;

    let appended = (0..4usize).min_by_key(|i| setup.address(*i)).unwrap();
    let seen_first: Vec<usize> = (0..4usize).filter(|i| *i != appended).collect();

    let cert = |i: usize| valid_dealer_submission(&setup, i, 1_000);
    let early: Vec<_> = seen_first.iter().map(|i| cert(*i)).collect();
    let mut late = early.clone();
    late.push(cert(appended));

    let early_set = mgr
        .window_certified_nonce_dealers(&VerifiedNonceCerts::unclassified(early))
        .0;
    let late_set = mgr
        .window_certified_nonce_dealers(&VerifiedNonceCerts::unclassified(late))
        .0;
    assert_eq!(
        early_set.len(),
        3,
        "the floor must cut before the appended cert"
    );
    assert!(!late_set.contains(&setup.address(appended)));
    assert_eq!(early_set, late_set);
}

#[test]
fn test_zero_accumulation_window_is_floor_only() {
    let setup = TestSetup::with_weights(&[25, 25, 25, 25]);
    let mut mgr = setup.create_manager(0);
    mgr.mpc_config.max_faulty = 25;
    mgr.mpc_config.nonce_accumulation_window_ms = 0;

    let cert = |i: usize, timestamp_ms: u64| valid_dealer_submission(&setup, i, timestamp_ms);
    let certs = VerifiedNonceCerts::unclassified(vec![
        cert(0, 1_000),
        cert(1, 1_100),
        cert(2, 1_200),
        cert(3, 1_500),
    ]);
    assert_eq!(mgr.window_certified_nonce_dealers(&certs).0.len(), 3);
    assert_eq!(
        mgr.window_certified_nonce_dealers(&certs).1.cutoff_ms(),
        None
    );
}

#[test]
fn test_zero_stamp_certs_force_floor_only_window() {
    let setup = TestSetup::with_weights(&[25, 25, 25, 25]);
    let mut mgr = setup.create_manager(0);
    mgr.mpc_config.max_faulty = 25;
    mgr.mpc_config.nonce_accumulation_window_ms = 700;

    let cert = |i: usize| valid_dealer_submission(&setup, i, 0);
    let certs = VerifiedNonceCerts::unclassified(vec![cert(0), cert(1), cert(2), cert(3)]);

    assert_eq!(mgr.window_certified_nonce_dealers(&certs).0.len(), 3);
    assert_eq!(
        mgr.window_certified_nonce_dealers(&certs).1.cutoff_ms(),
        None
    );
}

#[tokio::test]
async fn test_avid_nonce_dealer_phase_skips_at_zero_weight() {
    let weights: [u16; 4] = [0, 3, 3, 4];
    let setup = TestSetup::with_weights(&weights);
    let batch_index = 0u32;

    let mut managers: Vec<_> = (0..weights.len())
        .map(|i| setup.create_manager(i))
        .collect();
    let mut test_manager = managers.remove(0);
    let zero_weighted = test_manager
        .mpc_config
        .nodes
        .iter()
        .map(|n| Node {
            id: n.id,
            pk: n.pk.clone(),
            weight: if n.id == test_manager.party_id().unwrap() {
                0
            } else {
                n.weight
            },
        })
        .collect::<Vec<_>>();
    test_manager.mpc_config.nodes = Nodes::new(zero_weighted).unwrap();
    assert_eq!(
        test_manager
            .mpc_config
            .nodes
            .weight_of(test_manager.party_id().unwrap())
            .unwrap(),
        0
    );

    let other_managers: HashMap<_, _> = managers
        .into_iter()
        .enumerate()
        .map(|(idx, mgr)| (setup.address(idx + 1), mgr))
        .collect();
    let mock_p2p = MockP2PChannel::new(other_managers, setup.address(0));
    let test_manager = Arc::new(FairRwLock::new(test_manager));
    let mut mock_tob = MockOrderedBroadcastChannel::new(Vec::new());
    let metrics = test_metrics();

    MpcManager::run_nonce_dealer_phase(
        &test_manager,
        batch_index,
        &mock_p2p,
        &mut mock_tob,
        &metrics,
    )
    .await;

    assert_eq!(
        metrics
            .mpc_dealer_crypto_duration_seconds
            .with_label_values(&[MPC_LABEL_NONCE_GENERATION])
            .get_sample_count(),
        0
    );
    assert_eq!(mock_tob.published_count(), 0);
}

fn extract_optimistic(messages: &Messages) -> &batch_avss_avid::AvssMessage {
    match messages {
        Messages::NonceGenerationAvid(AvidNonceMessage {
            kind: AvidNonceMessageKind::Optimistic(msg),
            ..
        }) => msg,
        _ => panic!("expected an optimistic AVID nonce message"),
    }
}

#[test]
fn test_avid_nonce_optimistic_messages_yields_one_per_member() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer = setup.create_manager(0);
    let batch_index = 4u32;

    let builder = dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let messages = dealer.avid_nonce_optimistic_messages(&builder, batch_index);

    assert_eq!(messages.len(), setup.num_validators());
    for (j, (addr, msg)) in messages.iter().enumerate() {
        assert_eq!(*addr, setup.address(j));
        match msg {
            Messages::NonceGenerationAvid(AvidNonceMessage {
                batch_index: b,
                kind: AvidNonceMessageKind::Optimistic(_),
            }) => assert_eq!(*b, batch_index),
            _ => panic!("expected an optimistic AVID nonce message"),
        }
    }
}

#[test]
fn test_try_sign_avid_nonce_optimistic_confirms_and_persists() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer = setup.create_manager(0);
    let dealer_addr = setup.address(0);
    let batch_index = 0u32;

    let builder = dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let messages = dealer.avid_nonce_optimistic_messages(&builder, batch_index);

    let receiver_idx = 1;
    let mut receiver = setup.create_manager(receiver_idx);
    let avss_msg = extract_optimistic(&messages[receiver_idx].1).clone();
    let sig = receiver
        .try_sign_avid_nonce_optimistic(dealer_addr, batch_index, &avss_msg)
        .unwrap();

    let confirm_target = AvssVoteMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: MessagesHash::from(avss_msg.common.hash().digest),
        batch_index,
    };
    let member_sig = MemberSignature::new(receiver.mpc_config.epoch, receiver.address, sig);
    let mut aggregator = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, confirm_target);
    aggregator
        .add_signature(member_sig)
        .expect("Confirm signature must verify over AvssVoteMessagesHash{dealer, H(v), batch}");

    assert!(
        receiver
            .dealer_avid_nonce_outputs
            .contains_key(&(batch_index, dealer_addr))
    );
    assert!(
        receiver
            .current_avid_round_state
            .contains_key(&(batch_index, dealer_addr)),
        "round state persisted at confirm time"
    );
    assert!(
        receiver
            .current_avid_verified_common
            .contains_key(&(batch_index, dealer_addr)),
        "the verified common is cached at confirm time, so echo/vote never re-verifies"
    );
    assert!(
        receiver
            .avid_round_verified_common(dealer_addr, batch_index)
            .is_ok()
    );
}

#[test]
fn test_avid_round_verified_common_is_cached() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer = setup.create_manager(0);
    let dealer_addr = setup.address(0);
    let batch_index = 0u32;

    let builder = dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let messages = dealer.avid_nonce_optimistic_messages(&builder, batch_index);

    let receiver_idx = 1;
    let mut receiver = setup.create_manager(receiver_idx);
    let avss_msg = extract_optimistic(&messages[receiver_idx].1).clone();
    receiver
        .try_sign_avid_nonce_optimistic(dealer_addr, batch_index, &avss_msg)
        .unwrap();

    let verified = receiver
        .avid_round_verified_common(dealer_addr, batch_index)
        .unwrap();
    assert!(
        receiver
            .current_avid_verified_common
            .contains_key(&(batch_index, dealer_addr)),
        "the verified common must be cached after the first call"
    );

    let probe_batch = batch_index + 100;
    assert!(
        receiver
            .get_avid_round_state(probe_batch, &dealer_addr)
            .unwrap()
            .is_none(),
        "the probe round must have no round state to re-derive from"
    );
    receiver
        .current_avid_verified_common
        .insert((probe_batch, dealer_addr), verified);
    receiver
        .avid_round_verified_common(dealer_addr, probe_batch)
        .expect("a cached common must resolve without any round state");

    receiver.current_avid_verified_common.clear();
    assert!(
        receiver
            .avid_round_verified_common(dealer_addr, probe_batch)
            .is_err(),
        "with neither cache nor round state the common cannot be resolved"
    );
}

#[test]
fn test_try_sign_avid_nonce_optimistic_rejects_wrong_recipient() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer = setup.create_manager(0);
    let dealer_addr = setup.address(0);
    let batch_index = 0u32;

    let builder = dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let messages = dealer.avid_nonce_optimistic_messages(&builder, batch_index);

    // Party 1's receiver is handed party 2's message — its ciphertext won't match
    // `ciphertext_hashes[1]`, so processing must fail before any signing/persist.
    let mut receiver = setup.create_manager(1);
    let wrong_msg = extract_optimistic(&messages[2].1).clone();
    let result = receiver.try_sign_avid_nonce_optimistic(dealer_addr, batch_index, &wrong_msg);

    assert!(
        result.is_err(),
        "processing another recipient's message must error"
    );
    assert!(
        !receiver
            .dealer_avid_nonce_outputs
            .contains_key(&(batch_index, dealer_addr)),
        "no output stored on failure"
    );
    assert!(
        !receiver
            .current_avid_round_state
            .contains_key(&(batch_index, dealer_addr)),
        "no round state persisted on failure (§6.2 verify-gated)"
    );
}

struct AvidPessimisticFixture {
    dealer: MpcManager,
    dealer_addr: Address,
    builder: batch_avss_avid::AvssMessageBuilder,
    confirm_cert: AvidConfirmCertificate,
    common: batch_avss_avid::AvssCommonMessage,
    confirmers: Vec<MpcManager>,
    optimistic: Vec<(Address, Messages)>,
}

fn avid_pessimistic_fixture(
    setup: &TestSetup,
    dealer_idx: usize,
    batch_index: u32,
    confirmer_idxs: &[usize],
) -> AvidPessimisticFixture {
    let mut rng = rand::thread_rng();
    let dealer = setup.create_manager(dealer_idx);
    let dealer_addr = setup.address(dealer_idx);
    let builder = dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let optimistic = dealer.avid_nonce_optimistic_messages(&builder, batch_index);
    let mut common = None;
    let mut sigs = Vec::new();
    let mut confirmers = Vec::new();
    for &c in confirmer_idxs {
        let mut mgr = setup.create_manager(c);
        let avss = extract_optimistic(&optimistic[c].1).clone();
        common = Some(avss.common.clone());
        let sig = mgr
            .try_sign_avid_nonce_optimistic(dealer_addr, batch_index, &avss)
            .unwrap();
        sigs.push(MemberSignature::new(mgr.mpc_config.epoch, mgr.address, sig));
        confirmers.push(mgr);
    }
    let common = common.expect("at least one confirmer");
    let confirm_target = AvssVoteMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: MessagesHash::from(common.hash().digest),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, confirm_target);
    for s in sigs {
        agg.add_signature(s).unwrap();
    }
    let confirm_cert = agg.finish().unwrap();
    AvidPessimisticFixture {
        dealer,
        dealer_addr,
        builder,
        confirm_cert,
        common,
        confirmers,
        optimistic,
    }
}

fn with_optimistic_message(
    msg: &Messages,
    optimistic_message: Option<batch_avss_avid::AvssMessage>,
) -> Messages {
    match msg {
        Messages::NonceGenerationAvid(AvidNonceMessage {
            batch_index,
            kind:
                AvidNonceMessageKind::Dispersal {
                    dispersal,
                    confirm_cert,
                    ..
                },
        }) => Messages::NonceGenerationAvid(AvidNonceMessage {
            batch_index: *batch_index,
            kind: AvidNonceMessageKind::Dispersal {
                dispersal: dispersal.clone(),
                confirm_cert: confirm_cert.clone(),
                optimistic_message,
            },
        }),
        _ => panic!("expected an AVID dispersal message"),
    }
}

fn extract_dispersal(msg: &Messages) -> (batch_avss_avid::Dispersal, AvidConfirmCertificate) {
    match msg {
        Messages::NonceGenerationAvid(AvidNonceMessage {
            kind:
                AvidNonceMessageKind::Dispersal {
                    dispersal,
                    confirm_cert,
                    ..
                },
            ..
        }) => (dispersal.clone(), confirm_cert.clone()),
        _ => panic!("expected an AVID dispersal message"),
    }
}

fn extract_echo_for(echoes: &[(Address, Messages)], recipient: Address) -> batch_avss_avid::Echo {
    echoes
        .iter()
        .find_map(|(addr, msg)| {
            (*addr == recipient).then(|| match msg {
                Messages::NonceGenerationAvid(AvidNonceMessage {
                    kind: AvidNonceMessageKind::Echo { echo, .. },
                    ..
                }) => echo.clone(),
                _ => panic!("expected an AVID echo message"),
            })
        })
        .expect("echo addressed to recipient")
}

#[test]
fn test_create_avid_nonce_dispersal_messages_yields_one_per_member() {
    // W=6 -> t=4, f=1; pending = {5} sits exactly on the dispersal bound (pending weight = f).
    let setup = TestSetup::new(6);
    let batch_index = 3u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);

    let messages = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert, batch_index)
        .unwrap();

    assert_eq!(messages.len(), setup.num_validators());
    for (j, (addr, msg)) in messages.iter().enumerate() {
        assert_eq!(*addr, setup.address(j));
        match msg {
            Messages::NonceGenerationAvid(AvidNonceMessage {
                batch_index: b,
                kind: AvidNonceMessageKind::Dispersal { .. },
            }) => assert_eq!(*b, batch_index),
            _ => panic!("expected an AVID dispersal message"),
        }
    }
}

#[test]
fn test_avid_nonce_echo_and_vote_produces_verifiable_vote_and_echoes() {
    let setup = TestSetup::new(6);
    let batch_index = 1u32;
    let mut fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    // A confirmer (holds its output) processes its dispersal.
    let voter = &mut fx.confirmers[1];
    let (dispersal, confirm_cert) = extract_dispersal(&dispersals[1].1);
    let (vote, avid_vote, echoes) = voter
        .avid_nonce_echo_and_vote(
            fx.dealer_addr,
            batch_index,
            fx.common.clone(),
            dispersal,
            confirm_cert,
        )
        .unwrap();

    // The Vote signs `AvidVoteMessagesHash{dealer, H(AvidVote), batch}`.
    let vote_target = AvidVoteMessagesHash {
        dealer_address: fx.dealer_addr,
        messages_hash: hash_avid_vote(&avid_vote),
        batch_index,
    };
    let member_sig = MemberSignature::new(voter.mpc_config.epoch, voter.address, vote);
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote_target);
    agg.add_signature(member_sig)
        .expect("Vote verifies over AvidVoteMessagesHash{dealer, H(AvidVote), batch}");

    // Echoes go to the pending recipient (node 5).
    assert!(!echoes.is_empty());
    for (addr, msg) in &echoes {
        assert_eq!(*addr, setup.address(5));
        assert!(matches!(
            msg,
            Messages::NonceGenerationAvid(AvidNonceMessage {
                kind: AvidNonceMessageKind::Echo { .. },
                ..
            })
        ));
    }
}

#[test]
fn test_avid_nonce_echo_and_vote_requires_verified_round() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(6);
    let batch_index = 2u32;
    let mut fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    let mut never_verified = setup.create_manager(5);
    let (dispersal5, confirm_cert5) = extract_dispersal(&dispersals[5].1);
    let result = never_verified.avid_nonce_echo_and_vote(
        fx.dealer_addr,
        batch_index,
        fx.common.clone(),
        dispersal5,
        confirm_cert5,
    );
    assert!(
        matches!(result, Err(MpcError::NotReady(_))),
        "an unverified party must not vote: {result:?}"
    );

    let mut late = setup.create_manager(5);
    let avss5 = extract_optimistic(&fx.optimistic[5].1).clone();
    late.try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &avss5)
        .unwrap();
    let (dispersal5, confirm_cert5) = extract_dispersal(&dispersals[5].1);
    late.avid_nonce_echo_and_vote(
        fx.dealer_addr,
        batch_index,
        fx.common.clone(),
        dispersal5,
        confirm_cert5,
    )
    .expect("a late confirmer verified its round and votes");

    let foreign_flow = fx
        .dealer
        .prepare_avid_nonce_dealer_flow(batch_index + 1, &mut rng)
        .unwrap();
    let (_, foreign_msg) = foreign_flow
        .recipient_messages
        .iter()
        .find(|(a, _)| *a == setup.address(1))
        .unwrap()
        .clone();
    let foreign_common = extract_optimistic(&foreign_msg).common.clone();
    let (dispersal, confirm_cert) = extract_dispersal(&dispersals[1].1);
    let result = fx.confirmers[1].avid_nonce_echo_and_vote(
        fx.dealer_addr,
        batch_index,
        foreign_common,
        dispersal,
        confirm_cert,
    );
    assert!(
        matches!(result, Err(MpcError::InvalidMessage { .. })),
        "a foreign v must be rejected: {result:?}"
    );
}

#[test]
fn test_decode_avid_nonce_share_reconstructs_from_echoes() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    // Confirmers {0..4}, decoder = node 5. Decode needs W−2f=4 shards; the Vote cert needs W−f=5.
    let mut fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let decoder_addr = setup.address(5);

    // The voters process their dispersal -> Vote sigs (for the W−f cert) and echoes for the decoder.
    let mut vote_sigs = Vec::new();
    let mut avid_vote = None;
    let mut echoes = Vec::new();
    for j in [0usize, 1, 2, 3, 4] {
        let voter = &mut fx.confirmers[j];
        let (dispersal, confirm_cert) = extract_dispersal(&dispersals[j].1);
        let (vote, av, es) = voter
            .avid_nonce_echo_and_vote(
                fx.dealer_addr,
                batch_index,
                fx.common.clone(),
                dispersal,
                confirm_cert,
            )
            .unwrap();
        vote_sigs.push(MemberSignature::new(
            voter.mpc_config.epoch,
            voter.address,
            vote,
        ));
        avid_vote = Some(av);
        echoes.push((j as PartyId, extract_echo_for(&es, decoder_addr)));
    }
    let avid_vote = avid_vote.unwrap();
    assert_eq!(
        vote_sigs.len() as u32,
        MpcManager::avid_vote_quorum(
            &fx.confirmers[0].mpc_config.nodes,
            fx.confirmers[0].mpc_config.max_faulty,
        ),
        "the fixture must supply a full W-f AvidVote quorum",
    );

    // Form and verify the W−f Vote cert over H(AvidVote).
    let vote_target = AvidVoteMessagesHash {
        dealer_address: fx.dealer_addr,
        messages_hash: hash_avid_vote(&avid_vote),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote_target);
    for s in vote_sigs {
        agg.add_signature(s).unwrap();
    }
    let vote_cert = AvidCertificate::vote(
        TEST_HASHI_ID,
        agg.finish().unwrap(),
        avid_vote,
        Arc::new(setup.committee().clone()),
    )
    .unwrap();
    let verified_vote_cert = vote_cert.to_verified().unwrap();

    // The laggard (node 5) verifies each echo, then decodes its share.
    let mut decoder = setup.create_manager(5);
    let receiver = decoder
        .create_avid_nonce_receiver(fx.dealer_addr, batch_index)
        .unwrap();
    let verified: Vec<_> = echoes
        .into_iter()
        .map(|(sender, echo)| {
            MpcManager::verify_avid_nonce_echo(&receiver, sender, echo, &verified_vote_cert)
                .unwrap()
        })
        .collect();
    let (outcome, _) = decoder
        .decode_avid_nonce_share(
            &receiver,
            fx.dealer_addr,
            batch_index,
            fx.common.clone(),
            &verified,
            &verified_vote_cert,
            &mut rng,
        )
        .unwrap();

    assert!(matches!(
        outcome,
        batch_avss_avid::DecodeAndDecryptOutcome::Valid(..)
    ));
    assert!(
        decoder
            .dealer_avid_nonce_outputs
            .contains_key(&(batch_index, fx.dealer_addr)),
        "decoded output stored — the laggard can now consume like a confirmer"
    );
}

#[test]
fn test_handle_avid_optimistic_returns_confirm_sig_and_persists() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let mut receiver = setup.create_manager(1);

    let request = SendMessagesRequest {
        messages: fx.optimistic[1].1.clone(),
    };
    let response = receiver
        .handle_send_messages_request(fx.dealer_addr, &request)
        .unwrap();

    let confirm_target = AvssVoteMessagesHash {
        dealer_address: fx.dealer_addr,
        messages_hash: MessagesHash::from(fx.common.hash().digest),
        batch_index,
    };
    let member_sig = MemberSignature::new(
        receiver.mpc_config.epoch,
        receiver.address,
        response.signature.clone(),
    );
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, confirm_target);
    agg.add_signature(member_sig)
        .expect("Confirm sig verifies over DealerMessagesHash{dealer, H(v)}");
    assert!(
        receiver
            .dealer_avid_nonce_outputs
            .contains_key(&(batch_index, fx.dealer_addr))
    );
    assert!(
        receiver
            .current_avid_round_state
            .contains_key(&(batch_index, fx.dealer_addr))
    );

    let again = receiver
        .handle_send_messages_request(fx.dealer_addr, &request)
        .unwrap();
    assert_eq!(
        again.signature, response.signature,
        "identical re-send re-derives the identical Confirm sig"
    );
}

#[test]
fn test_handle_avid_optimistic_rejects_dealer_equivocation() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let mut receiver = setup.create_manager(1);
    receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[1].1.clone(),
            },
        )
        .unwrap();

    // The dealer re-deals the same batch: fresh randomness gives a different `v`.
    let mut rng = rand::thread_rng();
    let builder2 = fx
        .dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let optimistic2 = fx
        .dealer
        .avid_nonce_optimistic_messages(&builder2, batch_index);
    let result = receiver.handle_send_messages_request(
        fx.dealer_addr,
        &SendMessagesRequest {
            messages: optimistic2[1].1.clone(),
        },
    );
    assert!(
        matches!(result, Err(MpcError::InvalidMessage { .. })),
        "equivocating dealer must be rejected: {result:?}"
    );
    let state = receiver
        .current_avid_round_state
        .get(&(batch_index, fx.dealer_addr))
        .unwrap();
    assert_eq!(
        state.common.hash(),
        fx.common.hash(),
        "the first round stays authoritative"
    );
}

#[test]
fn test_handle_avid_dispersal_returns_vote_and_holds_echoes() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let mut receiver = setup.create_manager(1);
    receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[1].1.clone(),
            },
        )
        .unwrap();

    let request = SendMessagesRequest {
        messages: dispersals[1].1.clone(),
    };
    let response = receiver
        .handle_send_messages_request(fx.dealer_addr, &request)
        .unwrap();

    let (held_vote, echoes, _) = receiver
        .avid_held_echoes
        .get(&(batch_index, fx.dealer_addr))
        .expect("echoes held for the round")
        .as_ref()
        .clone();
    let vote_target = AvidVoteMessagesHash {
        dealer_address: fx.dealer_addr,
        messages_hash: hash_avid_vote(&held_vote),
        batch_index,
    };
    let member_sig = MemberSignature::new(
        receiver.mpc_config.epoch,
        receiver.address,
        response.signature.clone(),
    );
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote_target);
    agg.add_signature(member_sig)
        .expect("Vote verifies over AvidVoteMessagesHash{dealer, H(AvidVote), batch}");
    assert!(!echoes.is_empty());
    for (addr, _) in &echoes {
        assert!(
            *addr == setup.address(4) || *addr == setup.address(5),
            "echoes address only the pending recipients"
        );
    }

    let again = receiver
        .handle_send_messages_request(fx.dealer_addr, &request)
        .unwrap();
    assert_eq!(
        again.signature, response.signature,
        "identical re-send re-derives the identical Vote sig"
    );
}

#[test]
fn test_handle_avid_dispersal_resend_with_a_padded_confirm_cert_keeps_the_first_held_row() {
    let setup = TestSetup::new(10);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4, 5, 6]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let store = Arc::new(InMemoryPublicMessagesStore::new());
    let mut receiver = setup.create_manager_with_store(1, store.clone());
    receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[1].1.clone(),
            },
        )
        .unwrap();
    let first = receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: dispersals[1].1.clone(),
            },
        )
        .unwrap();
    let held_row = || {
        let held = store.avid_held_echoes_stored.lock().unwrap();
        bcs::to_bytes(&held[&(batch_index, fx.dealer_addr)]).unwrap()
    };
    let first_row = held_row();
    let writes = || store.avid_held_echoes_writes.load(Ordering::Relaxed);
    assert_eq!(writes(), 1);

    let Messages::NonceGenerationAvid(AvidNonceMessage {
        kind:
            AvidNonceMessageKind::Dispersal {
                dispersal,
                confirm_cert,
                optimistic_message,
            },
        ..
    }) = dispersals[1].1.clone()
    else {
        panic!("expected an AVID dispersal message");
    };
    let padded_bitmap = [confirm_cert.signers_bitmap_bytes(), &[0u8]].concat();
    assert_eq!(padded_bitmap.len(), 10usize.div_ceil(8));
    let padded_cert = SignedMessage::new(
        confirm_cert.epoch(),
        confirm_cert.message().clone(),
        confirm_cert.signature_bytes(),
        &padded_bitmap,
    )
    .unwrap();
    let resent = receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: Messages::NonceGenerationAvid(AvidNonceMessage {
                    batch_index,
                    kind: AvidNonceMessageKind::Dispersal {
                        dispersal,
                        confirm_cert: padded_cert,
                        optimistic_message,
                    },
                }),
            },
        )
        .unwrap();

    assert_eq!(resent.signature, first.signature);
    assert_eq!(held_row(), first_row);
    assert_eq!(writes(), 2);
}

#[test]
fn test_handle_avid_dispersal_without_round_state_is_not_ready() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    let mut laggard = setup.create_manager(5);
    let result = laggard.handle_send_messages_request(
        fx.dealer_addr,
        &SendMessagesRequest {
            messages: with_optimistic_message(&dispersals[5].1, None),
        },
    );
    assert!(
        matches!(result, Err(MpcError::NotReady(_))),
        "a dispersal with no attachment to a party without round state must be NotReady: {result:?}"
    );
    assert!(laggard.avid_held_echoes.is_empty());
}

#[test]
fn test_handle_avid_dispersal_with_bundled_optimistic_lets_non_signer_vote() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let mut fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    let mut non_signer = setup.create_manager(5);
    non_signer
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: dispersals[5].1.clone(),
            },
        )
        .expect("a non-signer processes the bundled round 1 and votes");
    assert!(
        non_signer
            .dealer_avid_nonce_outputs
            .contains_key(&(batch_index, fx.dealer_addr)),
        "the bundled round-1 message is processed into an output"
    );
    let (non_signer_vote, _, _) = non_signer
        .avid_held_echoes
        .get(&(batch_index, fx.dealer_addr))
        .expect("the non-signer holds echoes after voting")
        .as_ref();

    let confirmer = &mut fx.confirmers[1];
    confirmer
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: dispersals[1].1.clone(),
            },
        )
        .unwrap();
    let (confirmer_vote, _, _) = confirmer
        .avid_held_echoes
        .get(&(batch_index, fx.dealer_addr))
        .unwrap()
        .as_ref();
    assert_eq!(
        hash_avid_vote(non_signer_vote),
        hash_avid_vote(confirmer_vote),
        "the attached voter votes on the same value, so one certificate covers both"
    );
}

#[test]
fn test_handle_avid_dispersal_refuses_a_confirm_cert_for_another_batch() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let mut fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let other_batch = AvssVoteMessagesHash {
        dealer_address: fx.dealer_addr,
        messages_hash: fx.confirm_cert.message().messages_hash,
        batch_index: batch_index + 1,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, other_batch.clone());
    for i in 0..5usize {
        agg.add_signature(setup.signing_keys[i].sign(
            TEST_HASHI_ID,
            setup.epoch(),
            setup.address(i),
            &other_batch,
        ))
        .unwrap();
    }
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, agg.finish().unwrap(), batch_index)
        .unwrap();

    let result = fx.confirmers[1].handle_send_messages_request(
        fx.dealer_addr,
        &SendMessagesRequest {
            messages: dispersals[1].1.clone(),
        },
    );
    assert!(
        matches!(result, Err(MpcError::InvalidMessage { .. })),
        "a confirm cert signed for another batch must be refused: {result:?}"
    );
    assert!(fx.confirmers[1].avid_held_echoes.is_empty());
}

#[test]
fn test_handle_avid_dispersal_refuses_a_bundle_the_confirm_cert_does_not_cover() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let other_builder = fx
        .dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rand::thread_rng())
        .unwrap();
    let tampered = with_optimistic_message(&dispersals[5].1, other_builder.message_for(5));

    let mut non_signer = setup.create_manager(5);
    let result = non_signer
        .handle_send_messages_request(fx.dealer_addr, &SendMessagesRequest { messages: tampered });
    assert!(
        matches!(result, Err(MpcError::InvalidMessage { .. })),
        "a bundled round-1 message the confirm cert does not cover must be refused: {result:?}"
    );
    assert!(
        non_signer.current_avid_round_state.is_empty(),
        "the refused bundle must not be processed into round state"
    );
}

#[test]
fn test_handle_avid_dispersal_rederives_lost_output_and_votes() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let store = SharedMemoryStore::new();
    let mut confirmer = setup.create_manager_with_store(1, Arc::new(store.clone()));
    confirmer
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[1].1.clone(),
            },
        )
        .unwrap();
    let mut restarted = setup.create_manager_with_store(1, Arc::new(store.clone()));
    assert!(restarted.dealer_avid_nonce_outputs.is_empty());

    restarted
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: dispersals[1].1.clone(),
            },
        )
        .expect("a restarted confirmer re-derives its output and votes");
    assert!(
        restarted
            .dealer_avid_nonce_outputs
            .contains_key(&(batch_index, fx.dealer_addr)),
        "the lost output is re-derived from the persisted round state"
    );
    assert!(
        restarted
            .avid_held_echoes
            .contains_key(&(batch_index, fx.dealer_addr)),
        "echoes held for serving"
    );
}

#[test]
fn test_handle_avid_dispersal_rejects_second_different_dispersal() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let mut fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals_a = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    // A second valid Confirm cert with signers {0, 1, 2, 4, 5} (weight 5 = W-f) yields pending
    // {3} — a structurally valid but different dispersal, hence a different AvidVote.
    let mut sigs = Vec::new();
    for i in [0usize, 1, 2] {
        let avss = extract_optimistic(&fx.optimistic[i].1).clone();
        let mgr = &mut fx.confirmers[i];
        let sig = mgr
            .try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &avss)
            .unwrap();
        sigs.push(MemberSignature::new(mgr.mpc_config.epoch, mgr.address, sig));
    }
    let mut mgr4 = setup.create_manager(4);
    let avss4 = extract_optimistic(&fx.optimistic[4].1).clone();
    let sig4 = mgr4
        .try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &avss4)
        .unwrap();
    sigs.push(MemberSignature::new(
        mgr4.mpc_config.epoch,
        mgr4.address,
        sig4,
    ));
    let mut mgr5 = setup.create_manager(5);
    let avss5 = extract_optimistic(&fx.optimistic[5].1).clone();
    let sig5 = mgr5
        .try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &avss5)
        .unwrap();
    sigs.push(MemberSignature::new(
        mgr5.mpc_config.epoch,
        mgr5.address,
        sig5,
    ));
    let confirm_target = AvssVoteMessagesHash {
        dealer_address: fx.dealer_addr,
        messages_hash: MessagesHash::from(fx.common.hash().digest),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, confirm_target);
    for s in sigs {
        agg.add_signature(s).unwrap();
    }
    let cert_b = agg.finish().unwrap();
    let dispersals_b = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, cert_b, batch_index)
        .unwrap();

    let mut receiver = setup.create_manager(1);
    receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[1].1.clone(),
            },
        )
        .unwrap();
    receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: dispersals_a[1].1.clone(),
            },
        )
        .unwrap();
    let (held_vote_before, _, _) = receiver
        .avid_held_echoes
        .get(&(batch_index, fx.dealer_addr))
        .unwrap()
        .as_ref()
        .clone();

    let second = receiver.handle_send_messages_request(
        fx.dealer_addr,
        &SendMessagesRequest {
            messages: dispersals_b[1].1.clone(),
        },
    );
    assert!(
        matches!(second, Err(MpcError::InvalidMessage { .. })),
        "a different dispersal for the same round must be rejected: {second:?}"
    );
    let (held_vote_after, _, _) = receiver
        .avid_held_echoes
        .get(&(batch_index, fx.dealer_addr))
        .unwrap()
        .as_ref()
        .clone();
    assert_eq!(
        hash_avid_vote(&held_vote_after),
        hash_avid_vote(&held_vote_before),
        "first-held echoes stay authoritative"
    );
}

#[test]
fn test_avid_optimistic_ingest_fails_closed_when_the_store_read_fails() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(5);
    let dealer = setup.create_manager(0);
    let dealer_addr = setup.address(0);
    let batch_index = 0u32;
    let receiver_idx = 1;

    let builder = dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let deal = dealer.avid_nonce_optimistic_messages(&builder, batch_index)[receiver_idx]
        .1
        .clone();

    let mut store = InMemoryPublicMessagesStore::new();
    store.fail_avid_round_state_reads = true;
    let mut receiver = setup.create_manager_with_store(receiver_idx, Arc::new(store));

    let err = receiver
        .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: deal })
        .expect_err("an unreadable store must not be read as 'no round accepted yet'");
    assert!(
        matches!(err, MpcError::StorageError(_)),
        "expected StorageError, got {err:?}"
    );
    assert!(
        receiver.current_avid_round_state.is_empty(),
        "nothing may be accepted when the guard could not see the stored round",
    );
}

#[test]
fn test_avid_dispersal_ingest_fails_closed_when_the_store_read_fails() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    let mut store = InMemoryPublicMessagesStore::new();
    store.fail_avid_held_echoes_reads = true;
    let mut receiver = setup.create_manager_with_store(1, Arc::new(store));
    receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[1].1.clone(),
            },
        )
        .unwrap();

    let err = receiver
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: dispersals[1].1.clone(),
            },
        )
        .expect_err("an unreadable store must not be read as 'nothing held'");
    assert!(
        matches!(err, MpcError::StorageError(_)),
        "expected StorageError, got {err:?}"
    );
    assert!(
        receiver.avid_held_echoes.is_empty(),
        "nothing may be held when the guard could not see the stored echoes",
    );
}

#[test]
fn test_handle_avid_echo_push_is_rejected() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let mut fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let (dispersal, confirm_cert) = extract_dispersal(&dispersals[1].1);
    let (_vote, _avid_vote, echoes) = fx.confirmers[1]
        .avid_nonce_echo_and_vote(
            fx.dealer_addr,
            batch_index,
            fx.common.clone(),
            dispersal,
            confirm_cert,
        )
        .unwrap();
    let (_recipient, echo_msg) = echoes.into_iter().next().unwrap();

    let mut receiver = setup.create_manager(4);
    let result = receiver.handle_send_messages_request(
        setup.address(1),
        &SendMessagesRequest { messages: echo_msg },
    );
    assert!(
        matches!(result, Err(MpcError::InvalidMessage { .. })),
        "pushed echo must be rejected: {result:?}"
    );
}

#[tokio::test]
async fn test_run_as_avid_nonce_dealer_all_confirm_posts_confirm_cert() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let others: HashMap<_, _> = (1..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let mock_p2p = MockP2PChannel::new(others, dealer_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![]);
    let dealer = Arc::new(FairRwLock::new(setup.create_manager(0)));

    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();

    let published = mock_tob.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1);
    let CertificateV1::NonceGeneration {
        batch_index: b,
        cert,
        ..
    } = &published[0]
    else {
        panic!("expected a nonce cert");
    };
    assert_eq!(*b, batch_index);
    let mgr = dealer.read().unwrap();
    let state = mgr
        .current_avid_round_state
        .get(&(batch_index, dealer_addr))
        .expect("dealer self-dealt");
    assert_eq!(
        cert.message().messages_hash,
        MessagesHash::from(state.common.hash().digest),
        "the all-confirm cert pins H(v)"
    );
    assert_eq!(
        published[0].weight(setup.committee()).unwrap(),
        6,
        "all-confirm cert carries full weight"
    );
    assert!(
        mgr.avid_held_echoes.is_empty(),
        "fast path skips the dispersal"
    );
}

#[tokio::test]
async fn test_run_as_avid_nonce_dealer_straggler_posts_vote_cert() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    // Node 5 is unreachable: pending weight 1 <= f=2, so the round goes pessimistic.
    let others: HashMap<_, _> = (1..5)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let mock_p2p = MockP2PChannel::new(others, dealer_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![]);
    let dealer = Arc::new(FairRwLock::new(setup.create_manager(0)));

    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();

    let published = mock_tob.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1);
    let CertificateV1::NonceGeneration { cert, .. } = &published[0] else {
        panic!("expected a nonce cert");
    };
    let mgr = dealer.read().unwrap();
    let (held_vote, _, _) = mgr
        .avid_held_echoes
        .get(&(batch_index, dealer_addr))
        .expect("the dealer voted on its own dispersal and held its echoes")
        .as_ref();
    assert_eq!(
        cert.message().messages_hash,
        hash_avid_vote(held_vote),
        "the Vote cert pins H(AvidVote)"
    );
    let state = mgr
        .current_avid_round_state
        .get(&(batch_index, dealer_addr))
        .unwrap();
    assert_ne!(
        cert.message().messages_hash,
        MessagesHash::from(state.common.hash().digest),
        "the Vote target is distinct from H(v)"
    );
    assert!(
        published[0].weight(setup.committee()).unwrap() >= 4,
        "Vote cert reaches the W-f quorum"
    );
    let others = mock_p2p.managers.lock().unwrap();
    let receiver = others.get(&setup.address(1)).unwrap();
    assert!(
        receiver
            .avid_held_echoes
            .contains_key(&(batch_index, dealer_addr)),
        "voters hold echoes for the pending recipient"
    );
}

struct BundleScenarioP2PChannel {
    managers: Arc<std::sync::Mutex<HashMap<Address, MpcManager>>>,
    current_sender: Address,
    fail_optimistic_to: HashSet<Address>,
    fail_dispersal_to: HashSet<Address>,
}

#[async_trait::async_trait]
impl P2PChannel for BundleScenarioP2PChannel {
    async fn send_messages(
        &self,
        recipient: &Address,
        request: &SendMessagesRequest,
    ) -> ChannelResult<SendMessagesResponse> {
        let is_optimistic = matches!(
            &request.messages,
            Messages::NonceGenerationAvid(AvidNonceMessage {
                kind: AvidNonceMessageKind::Optimistic(_),
                ..
            })
        );
        let is_dispersal = matches!(
            &request.messages,
            Messages::NonceGenerationAvid(AvidNonceMessage {
                kind: AvidNonceMessageKind::Dispersal { .. },
                ..
            })
        );
        if (is_optimistic && self.fail_optimistic_to.contains(recipient))
            || (is_dispersal && self.fail_dispersal_to.contains(recipient))
        {
            return Err(ChannelError::RequestFailed(
                "injected network failure".to_string(),
            ));
        }
        let mut managers = self.managers.lock().unwrap();
        let manager = managers.get_mut(recipient).ok_or_else(|| {
            ChannelError::RequestFailed(format!("Recipient {:?} not found", recipient))
        })?;
        let response = manager
            .handle_send_messages_request(self.current_sender, request)
            .map_err(|e| ChannelError::RequestFailed(format!("Handler failed: {}", e)))?;
        Ok(response)
    }

    async fn retrieve_messages(
        &self,
        _party: &Address,
        _request: &RetrieveMessagesRequest,
    ) -> ChannelResult<proto::RetrieveMessagesResponse> {
        unimplemented!("BundleScenarioP2PChannel does not implement retrieve_messages")
    }

    async fn complain(
        &self,
        _party: &Address,
        _request: &ComplainRequest,
        _response_limit: Option<usize>,
    ) -> ChannelResult<proto::ComplainResponse> {
        unimplemented!("BundleScenarioP2PChannel does not implement complain")
    }

    async fn get_public_mpc_output(
        &self,
        _party: &Address,
        _request: &GetPublicMpcOutputRequest,
        _response_limit: usize,
    ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
        unimplemented!("BundleScenarioP2PChannel does not implement get_public_mpc_output")
    }

    async fn get_partial_signatures(
        &self,
        _party: &Address,
        _request: &GetPartialSignaturesRequest,
    ) -> ChannelResult<GetPartialSignaturesResponse> {
        unimplemented!("BundleScenarioP2PChannel does not implement get_partial_signatures")
    }
}

#[tokio::test(start_paused = true)]
#[tracing_test::traced_test]
async fn test_run_as_avid_nonce_dealer_bundled_non_signer_completes_the_round() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let others: HashMap<_, _> = (1..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let channel = BundleScenarioP2PChannel {
        managers: Arc::new(std::sync::Mutex::new(others)),
        current_sender: dealer_addr,
        fail_optimistic_to: [setup.address(5)].into_iter().collect(),
        fail_dispersal_to: [setup.address(4)].into_iter().collect(),
    };
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![]);
    let dealer = Arc::new(FairRwLock::new(setup.create_manager(0)));

    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &channel,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .expect("the round completes because the bundled non-signer votes");

    let published = mock_tob.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1);
    assert!(
        published[0].weight(setup.committee()).unwrap() >= 5,
        "the Vote cert reaches the W-f quorum with the bundled non-signer's vote"
    );
    assert!(logs_contain(
        "processed round-1 message bundled with an AVID dispersal"
    ));
    assert!(logs_contain("AVID nonce Vote quorum reached"));

    let managers = channel.managers.lock().unwrap();
    let non_signer = managers.get(&setup.address(5)).unwrap();
    assert!(
        non_signer
            .avid_held_echoes
            .contains_key(&(batch_index, dealer_addr)),
        "the non-signer processed the attachment and voted"
    );
}

#[tokio::test(start_paused = true)]
async fn test_repeat_dealer_round_reuses_the_stored_cert_without_reconfirming() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let managers = std::sync::Arc::new(std::sync::Mutex::new(
        (1..6)
            .map(|i| (setup.address(i), setup.create_manager(i)))
            .collect::<HashMap<_, _>>(),
    ));
    let dealer = Arc::new(FairRwLock::new(setup.create_manager(0)));

    let run1 = BundleScenarioP2PChannel {
        managers: managers.clone(),
        current_sender: dealer_addr,
        fail_optimistic_to: [setup.address(5)].into_iter().collect(),
        fail_dispersal_to: [setup.address(4), setup.address(5)].into_iter().collect(),
    };
    let mut tob1 = MockOrderedBroadcastChannel::new(vec![]);
    let first = MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &run1,
        &mut tob1,
        &test_metrics(),
    )
    .await;
    assert!(
        matches!(first, Err(MpcError::NotEnoughApprovals { .. })),
        "run 1 reaches the pessimistic path but the vote falls short: {first:?}"
    );
    assert!(tob1.published.lock().unwrap().is_empty());
    assert!(
        dealer
            .read()
            .unwrap()
            .avid_held_echoes
            .contains_key(&(batch_index, dealer_addr)),
        "run 1 persisted the held echoes and the confirm certificate"
    );

    let run2 = BundleScenarioP2PChannel {
        managers: managers.clone(),
        current_sender: dealer_addr,
        fail_optimistic_to: (1..6).map(|i| setup.address(i)).collect(),
        fail_dispersal_to: HashSet::new(),
    };
    let mut tob2 = MockOrderedBroadcastChannel::new(vec![]);
    MpcManager::run_as_avid_nonce_dealer(&dealer, batch_index, &run2, &mut tob2, &test_metrics())
        .await
        .expect("the replay reproduces the dispersal from the stored cert, reconfirming nobody");
    let published = tob2.published.lock().unwrap().clone();
    assert_eq!(published.len(), 1);
    assert!(
        published[0].weight(setup.committee()).unwrap() >= 5,
        "the replay reuses the stored cert and publishes without attempting round 1 (had it not, \
         every round-1 send is configured to fail and the round would abandon)"
    );
}

#[tokio::test]
#[tracing_test::traced_test]
async fn test_run_as_avid_nonce_dealer_abandons_beyond_f() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    // Nodes 3, 4, 5 unreachable: pending weight 3 > f=1 — beyond AVID's dispersal bound.
    let others: HashMap<_, _> = (1..3)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let mock_p2p = MockP2PChannel::new(others, dealer_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![]);
    let dealer = Arc::new(FairRwLock::new(setup.create_manager(0)));

    let metrics = test_metrics();
    let result = MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &mock_p2p,
        &mut mock_tob,
        &metrics,
    )
    .await;

    let err = result.unwrap_err();
    assert!(
        matches!(err, MpcError::NotEnoughApprovals { needed: 5, got: 3 }),
        "W=6 f=1 t=4 gives a collector bar of 5 with 3 confirmed, got {err:?}"
    );
    assert!(logs_contain(
        "abandoned: confirmed weight 3 < required 5 (W=6, f=1, t+f=5, batch_index=0)"
    ));
    assert_eq!(
        metrics
            .mpc_dealer_cert_shortfall_total
            .with_label_values(&[crate::metrics::MPC_LABEL_NONCE_GENERATION])
            .get(),
        1
    );
    assert_eq!(
        mock_tob.published_count(),
        0,
        "a round with pending > f is abandoned without a cert"
    );
    let mgr = dealer.read().unwrap();
    assert!(
        mgr.avid_held_echoes.is_empty(),
        "no dispersal ran for the abandoned round"
    );
}

#[test]
fn test_prepare_avid_nonce_dealer_flow_reloads_builder() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let store = SharedMemoryStore::new();
    let mut dealer1 = setup.create_manager_with_store(0, Arc::new(store.clone()));
    let flow1 = dealer1
        .prepare_avid_nonce_dealer_flow(batch_index, &mut rng)
        .unwrap();

    let mut receiver = setup.create_manager(1);
    let (_, msg1) = flow1
        .recipient_messages
        .iter()
        .find(|(a, _)| *a == setup.address(1))
        .unwrap()
        .clone();
    receiver
        .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg1 })
        .unwrap();

    drop(dealer1);
    let mut dealer2 = setup.create_manager_with_store(0, Arc::new(store.clone()));
    let flow2 = dealer2
        .prepare_avid_nonce_dealer_flow(batch_index, &mut rng)
        .unwrap();
    assert_eq!(
        bcs::to_bytes(&flow1.recipient_messages).unwrap(),
        bcs::to_bytes(&flow2.recipient_messages).unwrap(),
        "the reloaded builder re-derives byte-identical messages"
    );
    let (_, msg2) = flow2
        .recipient_messages
        .iter()
        .find(|(a, _)| *a == setup.address(1))
        .unwrap()
        .clone();
    receiver
        .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg2 })
        .expect("the equivocation guard accepts an identical re-deal");

    let mut dealer3 = setup.create_manager(0);
    let flow3 = dealer3
        .prepare_avid_nonce_dealer_flow(batch_index, &mut rng)
        .unwrap();
    assert_ne!(
        bcs::to_bytes(&flow1.recipient_messages).unwrap(),
        bcs::to_bytes(&flow3.recipient_messages).unwrap()
    );
    let (_, msg3) = flow3
        .recipient_messages
        .iter()
        .find(|(a, _)| *a == setup.address(1))
        .unwrap()
        .clone();
    let result =
        receiver.handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg3 });
    assert!(
        matches!(result, Err(MpcError::InvalidMessage { .. })),
        "a re-minted round must be rejected: {result:?}"
    );
}

#[test]
fn test_handle_send_rejects_retrieval_message() {
    let setup = TestSetup::new(6);
    let mut receiver = setup.create_manager(1);
    let request = SendMessagesRequest {
        messages: Messages::AvidNonceRetrieval(AvidNonceRetrievalMessage {
            common: None,
            echo: None,
            avid_vote: None,
        }),
    };
    let result = receiver.handle_send_messages_request(setup.address(0), &request);
    assert!(
        matches!(result, Err(MpcError::InvalidMessage { .. })),
        "response-only message must be rejected: {result:?}"
    );
}

#[test]
fn test_avid_nonce_retrieval() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    // A voter that processed both phases serves the full bundle to a pending recipient.
    let mut voter = setup.create_manager(1);
    voter
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[1].1.clone(),
            },
        )
        .unwrap();
    voter
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: dispersals[1].1.clone(),
            },
        )
        .unwrap();
    let request = RetrieveMessagesRequest {
        dealer: fx.dealer_addr,
        protocol_type: ProtocolTypeIndicator::NonceGeneration,
        epoch: voter.mpc_config.epoch,
        batch_index: Some(batch_index),
    };
    let response = voter
        .handle_retrieve_messages_request(setup.address(5), &request)
        .unwrap();
    let Messages::AvidNonceRetrieval(bundle) = response.messages else {
        panic!("expected an AVID retrieval bundle");
    };
    assert!(bundle.common.is_some());
    assert!(bundle.avid_vote.is_some());
    assert!(
        bundle.echo.is_some(),
        "a pending recipient gets its addressed echo"
    );

    // A non-pending requester gets no echo.
    let response = voter
        .handle_retrieve_messages_request(setup.address(2), &request)
        .unwrap();
    let Messages::AvidNonceRetrieval(bundle) = response.messages else {
        panic!("expected an AVID retrieval bundle");
    };
    assert!(bundle.common.is_some() && bundle.avid_vote.is_some());
    assert!(bundle.echo.is_none());

    // A node that only ran the optimistic phase serves `common` alone.
    let mut optimistic_only = setup.create_manager(2);
    optimistic_only
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[2].1.clone(),
            },
        )
        .unwrap();
    let response = optimistic_only
        .handle_retrieve_messages_request(setup.address(5), &request)
        .unwrap();
    let Messages::AvidNonceRetrieval(bundle) = response.messages else {
        panic!("expected an AVID retrieval bundle");
    };
    assert!(bundle.common.is_some());
    assert!(bundle.avid_vote.is_none() && bundle.echo.is_none());

    // A node with no state for the round answers NotFound.
    let fresh = setup.create_manager(3);
    let result = fresh.handle_retrieve_messages_request(setup.address(5), &request);
    assert!(matches!(result, Err(MpcError::NotFound(_))));
}

/// Deals `dealer_index`'s optimistic AVID messages to every other member,
/// returning the confirm signatures (the dealer's own first, then members in
/// index order) with the target they sign.
fn avid_confirm_signatures(
    setup: &TestSetup,
    managers: &mut HashMap<Address, MpcManager>,
    dealer_index: usize,
    batch_index: u32,
    rng: &mut impl fastcrypto::traits::AllowedRng,
) -> (Vec<MemberSignature>, AvssVoteMessagesHash) {
    let dealer_addr = setup.address(dealer_index);
    let mut dealer = managers.remove(&dealer_addr).expect("dealer manager");
    let flow = dealer
        .prepare_avid_nonce_dealer_flow(batch_index, rng)
        .unwrap();
    let epoch = dealer.mpc_config.epoch;
    let mut sigs = vec![flow.my_signature.clone()];
    for i in 0..setup.committee().members().len() {
        if i == dealer_index {
            continue;
        }
        let addr = setup.address(i);
        let (_, msg) = flow
            .recipient_messages
            .iter()
            .find(|(a, _)| *a == addr)
            .unwrap()
            .clone();
        let response = managers
            .get_mut(&addr)
            .expect("recipient manager")
            .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg })
            .unwrap();
        sigs.push(MemberSignature::new(epoch, addr, response.signature));
    }
    managers.insert(dealer_addr, dealer);
    (sigs, flow.confirm_target)
}

#[tokio::test]
async fn test_avid_sizing_excludes_a_thin_confirm_cert_from_the_decided_set() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let second_dealer_addr = setup.address(2);
    let mut managers: HashMap<Address, MpcManager> = (0..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let (sigs, confirm_target) =
        avid_confirm_signatures(&setup, &mut managers, 0, batch_index, &mut rng);
    let (second_sigs, second_target) =
        avid_confirm_signatures(&setup, &mut managers, 2, batch_index, &mut rng);

    let make_cert = |target: &AvssVoteMessagesHash, sigs: &[MemberSignature], take: usize| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, target.clone());
        for sig in sigs.iter().take(take) {
            agg.add_signature(sig.clone()).unwrap();
        }
        let signed = agg.finish().unwrap();
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&signed, batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        }
    };
    let thin_cert = make_cert(&confirm_target, &sigs, 3); // weight 6 + 1 + 6 = 13 < 16
    let second_full_cert = make_cert(&second_target, &second_sigs, 6);

    let party = Arc::new(FairRwLock::new(managers.remove(&setup.address(1)).unwrap()));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![thin_cert, second_full_cert]);
    let metrics = test_metrics();
    let admitted_0 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let admission = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &mock_p2p,
        &admitted_0,
        None,
        &metrics,
    )
    .await
    .unwrap();

    assert_eq!(
        admission.certified,
        HashSet::from([second_dealer_addr]),
        "a thin confirm cert is never admitted, so its dealer is not in the decided set"
    );
    assert!(
        admission.local_skips.is_empty(),
        "a deterministic weight-gate rejection is not a node-local skip"
    );
    assert!(
        metrics
            .mpc_avid_rounds_total
            .with_label_values(&["confirm"])
            .get()
            >= 1,
        "a confirm-kind consumption must be counted"
    );
}

#[tokio::test]
async fn test_avid_sizing_excludes_a_zero_weight_dealer_before_the_party_phase() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let mut managers: HashMap<Address, MpcManager> = (0..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let (sigs, confirm_target) =
        avid_confirm_signatures(&setup, &mut managers, 0, batch_index, &mut rng);
    let (second_sigs, second_target) =
        avid_confirm_signatures(&setup, &mut managers, 2, batch_index, &mut rng);
    let make_cert = |target: &AvssVoteMessagesHash, sigs: &[MemberSignature]| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, target.clone());
        for sig in sigs.iter().take(6) {
            agg.add_signature(sig.clone()).unwrap();
        }
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        }
    };

    let unresolvable_target = AvssVoteMessagesHash {
        dealer_address: setup.address(4),
        messages_hash: MessagesHash::from([9u8; 32]),
        batch_index,
    };
    let unresolvable_sigs: Vec<MemberSignature> = (0..6)
        .map(|i| {
            setup.signing_keys[i].sign(
                TEST_HASHI_ID,
                setup.epoch(),
                setup.address(i),
                &unresolvable_target,
            )
        })
        .collect();

    let mut party_manager = managers.remove(&setup.address(1)).unwrap();
    let zero_weighted = party_manager
        .mpc_config
        .nodes
        .iter()
        .map(|n| Node {
            id: n.id,
            pk: n.pk.clone(),
            weight: if n.id == 4 { 0 } else { n.weight },
        })
        .collect::<Vec<_>>();
    party_manager.mpc_config.nodes = Nodes::new(zero_weighted).unwrap();
    assert_eq!(party_manager.mpc_config.nodes.weight_of(4).unwrap(), 0);

    let party = Arc::new(FairRwLock::new(party_manager));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));

    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![
        make_cert(&unresolvable_target, &unresolvable_sigs),
        make_cert(&confirm_target, &sigs),
        make_cert(&second_target, &second_sigs),
    ]);
    let admitted_1 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let admission = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &mock_p2p,
        &admitted_1,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(
        admission.certified,
        HashSet::from([setup.address(0), setup.address(2)])
    );
    assert!(admission.local_skips.is_empty());
}

fn skip_reasons(skips: &[LocalSkip]) -> Vec<LocalSkipReason> {
    skips.iter().map(|skip| skip.reason).collect()
}

#[tokio::test]
async fn test_nonce_party_phase_does_not_count_a_loop_skip_as_unmaterialised() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let mut managers: HashMap<Address, MpcManager> = (0..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let (sigs, confirm_target) =
        avid_confirm_signatures(&setup, &mut managers, 0, batch_index, &mut rng);
    let (second_sigs, second_target) =
        avid_confirm_signatures(&setup, &mut managers, 2, batch_index, &mut rng);
    let make_cert = |target: &AvssVoteMessagesHash, sigs: &[MemberSignature]| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, target.clone());
        for sig in sigs.iter().take(6) {
            agg.add_signature(sig.clone()).unwrap();
        }
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        }
    };

    let unresolvable_target = AvssVoteMessagesHash {
        dealer_address: setup.address(4),
        messages_hash: MessagesHash::from([9u8; 32]),
        batch_index,
    };
    let unresolvable_sigs: Vec<MemberSignature> = (0..6)
        .map(|i| {
            setup.signing_keys[i].sign(
                TEST_HASHI_ID,
                setup.epoch(),
                setup.address(i),
                &unresolvable_target,
            )
        })
        .collect();

    let party = Arc::new(FairRwLock::new(managers.remove(&setup.address(1)).unwrap()));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));

    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![
        make_cert(&unresolvable_target, &unresolvable_sigs),
        make_cert(&confirm_target, &sigs),
        make_cert(&second_target, &second_sigs),
    ]);
    let admitted_100 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let outcome = MpcManager::run_avid_nonce_party_phase(
        &party,
        batch_index,
        &mock_p2p,
        &admitted_100,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(outcome.outputs.len(), 2);
    assert_eq!(
        skip_reasons(&outcome.local_skips),
        [LocalSkipReason::NoUsableRoundState]
    );
}

fn two_full_certs_fixture(
    setup: &TestSetup,
    batch_index: u32,
    party_idx: usize,
    rng: &mut impl fastcrypto::traits::AllowedRng,
) -> (MpcManager, HashMap<Address, MpcManager>, Vec<CertificateV1>) {
    let mut managers: HashMap<Address, MpcManager> = (0..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let (sigs, target) = avid_confirm_signatures(setup, &mut managers, 0, batch_index, rng);
    let (second_sigs, second_target) =
        avid_confirm_signatures(setup, &mut managers, 2, batch_index, rng);
    let make_cert = |target: &AvssVoteMessagesHash, sigs: &[MemberSignature]| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, target.clone());
        for sig in sigs {
            agg.add_signature(sig.clone()).unwrap();
        }
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        }
    };
    let certs = vec![
        make_cert(&target, &sigs),
        make_cert(&second_target, &second_sigs),
    ];
    let party = managers.remove(&setup.address(party_idx)).unwrap();
    (party, managers, certs)
}

#[tokio::test]
async fn test_avid_party_does_not_pull_for_a_confirm_cert_without_round_state() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let (party, managers, mut certs) = two_full_certs_fixture(&setup, batch_index, 1, &mut rng);
    let unresolvable_target = AvssVoteMessagesHash {
        dealer_address: setup.address(4),
        messages_hash: MessagesHash::from([9u8; 32]),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, unresolvable_target.clone());
    for i in 0..6 {
        agg.add_signature(setup.signing_keys[i].sign(
            TEST_HASHI_ID,
            setup.epoch(),
            setup.address(i),
            &unresolvable_target,
        ))
        .unwrap();
    }
    certs.insert(
        0,
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        },
    );

    let party = Arc::new(FairRwLock::new(party));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));
    let mut mock_tob = MockOrderedBroadcastChannel::new(certs);
    let admitted_101 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let outcome = MpcManager::run_avid_nonce_party_phase(
        &party,
        batch_index,
        &mock_p2p,
        &admitted_101,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(outcome.outputs.len(), 2);
    assert_eq!(
        skip_reasons(&outcome.local_skips),
        [LocalSkipReason::NoUsableRoundState]
    );
    assert_eq!(mock_p2p.retrieve_calls(), 0);
}

#[tokio::test]
async fn test_avid_party_accepts_an_output_it_validated_against_the_cert_without_pulling() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let dealer_addr = setup.address(4);
    let party_addr = setup.address(5);
    let (party, mut managers, full_certs) =
        two_full_certs_fixture(&setup, batch_index, 5, &mut rng);

    let dealer = Arc::new(FairRwLock::new(managers.remove(&dealer_addr).unwrap()));
    let dealer_p2p = MockP2PChannel::new(managers, dealer_addr);
    let mut dealer_tob = MockOrderedBroadcastChannel::new(vec![]);
    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &dealer_p2p,
        &mut dealer_tob,
        &test_metrics(),
    )
    .await
    .unwrap();
    let mut certs: Vec<CertificateV1> = dealer_tob
        .certified_dealers()
        .await
        .into_iter()
        .map(|(_, cert)| cert)
        .collect();
    assert_eq!(
        certs.len(),
        1,
        "the pessimistic round published its vote cert"
    );
    certs.extend(full_certs);

    let mut voters = std::mem::take(&mut *dealer_p2p.managers.lock().unwrap());
    let Ok(dealer) = Arc::try_unwrap(dealer) else {
        panic!("dealer Arc still shared");
    };
    voters.insert(dealer_addr, dealer.into_inner().unwrap());
    let party = Arc::new(FairRwLock::new(party));
    let expected = HashSet::from([setup.address(0), setup.address(2), dealer_addr]);

    let party_p2p = MockP2PChannel::new(voters, party_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(certs.clone());
    let admitted_2 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let admission = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &party_p2p,
        &admitted_2,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();
    assert_eq!(admission.certified, expected);
    assert!(admission.local_skips.is_empty());
    assert!(
        party_p2p.retrieve_calls() > 0,
        "the laggard pulled on its first attempt"
    );

    let no_peers = MockP2PChannel::new(HashMap::new(), party_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(certs);
    let admitted_3 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let admission = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &no_peers,
        &admitted_3,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();
    assert_eq!(admission.certified, expected);
    assert!(admission.local_skips.is_empty());
    assert_eq!(no_peers.retrieve_calls(), 0);
}

struct CutOffConfirmerFixture {
    party: MpcManager,
    peers: HashMap<Address, MpcManager>,
    certs: Vec<CertificateV1>,
    dealer_addr: Address,
    certified_message: batch_avss_avid::AvssMessage,
    other_message: batch_avss_avid::AvssMessage,
}

fn cut_off_confirmer_fixture(setup: &TestSetup, batch_index: u32) -> CutOffConfirmerFixture {
    let mut rng = rand::thread_rng();
    let dealer_idx = 4usize;
    let dealer_addr = setup.address(dealer_idx);
    let (party, _, full_certs) = two_full_certs_fixture(setup, batch_index, 5, &mut rng);

    let mut fx = avid_pessimistic_fixture(setup, dealer_idx, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let mut vote_sigs = Vec::new();
    for j in [0usize, 1, 2, 3] {
        let voter = &mut fx.confirmers[j];
        let response = voter
            .handle_send_messages_request(
                dealer_addr,
                &SendMessagesRequest {
                    messages: dispersals[j].1.clone(),
                },
            )
            .unwrap();
        vote_sigs.push(MemberSignature::new(
            voter.mpc_config.epoch,
            voter.address,
            response.signature,
        ));
    }
    let avid_vote = fx.confirmers[0]
        .avid_held_echoes
        .get(&(batch_index, dealer_addr))
        .unwrap()
        .0
        .clone();
    let vote_target = AvidVoteMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: hash_avid_vote(&avid_vote),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote_target.clone());
    for s in vote_sigs {
        agg.add_signature(s).unwrap();
    }
    let signed = agg.finish().unwrap();
    let vote_cert = CertificateV1::NonceGeneration {
        batch_index,
        cert: UnclassifiedNonceCert::from_signature_parts(
            dealer_addr,
            vote_target.messages_hash,
            batch_index,
            signed.committee_signature(),
        )
        .as_dealer_messages_hash()
        .unwrap(),
        timestamp_ms: 0,
    };
    let mut certs = vec![vote_cert];
    certs.extend(full_certs);

    let other_builder = setup
        .create_manager(dealer_idx)
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let other_messages = fx
        .dealer
        .avid_nonce_optimistic_messages(&other_builder, batch_index);
    let certified_message = extract_optimistic(&fx.optimistic[5].1).clone();
    let other_message = extract_optimistic(&other_messages[5].1).clone();

    let peers: HashMap<Address, MpcManager> = fx
        .confirmers
        .into_iter()
        .enumerate()
        .filter(|(i, _)| *i == 1 || *i == 3)
        .map(|(_, m)| (m.address, m))
        .collect();
    CutOffConfirmerFixture {
        party,
        peers,
        certs,
        dealer_addr,
        certified_message,
        other_message,
    }
}

#[tokio::test]
async fn test_avid_party_accepts_a_cut_off_confirmers_cached_output_against_the_pulled_vote() {
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let mut fx = cut_off_confirmer_fixture(&setup, batch_index);
    fx.party
        .try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &fx.certified_message)
        .unwrap();

    let party = Arc::new(FairRwLock::new(fx.party));
    let party_p2p = MockP2PChannel::new(fx.peers, setup.address(5));
    let mut mock_tob = MockOrderedBroadcastChannel::new(fx.certs);
    let admitted_4 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let admission = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &party_p2p,
        &admitted_4,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(
        admission.certified,
        HashSet::from([setup.address(0), setup.address(2), fx.dealer_addr])
    );
    assert!(admission.local_skips.is_empty());
    assert!(party_p2p.retrieve_calls() > 0);
}

#[tokio::test]
async fn test_avid_party_rejects_a_cached_output_derived_from_a_different_common() {
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let mut fx = cut_off_confirmer_fixture(&setup, batch_index);
    fx.party
        .try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &fx.other_message)
        .unwrap();

    let party = Arc::new(FairRwLock::new(fx.party));
    let party_p2p = MockP2PChannel::new(fx.peers, setup.address(5));
    let mut mock_tob = MockOrderedBroadcastChannel::new(fx.certs);
    let admitted_5 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let admission = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &party_p2p,
        &admitted_5,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(
        admission.certified,
        HashSet::from([setup.address(0), setup.address(2)])
    );
    assert_eq!(
        skip_reasons(&admission.local_skips),
        [LocalSkipReason::NoOutput]
    );
    assert!(party_p2p.retrieve_calls() > 0);
}

#[tokio::test]
async fn test_avid_party_gives_way_to_a_waiting_refill_only_between_dealers() {
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    for gives_way_after_all_dealers in [false, true] {
        let fx = cut_off_confirmer_fixture(&setup, batch_index);
        let party = Arc::new(FairRwLock::new(fx.party));
        let party_p2p = MockP2PChannel::new(fx.peers, setup.address(5));
        let mut mock_tob = MockOrderedBroadcastChannel::new(fx.certs);
        let admitted = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
        assert!(admitted.dealers.len() > 1);
        let waits_from_call = match gives_way_after_all_dealers {
            false => 1,
            true => admitted.dealers.len(),
        };
        let calls = AtomicUsize::new(0);
        let gives_way = || calls.fetch_add(1, Ordering::Relaxed) >= waits_from_call;
        let result = MpcManager::run_as_avid_nonce_party(
            &party,
            batch_index,
            &party_p2p,
            &admitted,
            Some(NoncePartyWatch {
                chain: None,
                caller: NoncePartyCaller::SkippedBatchRetry {
                    gives_way_between_dealers: &gives_way,
                },
            }),
            &test_metrics(),
        )
        .await;
        match gives_way_after_all_dealers {
            false => assert!(matches!(
                result,
                Err(MpcError::ProtocolFailed(reason)) if reason.contains("gave way")
            )),
            true => assert!(result.is_ok()),
        }
    }
}

#[tokio::test]
async fn test_avid_party_does_not_pull_for_a_confirm_cert_over_a_different_common() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let dealer_addr = setup.address(4);
    let (mut party, managers, mut certs) = two_full_certs_fixture(&setup, batch_index, 1, &mut rng);
    let dealer = setup.create_manager(4);
    let builder = dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let messages = dealer.avid_nonce_optimistic_messages(&builder, batch_index);
    party
        .try_sign_avid_nonce_optimistic(
            dealer_addr,
            batch_index,
            extract_optimistic(&messages[1].1),
        )
        .unwrap();

    let other_target = AvssVoteMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: MessagesHash::from([9u8; 32]),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, other_target.clone());
    for i in 0..6 {
        agg.add_signature(setup.signing_keys[i].sign(
            TEST_HASHI_ID,
            setup.epoch(),
            setup.address(i),
            &other_target,
        ))
        .unwrap();
    }
    certs.insert(
        0,
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        },
    );

    let party = Arc::new(FairRwLock::new(party));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));
    let mut mock_tob = MockOrderedBroadcastChannel::new(certs);
    let admitted_102 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let outcome = MpcManager::run_avid_nonce_party_phase(
        &party,
        batch_index,
        &mock_p2p,
        &admitted_102,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(outcome.outputs.len(), 2);
    assert_eq!(
        skip_reasons(&outcome.local_skips),
        [LocalSkipReason::NoUsableRoundState]
    );
    assert_eq!(mock_p2p.retrieve_calls(), 0);
}

#[test]
fn test_consume_certified_nonce_outputs_drops_avid_entries_the_loop_did_not_stamp() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let (mut party, _, _) = two_full_certs_fixture(&setup, batch_index, 1, &mut rng);
    let stamped = setup.address(0);
    let overwritten = setup.address(2);
    party
        .dealer_avid_nonce_outputs
        .get_mut(&(batch_index, stamped))
        .unwrap()
        .cert_digest = Some(MessagesHash::from([1u8; 32]));

    let (_, dealers, outputs) = consume_certified_nonce_outputs(
        &mut party.dealer_avid_nonce_outputs,
        batch_index,
        &HashSet::from([stamped, overwritten]),
        |tagged| tagged.cert_digest.is_some(),
        |tagged| tagged.output.clone(),
    );

    assert_eq!(dealers, vec![stamped]);
    assert_eq!(outputs.len(), 1);
    assert!(
        !party
            .dealer_avid_nonce_outputs
            .contains_key(&(batch_index, overwritten))
    );
}

#[test]
fn test_optimistic_resend_keeps_the_validation_stamp_and_a_held_output_refuses_another_common() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let mut receiver = setup.create_manager(1);
    let message = extract_optimistic(&fx.optimistic[1].1).clone();
    receiver
        .try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &message)
        .unwrap();
    let stamp = MessagesHash::from([1u8; 32]);
    receiver
        .dealer_avid_nonce_outputs
        .get_mut(&(batch_index, fx.dealer_addr))
        .unwrap()
        .cert_digest = Some(stamp);

    receiver
        .try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &message)
        .unwrap();
    assert_eq!(
        receiver.dealer_avid_nonce_outputs[&(batch_index, fx.dealer_addr)].cert_digest,
        Some(stamp)
    );

    let other_builder = setup
        .create_manager(0)
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let other_messages = fx
        .dealer
        .avid_nonce_optimistic_messages(&other_builder, batch_index);
    let other_message = extract_optimistic(&other_messages[1].1);
    assert!(matches!(
        receiver.try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, other_message),
        Err(MpcError::InvalidMessage { .. })
    ));
    assert_eq!(
        receiver.dealer_avid_nonce_outputs[&(batch_index, fx.dealer_addr)].cert_digest,
        Some(stamp)
    );

    receiver
        .dealer_avid_nonce_outputs
        .get_mut(&(batch_index, fx.dealer_addr))
        .unwrap()
        .cert_digest = None;
    assert!(matches!(
        receiver.try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, other_message),
        Err(MpcError::InvalidMessage { .. })
    ));
    let held = &receiver.dealer_avid_nonce_outputs[&(batch_index, fx.dealer_addr)];
    assert_eq!(held.cert_digest, None);
    assert_eq!(
        held.common_hash,
        MessagesHash::from(message.common.hash().digest)
    );
}

#[test]
fn test_handle_avid_nonce_message_rejects_a_zero_weight_sender() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let message = AvidNonceMessage {
        batch_index,
        kind: AvidNonceMessageKind::Optimistic(extract_optimistic(&fx.optimistic[1].1).clone()),
    };

    let mut receiver = setup.create_manager(1);
    assert!(
        receiver
            .handle_avid_nonce_message(fx.dealer_addr, &message)
            .is_ok()
    );

    let mut receiver = setup.create_manager(1);
    let zero_weighted = receiver
        .mpc_config
        .nodes
        .iter()
        .map(|n| Node {
            id: n.id,
            pk: n.pk.clone(),
            weight: if n.id == 0 { 0 } else { n.weight },
        })
        .collect::<Vec<_>>();
    receiver.mpc_config.nodes = Nodes::new(zero_weighted).unwrap();

    let Err(MpcError::InvalidMessage { sender, reason }) =
        receiver.handle_avid_nonce_message(fx.dealer_addr, &message)
    else {
        panic!("a zero-weight sender must be rejected");
    };
    assert_eq!(sender, fx.dealer_addr);
    assert!(reason.contains("zero reduced weight"), "{reason}");
}

#[tokio::test]
async fn send_messages_refuses_an_avid_batch_above_the_ceiling_before_storing_it() {
    use proto::mpc_service_server::MpcService;
    let setup = TestSetup::new(6);
    let receiver = setup.create_manager(1);
    let epoch = receiver.mpc_config.epoch;
    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(receiver);
    let service = crate::grpc::HttpService::new(hashi.clone());
    let request = |batch_index: u32| {
        let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
        let messages = fx.optimistic[1].1.clone();
        let mut request = tonic::Request::new(SendMessagesRequest { messages }.to_proto(epoch));
        request.extensions_mut().insert(fx.dealer_addr);
        request
    };
    let dealer = setup.address(0);

    service.send_messages(request(4)).await.unwrap();
    let refused = service.send_messages(request(5)).await.unwrap_err();

    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert!(
        refused.message().contains("ceiling 4"),
        "{}",
        refused.message()
    );
    let mpc_manager = hashi.mpc_manager().unwrap();
    let mgr = mpc_manager.read().unwrap();
    assert!(mgr.get_avid_round_state(4, &dealer).unwrap().is_some());
    assert!(!mgr.current_avid_round_state.contains_key(&(5, dealer)));
    assert!(mgr.read_avid_round_state(5, &dealer).unwrap().is_none());
}

#[test]
fn a_dealer_over_the_avid_cap_loses_its_lowest_unprotected_index() {
    let setup = TestSetup::new(6);
    let mut rng = rand::thread_rng();
    let dealer = setup.create_manager(0);
    let dealer_addr = setup.address(0);
    let mut receiver = setup.create_manager(1);
    let mut deal = |receiver: &mut MpcManager, batch_index: u32| {
        let builder = dealer
            .create_avid_nonce_dealer_builder(batch_index, &mut rng)
            .unwrap();
        let optimistic = dealer.avid_nonce_optimistic_messages(&builder, batch_index);
        let avss = extract_optimistic(&optimistic[1].1).clone();
        receiver
            .try_sign_avid_nonce_optimistic(dealer_addr, batch_index, &avss)
            .unwrap();
    };
    for batch_index in 0..4 {
        deal(&mut receiver, batch_index);
    }
    receiver.begin_avid_party_phase(1);
    receiver
        .dealer_avid_nonce_outputs
        .get_mut(&(2, dealer_addr))
        .unwrap()
        .cert_digest = Some(MessagesHash::from([7; 32]));
    for batch_index in 4..8 {
        deal(&mut receiver, batch_index);
    }
    let mut round_states: Vec<u32> = receiver
        .current_avid_round_state
        .keys()
        .filter(|(_, entry_dealer)| *entry_dealer == dealer_addr)
        .map(|(batch_index, _)| *batch_index)
        .collect();
    round_states.sort_unstable();
    assert_eq!(round_states, [1, 2, 4, 5, 6, 7]);
    let outputs: Vec<u32> = receiver
        .dealer_avid_nonce_outputs
        .keys()
        .filter(|(_, entry_dealer)| *entry_dealer == dealer_addr)
        .map(|(batch_index, _)| *batch_index)
        .collect();
    assert_eq!(outputs, [1, 2, 4, 5, 6, 7]);
    assert!(
        receiver
            .read_avid_round_state(3, &dealer_addr)
            .unwrap()
            .is_some()
    );
}

#[test]
fn an_evicted_avid_round_is_read_once_and_cached_under_the_cap() {
    let setup = TestSetup::new(6);
    let store = Arc::new(InMemoryPublicMessagesStore::new());
    let mut voter = setup.create_manager_with_store(1, store.clone());
    let dealt: Vec<_> = (0..5)
        .map(|batch_index| {
            let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
            voter
                .handle_send_messages_request(
                    fx.dealer_addr,
                    &SendMessagesRequest {
                        messages: fx.optimistic[1].1.clone(),
                    },
                )
                .unwrap();
            fx
        })
        .collect();
    let dealer_addr = dealt[0].dealer_addr;
    let rounds_in_memory = |manager: &MpcManager| {
        let mut rounds: Vec<u32> = manager
            .current_avid_round_state
            .keys()
            .filter(|(_, dealer)| *dealer == dealer_addr)
            .map(|(batch_index, _)| *batch_index)
            .collect();
        rounds.sort_unstable();
        rounds
    };
    assert_eq!(rounds_in_memory(&voter), [1, 2, 3, 4]);

    let dispersals = dealt[0]
        .dealer
        .create_avid_nonce_dispersal_messages(&dealt[0].builder, dealt[0].confirm_cert.clone(), 0)
        .unwrap();
    let reads_before = store.avid_round_state_reads.load(Ordering::Relaxed);
    voter
        .handle_send_messages_request(
            dealer_addr,
            &SendMessagesRequest {
                messages: dispersals[1].1.clone(),
            },
        )
        .unwrap();
    assert_eq!(
        store.avid_round_state_reads.load(Ordering::Relaxed) - reads_before,
        1,
        "a dispersal for a round out of memory must read its stored state once"
    );
    assert_eq!(rounds_in_memory(&voter), [0, 2, 3, 4]);

    assert!(
        voter
            .get_and_cache_avid_round_state(1, &dealer_addr)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        rounds_in_memory(&voter),
        [1, 2, 3, 4],
        "a round read back from the store must stay under the per-dealer cap"
    );
}

#[tokio::test]
async fn test_handle_avid_optimistic_rejects_a_common_that_differs_from_the_decoded_output() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let dealer_addr = setup.address(4);
    let party_addr = setup.address(5);
    let (party, mut managers, full_certs) =
        two_full_certs_fixture(&setup, batch_index, 5, &mut rng);

    let dealer = Arc::new(FairRwLock::new(managers.remove(&dealer_addr).unwrap()));
    let dealer_p2p = MockP2PChannel::new(managers, dealer_addr);
    let mut dealer_tob = MockOrderedBroadcastChannel::new(vec![]);
    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &dealer_p2p,
        &mut dealer_tob,
        &test_metrics(),
    )
    .await
    .unwrap();
    let mut certs: Vec<CertificateV1> = dealer_tob
        .certified_dealers()
        .await
        .into_iter()
        .map(|(_, cert)| cert)
        .collect();
    certs.extend(full_certs);
    let mut voters = std::mem::take(&mut *dealer_p2p.managers.lock().unwrap());
    let Ok(dealer) = Arc::try_unwrap(dealer) else {
        panic!("dealer Arc still shared");
    };
    voters.insert(dealer_addr, dealer.into_inner().unwrap());
    let party = Arc::new(FairRwLock::new(party));
    let party_p2p = MockP2PChannel::new(voters, party_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(certs);
    let admitted_6 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &party_p2p,
        &admitted_6,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();

    let other_dealer = setup.create_manager(4);
    let other_builder = other_dealer
        .create_avid_nonce_dealer_builder(batch_index, &mut rng)
        .unwrap();
    let late_optimistic = other_dealer.avid_nonce_optimistic_messages(&other_builder, batch_index)
        [5]
    .1
    .clone();
    let mut party = party.write().unwrap();
    let decoded_common = party.dealer_avid_nonce_outputs[&(batch_index, dealer_addr)].common_hash;
    let result = party.handle_send_messages_request(
        dealer_addr,
        &SendMessagesRequest {
            messages: late_optimistic,
        },
    );
    assert!(matches!(
        &result,
        Err(MpcError::InvalidMessage { reason, .. })
            if reason.contains("already holds an output over a different common")
    ));
    assert_eq!(
        party.dealer_avid_nonce_outputs[&(batch_index, dealer_addr)].common_hash,
        decoded_common
    );
}

#[tokio::test]
async fn test_run_as_avid_nonce_party_local_skips_a_confirm_cert_with_no_round_state() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let mut managers: HashMap<Address, MpcManager> = (0..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let (sigs, confirm_target) =
        avid_confirm_signatures(&setup, &mut managers, 0, batch_index, &mut rng);
    let (second_sigs, second_target) =
        avid_confirm_signatures(&setup, &mut managers, 2, batch_index, &mut rng);
    let make_cert = |target: &AvssVoteMessagesHash, sigs: &[MemberSignature]| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, target.clone());
        for sig in sigs.iter().take(6) {
            agg.add_signature(sig.clone()).unwrap();
        }
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        }
    };

    let unresolvable_target = AvssVoteMessagesHash {
        dealer_address: setup.address(4),
        messages_hash: MessagesHash::from([9u8; 32]),
        batch_index,
    };
    let unresolvable_sigs: Vec<MemberSignature> = (0..6)
        .map(|i| {
            setup.signing_keys[i].sign(
                TEST_HASHI_ID,
                setup.epoch(),
                setup.address(i),
                &unresolvable_target,
            )
        })
        .collect();

    let party = Arc::new(FairRwLock::new(managers.remove(&setup.address(1)).unwrap()));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));

    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![
        make_cert(&unresolvable_target, &unresolvable_sigs),
        make_cert(&confirm_target, &sigs),
        make_cert(&second_target, &second_sigs),
    ]);
    let admitted_7 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let admission = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &mock_p2p,
        &admitted_7,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(
        admission.certified,
        HashSet::from([setup.address(0), setup.address(2)]),
        "the two resolvable dealers still reach the floor"
    );
    assert_eq!(
        skip_reasons(&admission.local_skips),
        [LocalSkipReason::NoUsableRoundState],
        "a cert this node holds no round state for is a node-local skip, not a \
         deterministic one"
    );
}

#[test]
fn test_avid_below_floor_attribution_distinguishes_cause() {
    let batch_index = 0u32;
    let metrics = test_metrics();

    let exhausted = AdmittedNonceDealers {
        weight: 1,
        required_weight: 10,
        cutoff_ms: Some(1_000),
        window_closed: false,
        dealers: Vec::new(),
    };
    assert!(!exhausted.floor_reached());
    assert!(matches!(
        exhausted.below_floor_error(batch_index, &metrics),
        MpcError::NotEnoughParticipants { .. }
    ));
    assert_eq!(
        metrics
            .mpc_nonce_decided_set_exhausted_below_floor_total
            .get(),
        1
    );
    assert_eq!(
        metrics
            .mpc_nonce_decided_set_window_closed_below_floor_total
            .get(),
        0
    );

    let closed = AdmittedNonceDealers {
        weight: 1,
        required_weight: 10,
        cutoff_ms: Some(1_000),
        window_closed: true,
        dealers: Vec::new(),
    };
    assert!(matches!(
        closed.below_floor_error(batch_index, &metrics),
        MpcError::NotEnoughParticipants { .. }
    ));
    assert_eq!(
        metrics
            .mpc_nonce_decided_set_exhausted_below_floor_total
            .get(),
        1
    );
    assert_eq!(
        metrics
            .mpc_nonce_decided_set_window_closed_below_floor_total
            .get(),
        1
    );

    let met = AdmittedNonceDealers {
        weight: 10,
        required_weight: 10,
        cutoff_ms: None,
        window_closed: false,
        dealers: Vec::new(),
    };
    assert!(met.floor_reached());
}

#[tokio::test]
async fn test_run_as_avid_nonce_party_rederives_after_restart() {
    let mut rng = rand::thread_rng();
    // W=16, f=4: the W-f floor (12) takes both dealers (6+6).
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let second_dealer_addr = setup.address(2);

    let store = SharedMemoryStore::new();
    let mut managers: HashMap<Address, MpcManager> = (0..6)
        .filter(|i| *i != 1)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    managers.insert(
        setup.address(1),
        setup.create_manager_with_store(1, Arc::new(store.clone())),
    );
    let (sigs, confirm_target) =
        avid_confirm_signatures(&setup, &mut managers, 0, batch_index, &mut rng);
    let (second_sigs, second_target) =
        avid_confirm_signatures(&setup, &mut managers, 2, batch_index, &mut rng);
    let make_full_cert = |target: &AvssVoteMessagesHash, sigs: Vec<MemberSignature>| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, target.clone());
        for sig in sigs {
            agg.add_signature(sig).unwrap();
        }
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        }
    };
    let full_cert = make_full_cert(&confirm_target, sigs);
    let second_full_cert = make_full_cert(&second_target, second_sigs);

    managers.remove(&setup.address(1));
    let restarted = setup.create_manager_with_store(1, Arc::new(store.clone()));
    assert!(restarted.dealer_avid_nonce_outputs.is_empty());

    let party = Arc::new(FairRwLock::new(restarted));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![full_cert, second_full_cert]);
    let admitted_10 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let certified = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &mock_p2p,
        &admitted_10,
        None,
        &test_metrics(),
    )
    .await
    .unwrap()
    .certified;

    assert_eq!(
        certified,
        HashSet::from([dealer_addr, second_dealer_addr]),
        "the floor takes both dealers, so neither alone can satisfy it"
    );
    assert!(
        party
            .read()
            .unwrap()
            .dealer_avid_nonce_outputs
            .contains_key(&(batch_index, dealer_addr)),
        "the restarted confirmer re-derived its output at the consume seam"
    );
}

#[test]
fn test_avid_recovery_sizing_skips_sub_quorum_certs() {
    let setup = TestSetup::with_weights(&[4, 3, 2, 1]);
    let mut mgr = setup.create_manager(0);
    mgr.mpc_config.nonce_accumulation_window_ms = 0;
    let batch_index = 3u32;
    let total = mgr.mpc_config.nodes.total_weight() as u32;
    let vote_quorum =
        MpcManager::avid_vote_quorum(&mgr.mpc_config.nodes, mgr.mpc_config.max_faulty);

    let weight_of = |signers: &[usize]| -> u32 {
        signers
            .iter()
            .map(|&s| mgr.mpc_config.nodes.weight_of(s as u16).unwrap() as u32)
            .sum()
    };
    let make_cert =
        |dealer_idx: usize, signers: &[usize], timestamp_ms: u64| -> (Address, CertificateV1) {
            let dealer_address = setup.address(dealer_idx);
            let message = DealerMessagesHash {
                dealer_address,
                messages_hash: MessagesHash::from([dealer_idx as u8 + 1; 32]),
            };
            let mut aggregator = setup
                .committee()
                .signature_aggregator(TEST_HASHI_ID, message.clone());
            for &s in signers {
                let sig = setup.signing_keys[s].sign(
                    TEST_HASHI_ID,
                    setup.epoch(),
                    setup.address(s),
                    &message,
                );
                aggregator.add_signature(sig).unwrap();
            }
            (
                dealer_address,
                CertificateV1::NonceGeneration {
                    batch_index,
                    cert: aggregator.finish().unwrap(),
                    timestamp_ms,
                },
            )
        };

    let just_below_quorum = [0usize, 2];
    let in_band = [0usize, 1];
    let all = [0usize, 1, 2, 3];
    assert_eq!(
        weight_of(&just_below_quorum),
        vote_quorum - 1,
        "params must put the excluded cert one weight below the vote quorum"
    );
    assert!(
        weight_of(&in_band) >= vote_quorum && weight_of(&in_band) < total,
        "params must give a between-quorums band or this test proves nothing"
    );

    let certs = vec![
        make_cert(3, &just_below_quorum, 1_000),
        make_cert(0, &all, 1_100),
        make_cert(1, &in_band, 1_200),
        make_cert(2, &all, 1_300),
    ];

    let (certified, weight) =
        mgr.avid_certified_nonce_dealers_from_certs(&avid_vote_certs(certs.clone()), None);
    assert!(
        !certified.contains(&setup.address(3)),
        "cert one weight below the vote quorum must not be counted by sizing"
    );
    assert!(certified.contains(&setup.address(0)));
    assert!(
        certified.contains(&setup.address(1)),
        "an in-band cert classified as AvidVote is gated at the vote quorum, so it counts"
    );

    let mut mixed_kinds: HashMap<Address, CertKind> = certs
        .iter()
        .map(|(a, _)| (*a, CertKind::AvidVote))
        .collect();
    mixed_kinds.insert(setup.address(1), CertKind::AvssVote);
    let (certified_mixed, _) = mgr.avid_certified_nonce_dealers_from_certs(
        &VerifiedNonceCerts::new(certs.clone(), mixed_kinds),
        None,
    );
    assert!(
        !certified_mixed.contains(&setup.address(1)),
        "The same in-band cert classified as AvssVote is gated at full reduced \
         weight and must now be excluded, matching the replay"
    );
    assert!(certified_mixed.contains(&setup.address(0)));
    assert!(
        weight >= mgr.required_nonce_weight(),
        "sizing must reach the floor from admissible certs despite the skipped one"
    );

    let (blind, _) = mgr.window_certified_nonce_dealers(&avid_vote_certs(certs.clone()));
    assert!(blind.contains(&setup.address(3)));

    let (_, foreign_keyed) = make_cert(0, &all, 1_000);
    let rekeyed = avid_vote_certs(vec![(setup.address(3), foreign_keyed)]);
    let (certified, _) = mgr.avid_certified_nonce_dealers_from_certs(&rekeyed, None);
    assert_eq!(
        certified,
        HashSet::from([setup.address(0)]),
        "sizing must key on the signed dealer"
    );

    let (_, dup_a) = make_cert(0, &all, 1_000);
    let (_, dup_b) = make_cert(0, &all, 1_100);
    let duplicated = avid_vote_certs(vec![(setup.address(0), dup_a), (setup.address(3), dup_b)]);
    let (certified, weight) = mgr.avid_certified_nonce_dealers_from_certs(&duplicated, None);
    assert_eq!(certified, HashSet::from([setup.address(0)]));
    assert_eq!(
        weight,
        weight_of(&[0]),
        "a dealer served twice must not be double-counted"
    );

    let (generic, window) = mgr.window_certified_nonce_dealers(&rekeyed);
    assert_eq!(
        generic,
        HashSet::from([setup.address(0)]),
        "the generic walk must key on the signed dealer"
    );
    assert_eq!(window.weight(), weight_of(&[0]));
    let (generic, window) = mgr.window_certified_nonce_dealers(&duplicated);
    assert_eq!(generic, HashSet::from([setup.address(0)]));
    assert_eq!(
        window.weight(),
        weight_of(&[0]),
        "one dealer under two table keys must count once in the generic walk"
    );
}

async fn admitted_avid_dealers(
    mgr: &Arc<FairRwLock<MpcManager>>,
    batch_index: u32,
    certs: Vec<CertificateV1>,
    cutoff_ms: Option<u64>,
) -> AdmittedNonceDealers {
    let epoch = mgr.read().unwrap().mpc_config.epoch;
    let keyed: Vec<(Address, CertificateV1)> = certs
        .into_iter()
        .map(|c| {
            let CertificateV1::NonceGeneration { cert, .. } = &c else {
                panic!("expected a nonce-generation certificate");
            };
            (cert.message().dealer_address, c)
        })
        .collect();
    let verified = MpcManager::verified_nonce_certs(
        mgr,
        epoch,
        keyed,
        batch_index,
        &mut HashMap::new(),
        &test_metrics(),
    )
    .await;
    mgr.read()
        .unwrap()
        .avid_admitted_nonce_dealers(&verified, cutoff_ms)
        .expect("the decided set is well formed")
}

async fn admitted_from_tob(
    tob: &mut impl OrderedBroadcastChannel<CertificateV1>,
    mgr: &Arc<FairRwLock<MpcManager>>,
    batch_index: u32,
    cutoff_ms: Option<u64>,
) -> AdmittedNonceDealers {
    let certs = tob
        .certified_dealers()
        .await
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    admitted_avid_dealers(mgr, batch_index, certs, cutoff_ms).await
}

fn avid_certs_of_kind(
    certs: Vec<(Address, CertificateV1)>,
    kind: CertKind,
) -> VerifiedNonceCerts<CertificateV1> {
    let kinds = certs.iter().map(|(a, _)| (*a, kind)).collect();
    VerifiedNonceCerts::new(certs, kinds)
}

fn avid_vote_certs(certs: Vec<(Address, CertificateV1)>) -> VerifiedNonceCerts<CertificateV1> {
    avid_certs_of_kind(certs, CertKind::AvidVote)
}

#[tokio::test]
async fn test_classification_survives_the_carrier_into_sizing() {
    let setup = TestSetup::with_weights(&[25, 25, 25, 25]);
    let mgr = setup.create_manager(0);
    let epoch = mgr.mpc_config.epoch;
    let batch_index = 4u32;
    let dealer = setup.address(0);
    let messages_hash = MessagesHash::from([5u8; 32]);

    let confirm = AvssVoteMessagesHash {
        dealer_address: dealer,
        messages_hash,
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, confirm.clone());
    for i in 0..4usize {
        agg.add_signature(setup.signing_keys[i].sign(
            TEST_HASHI_ID,
            epoch,
            setup.address(i),
            &confirm,
        ))
        .unwrap();
    }
    let transport = UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
        .as_dealer_messages_hash()
        .unwrap();
    let certs = vec![(
        dealer,
        CertificateV1::NonceGeneration {
            batch_index,
            cert: transport,
            timestamp_ms: 1_000,
        },
    )];

    let mgr = Arc::new(FairRwLock::new(mgr));
    let verified = MpcManager::verified_nonce_certs(
        &mgr,
        epoch,
        certs,
        batch_index,
        &mut HashMap::new(),
        &test_metrics(),
    )
    .await;
    assert_eq!(verified.as_slice().len(), 1);
    assert_eq!(verified.kind_of(&dealer), Some(CertKind::AvssVote));

    let reshaped = verified.filter_map(|addr, cert| Some((*addr, cert.clone())));
    assert_eq!(
        reshaped.kind_of(&dealer),
        Some(CertKind::AvssVote),
        "filter_map must carry the kind: sizing reaches it through this hop"
    );
}

#[test]
fn test_avid_local_material_sorts_match_absent_and_mismatch() {
    let setup = TestSetup::new(6);
    let batch_index = 3u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let confirmer = &fx.confirmers[1];
    let certified = MessagesHash::from(fx.common.hash().digest);

    assert_eq!(
        confirmer
            .avid_local_material(batch_index, &fx.dealer_addr, CertKind::AvssVote, &certified,),
        LocalMaterial::Matches {
            expected_common: certified
        }
    );

    assert_eq!(
        confirmer.avid_local_material(
            batch_index,
            &fx.dealer_addr,
            CertKind::AvssVote,
            &MessagesHash::from([0xABu8; 32]),
        ),
        LocalMaterial::Mismatches
    );

    assert_eq!(
        confirmer.avid_local_material(
            batch_index + 1,
            &fx.dealer_addr,
            CertKind::AvssVote,
            &certified,
        ),
        LocalMaterial::Absent
    );
}

#[test]
fn test_verify_and_classify_recovers_the_cert_kind() {
    let messages_hash = MessagesHash::from([9u8; 32]);

    let avid = TestSetup::with_weights(&[25, 25, 25, 25]);
    let avid_mgr = avid.create_manager(0);
    let dealer = avid.address(0);

    let confirm = AvssVoteMessagesHash {
        dealer_address: dealer,
        messages_hash,
        batch_index: 3,
    };
    let mut agg = avid
        .committee()
        .signature_aggregator(TEST_HASHI_ID, confirm.clone());
    for s in 0..4usize {
        agg.add_signature(avid.signing_keys[s].sign(
            TEST_HASHI_ID,
            avid.epoch(),
            avid.address(s),
            &confirm,
        ))
        .unwrap();
    }
    let signed = agg.finish().unwrap();
    let unclassified = UnclassifiedNonceCert::from_signature_parts(
        dealer,
        messages_hash,
        3,
        signed.committee_signature(),
    );
    let (kind, weight) = avid_mgr
        .verify_and_classify_nonce_cert(&unclassified)
        .unwrap();
    assert_eq!(kind, Some(CertKind::AvssVote));
    assert!(weight > 0);

    let vote = AvidVoteMessagesHash {
        dealer_address: dealer,
        messages_hash,
        batch_index: 3,
    };
    let mut agg = avid
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote.clone());
    for s in 0..4usize {
        agg.add_signature(avid.signing_keys[s].sign(
            TEST_HASHI_ID,
            avid.epoch(),
            avid.address(s),
            &vote,
        ))
        .unwrap();
    }
    let signed = agg.finish().unwrap();
    let unclassified = UnclassifiedNonceCert::from_signature_parts(
        dealer,
        messages_hash,
        3,
        signed.committee_signature(),
    );
    let (kind, _) = avid_mgr
        .verify_and_classify_nonce_cert(&unclassified)
        .unwrap();
    assert_eq!(kind, Some(CertKind::AvidVote));

    let vote_quorum =
        MpcManager::avid_vote_quorum(&avid_mgr.mpc_config.nodes, avid_mgr.mpc_config.max_faulty);
    let lone_weight = avid_mgr.mpc_config.nodes.weight_of(0).unwrap() as u32;
    assert!(
        lone_weight < vote_quorum,
        "one signer must sit under the vote bar or this proves nothing"
    );
    let mut agg = avid
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote.clone());
    agg.add_signature(avid.signing_keys[0].sign(
        TEST_HASHI_ID,
        avid.epoch(),
        avid.address(0),
        &vote,
    ))
    .unwrap();
    let signed = agg.finish().unwrap();
    let unclassified = UnclassifiedNonceCert::from_signature_parts(
        dealer,
        messages_hash,
        3,
        signed.committee_signature(),
    );
    let err = avid_mgr
        .verify_and_classify_nonce_cert(&unclassified)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("below the AvidVote bar"),
        "a valid signature under the bar must be rejected on weight, not domain: {err}"
    );

    let total = avid_mgr.mpc_config.nodes.total_weight() as u32;
    let three_weight: u32 = (0..3)
        .map(|i| avid_mgr.mpc_config.nodes.weight_of(i).unwrap() as u32)
        .sum();
    assert!(
        three_weight >= vote_quorum && three_weight < total,
        "three signers must clear the vote bar but not the confirm bar, or this proves nothing"
    );
    let mut agg = avid
        .committee()
        .signature_aggregator(TEST_HASHI_ID, confirm.clone());
    for s in 0..3usize {
        agg.add_signature(avid.signing_keys[s].sign(
            TEST_HASHI_ID,
            avid.epoch(),
            avid.address(s),
            &confirm,
        ))
        .unwrap();
    }
    let signed = agg.finish().unwrap();
    let unclassified = UnclassifiedNonceCert::from_signature_parts(
        dealer,
        messages_hash,
        3,
        signed.committee_signature(),
    );
    let err = avid_mgr
        .verify_and_classify_nonce_cert(&unclassified)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("below the AvssVote bar"),
        "a Confirm cert over the vote bar but under 100% must be rejected on weight: {err}"
    );

    let legacy = DealerMessagesHash {
        dealer_address: dealer,
        messages_hash,
    };
    let unclassified = {
        let mut agg = avid
            .committee()
            .signature_aggregator(TEST_HASHI_ID, legacy.clone());
        for s in 0..4usize {
            agg.add_signature(avid.signing_keys[s].sign(
                TEST_HASHI_ID,
                avid.epoch(),
                avid.address(s),
                &legacy,
            ))
            .unwrap();
        }
        let signed = agg.finish().unwrap();
        UnclassifiedNonceCert::from_signature_parts(
            dealer,
            messages_hash,
            3,
            signed.committee_signature(),
        )
    };
    assert!(
        avid_mgr
            .verify_and_classify_nonce_cert(&unclassified)
            .is_err()
    );
}

#[test]
fn test_nonce_cert_does_not_verify_under_another_batch_index() {
    let avid = TestSetup::with_weights(&[25, 25, 25, 25]);
    let mgr = avid.create_manager(0);
    let dealer = avid.address(0);
    let messages_hash = MessagesHash::from([4u8; 32]);

    let target = AvssVoteMessagesHash {
        dealer_address: dealer,
        messages_hash,
        batch_index: 0,
    };
    let mut agg = avid
        .committee()
        .signature_aggregator(TEST_HASHI_ID, target.clone());
    for s in 0..4usize {
        agg.add_signature(avid.signing_keys[s].sign(
            TEST_HASHI_ID,
            avid.epoch(),
            avid.address(s),
            &target,
        ))
        .unwrap();
    }
    let signed = agg.finish().unwrap();
    let under = |batch_index: u32| {
        mgr.verify_and_classify_nonce_cert(&UnclassifiedNonceCert::from_signature_parts(
            dealer,
            messages_hash,
            batch_index,
            signed.committee_signature(),
        ))
    };

    assert_eq!(under(0).unwrap().0, Some(CertKind::AvssVote));
    assert!(
        under(1).is_err(),
        "a cert signed for batch 0 must not verify in batch 1's bucket"
    );
}

#[test]
fn test_avid_cutoff_ignores_certs_the_bar_excludes() {
    let setup = TestSetup::with_weights(&[4, 3, 2, 1]);
    let mut mgr = setup.create_manager(0);
    mgr.mpc_config.nonce_accumulation_window_ms = 700;
    let batch_index = 3u32;
    let vote_quorum =
        MpcManager::avid_vote_quorum(&mgr.mpc_config.nodes, mgr.mpc_config.max_faulty);

    let make_cert =
        |dealer_idx: usize, signers: &[usize], timestamp_ms: u64| -> (Address, CertificateV1) {
            let dealer_address = setup.address(dealer_idx);
            let message = DealerMessagesHash {
                dealer_address,
                messages_hash: MessagesHash::from([dealer_idx as u8 + 1; 32]),
            };
            let mut aggregator = setup
                .committee()
                .signature_aggregator(TEST_HASHI_ID, message.clone());
            for &s in signers {
                let sig = setup.signing_keys[s].sign(
                    TEST_HASHI_ID,
                    setup.epoch(),
                    setup.address(s),
                    &message,
                );
                aggregator.add_signature(sig).unwrap();
            }
            (
                dealer_address,
                CertificateV1::NonceGeneration {
                    batch_index,
                    cert: aggregator.finish().unwrap(),
                    timestamp_ms,
                },
            )
        };

    let sub_quorum = [0usize, 2];
    let all = [0usize, 1, 2, 3];
    let weight_of = |signers: &[usize]| -> u32 {
        signers
            .iter()
            .map(|&s| mgr.mpc_config.nodes.weight_of(s as u16).unwrap() as u32)
            .sum()
    };
    assert!(weight_of(&sub_quorum) < vote_quorum);
    assert!(weight_of(&all) >= vote_quorum);

    let certs = avid_vote_certs(vec![
        make_cert(0, &all, 1_000),
        make_cert(1, &sub_quorum, 1_100),
        make_cert(2, &all, 1_200),
        make_cert(3, &all, 1_300),
    ]);

    assert_eq!(
        mgr.window_certified_nonce_dealers(&certs).1.cutoff_ms(),
        Some(1_800)
    );

    let admitted = mgr.avid_admitted_nonce_dealers(&certs, None).unwrap();
    assert_eq!(admitted.cutoff_ms, Some(2_000));
    assert_eq!(admitted.weight, mgr.required_nonce_weight());

    let settled = mgr
        .avid_admitted_nonce_dealers(&certs, Some(1_800))
        .unwrap();
    assert_eq!(settled.cutoff_ms, Some(1_800));
}

#[tokio::test]
async fn test_avid_party_counts_a_zero_weight_dealer_in_a_decided_set_as_a_skip() {
    let setup = TestSetup::with_weights(&[4, 3, 2, 1]);
    let dealer_address = setup.address(1);
    let message = DealerMessagesHash {
        dealer_address,
        messages_hash: MessagesHash::from([7u8; 32]),
    };
    let mut aggregator = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, message.clone());
    for s in 0..4 {
        let sig =
            setup.signing_keys[s].sign(TEST_HASHI_ID, setup.epoch(), setup.address(s), &message);
        aggregator.add_signature(sig).unwrap();
    }

    let mut mgr = setup.create_manager(0);
    let zeroed = mgr
        .mpc_config
        .nodes
        .iter()
        .map(|n| Node {
            id: n.id,
            pk: n.pk.clone(),
            weight: if n.id == 1 { 0 } else { n.weight },
        })
        .collect::<Vec<_>>();
    mgr.mpc_config.nodes = Nodes::new(zeroed).unwrap();

    let admitted = AdmittedNonceDealers {
        weight: 10,
        required_weight: 7,
        cutoff_ms: None,
        window_closed: false,
        dealers: vec![AdmittedNonceDealer {
            dealer: dealer_address,
            cert: CertificateV1::NonceGeneration {
                batch_index: 0,
                cert: aggregator.finish().unwrap(),
                timestamp_ms: 0,
            },
            kind: CertKind::AvidVote,
        }],
    };
    let party = Arc::new(FairRwLock::new(mgr));
    let p2p = MockP2PChannel::new(HashMap::new(), setup.address(0));
    let admission =
        MpcManager::run_as_avid_nonce_party(&party, 0, &p2p, &admitted, None, &test_metrics())
            .await
            .unwrap();
    assert!(admission.certified.is_empty());
    assert_eq!(
        skip_reasons(&admission.local_skips),
        [LocalSkipReason::ZeroWeightDealer]
    );
    assert_eq!(p2p.retrieve_calls(), 0);
}

#[test]
fn test_avid_sizing_reports_whether_the_window_closed() {
    let setup = TestSetup::with_weights(&[4, 3, 2, 1]);
    let mut mgr = setup.create_manager(0);
    mgr.mpc_config.nonce_accumulation_window_ms = 0;
    let all: Vec<usize> = (0..4).collect();
    let make_cert = |dealer_idx: usize, timestamp_ms: u64| -> (Address, CertificateV1) {
        let dealer_address = setup.address(dealer_idx);
        let message = DealerMessagesHash {
            dealer_address,
            messages_hash: MessagesHash::from([dealer_idx as u8 + 1; 32]),
        };
        let mut aggregator = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, message.clone());
        for &s in &all {
            let sig = setup.signing_keys[s].sign(
                TEST_HASHI_ID,
                setup.epoch(),
                setup.address(s),
                &message,
            );
            aggregator.add_signature(sig).unwrap();
        }
        (
            dealer_address,
            CertificateV1::NonceGeneration {
                batch_index: 0,
                cert: aggregator.finish().unwrap(),
                timestamp_ms,
            },
        )
    };
    let certs = avid_vote_certs(vec![make_cert(0, 1_000), make_cert(1, 5_000)]);

    let closed = mgr
        .avid_admitted_nonce_dealers(&certs, Some(2_000))
        .unwrap();
    assert!(closed.window_closed);
    assert_eq!(closed.dealers.len(), 1);

    let exhausted = mgr
        .avid_admitted_nonce_dealers(&certs, Some(9_000))
        .unwrap();
    assert!(!exhausted.window_closed);
    assert_eq!(exhausted.dealers.len(), 2);

    let thin = avid_vote_certs(vec![make_cert(3, 1_000)]);
    let thin = mgr.avid_admitted_nonce_dealers(&thin, Some(9_000)).unwrap();
    assert!(!thin.window_closed);
    assert!(!thin.floor_reached());
}

#[test]
fn test_dealer_set_digest_covers_only_the_admitted_certs() {
    let setup = TestSetup::with_weights(&[4, 3, 2, 1]);
    let mgr = setup.create_manager(0);
    let epoch = setup.committee().epoch();
    let from_chain = |submissions: Vec<(Address, hashi_types::move_types::DealerSubmissionV1)>| {
        let kinds = submissions
            .iter()
            .map(|(dealer, _)| (*dealer, CertKind::AvidVote))
            .collect();
        crate::mpc::service::nonce_certificates(
            &VerifiedNonceCerts::new(submissions, kinds),
            epoch,
            0,
        )
    };
    let all = [0, 1, 2, 3];

    let admitted = mgr
        .avid_admitted_nonce_dealers(
            &from_chain(vec![
                valid_dealer_submission_signed_by(&setup, 0, 1_000, &all),
                valid_dealer_submission_signed_by(&setup, 1, 1_100, &all),
                valid_dealer_submission_signed_by(&setup, 2, 1_200, &[3]),
                valid_dealer_submission_signed_by(&setup, 3, 5_000, &all),
            ]),
            Some(2_000),
        )
        .unwrap();
    let only_admitted = mgr
        .avid_admitted_nonce_dealers(
            &from_chain(vec![
                valid_dealer_submission_signed_by(&setup, 0, 1_000, &all),
                valid_dealer_submission_signed_by(&setup, 1, 1_100, &all),
            ]),
            Some(2_000),
        )
        .unwrap();

    let admitted_dealers: Vec<Address> = admitted.dealers.iter().map(|d| d.dealer).collect();
    assert_eq!(admitted_dealers, vec![setup.address(0), setup.address(1)]);
    assert_eq!(
        admitted.dealer_set_digest(),
        only_admitted.dealer_set_digest()
    );
    assert_eq!(
        hex::encode(admitted.dealer_set_digest()),
        "e1568d3be309645d5f0cc272655f4d9e29e02a1e571c69bedc84e16b91d0e5ca",
    );
}

#[test]
fn test_avid_sizing_counts_past_the_floor() {
    let setup = TestSetup::with_weights(&[3, 3, 3, 1]);
    let mgr = setup.create_manager(0);
    let total = mgr.mpc_config.nodes.total_weight() as u32;
    let floor = mgr.required_nonce_weight();

    let make_cert = |dealer_idx: usize, timestamp_ms: u64| -> (Address, CertificateV1) {
        let dealer_address = setup.address(dealer_idx);
        let message = DealerMessagesHash {
            dealer_address,
            messages_hash: MessagesHash::from([dealer_idx as u8 + 1; 32]),
        };
        let mut aggregator = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, message.clone());
        for s in 0..4 {
            let sig = setup.signing_keys[s].sign(
                TEST_HASHI_ID,
                setup.epoch(),
                setup.address(s),
                &message,
            );
            aggregator.add_signature(sig).unwrap();
        }
        (
            dealer_address,
            CertificateV1::NonceGeneration {
                batch_index: 0,
                cert: aggregator.finish().unwrap(),
                timestamp_ms,
            },
        )
    };

    assert!(
        3 + 3 + 3 >= floor && floor > 3 + 3,
        "weights must cross the floor at dealer 2 or this test proves nothing"
    );
    let certs = avid_vote_certs(vec![
        make_cert(0, 1_000),
        make_cert(1, 1_000),
        make_cert(2, 1_000),
        make_cert(3, 5_000),
    ]);

    let (certified, weight) = mgr.avid_certified_nonce_dealers_from_certs(&certs, Some(5_000));
    assert_eq!(
        weight, total,
        "sizing must count the whole admitted set, not stop once the floor is met"
    );
    assert_eq!(certified.len(), 4);

    let (_, bounded) = mgr.avid_certified_nonce_dealers_from_certs(&certs, Some(1_000));
    assert_eq!(
        bounded,
        total - 1,
        "the cutoff must still bound admission past the floor"
    );
}

#[tokio::test]
async fn test_run_as_avid_nonce_party_laggard_pulls_and_decodes() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    // Node 5 is unreachable during the dealer phase, so the round goes pessimistic and node 5
    // becomes the laggard.
    let others: HashMap<_, _> = (1..5)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let dealer_p2p = MockP2PChannel::new(others, dealer_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![]);
    let dealer = Arc::new(FairRwLock::new(setup.create_manager(0)));
    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &dealer_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();
    assert_eq!(mock_tob.pending_messages(), Some(1), "Vote cert published");

    // The laggard pulls the vote and echoes from the voters and decodes its share.
    let mut voters = std::mem::take(&mut *dealer_p2p.managers.lock().unwrap());
    let Ok(dealer) = Arc::try_unwrap(dealer) else {
        panic!("dealer Arc still shared");
    };
    voters.insert(dealer_addr, dealer.into_inner().unwrap());
    let laggard = Arc::new(FairRwLock::new(setup.create_manager(5)));
    let laggard_p2p = MockP2PChannel::new(voters, setup.address(5));
    let metrics = test_metrics();
    let admitted_11 = admitted_from_tob(&mut mock_tob, &laggard, batch_index, None).await;
    let result = MpcManager::run_as_avid_nonce_party(
        &laggard,
        batch_index,
        &laggard_p2p,
        &admitted_11,
        None,
        &metrics,
    )
    .await;
    let admission = result.expect("the decided set is consumed without a channel");
    assert!(admission.certified.contains(&dealer_addr));
    let mgr = laggard.read().unwrap();
    assert!(
        mgr.dealer_avid_nonce_outputs
            .contains_key(&(batch_index, dealer_addr)),
        "the laggard decoded its share from pulled echoes"
    );
    assert!(
        metrics
            .mpc_avid_rounds_total
            .with_label_values(&["vote"])
            .get()
            >= 1,
        "a vote-kind consumption must be counted"
    );
}

#[tokio::test]
async fn test_run_as_avid_nonce_party_voter_resolves_vote_cert_locally() {
    // W=16, t=6, f=4: each dealer (6) is under the t+f confirm quorum (10) so it
    // must collect peers, and the W-f floor (12) takes both dealers' certs.
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let second_dealer_addr = setup.address(2);
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![]);

    // Weighted pessimistic round: node 5 is unreachable, so a Vote cert posts.
    let others: HashMap<_, _> = (1..5)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let dealer_p2p = MockP2PChannel::new(others, dealer_addr);
    let dealer = Arc::new(FairRwLock::new(setup.create_manager(0)));
    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &dealer_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();
    assert_eq!(mock_tob.pending_messages(), Some(1), "Vote cert published");

    // The second dealer's round needs node 0's weight to reach the vote quorum.
    let mut voters = std::mem::take(&mut *dealer_p2p.managers.lock().unwrap());
    let second_dealer = Arc::new(FairRwLock::new(voters.remove(&second_dealer_addr).unwrap()));
    voters.insert(setup.address(0), setup.create_manager(0));
    let second_p2p = MockP2PChannel::new(voters, second_dealer_addr);
    MpcManager::run_as_avid_nonce_dealer(
        &second_dealer,
        batch_index,
        &second_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();
    assert_eq!(
        mock_tob.pending_messages(),
        Some(2),
        "both dealers' Vote certs published"
    );

    let mut voters = std::mem::take(&mut *second_p2p.managers.lock().unwrap());
    let party = Arc::new(FairRwLock::new(voters.remove(&setup.address(1)).unwrap()));
    {
        let mgr = party.read().unwrap();
        assert!(
            mgr.avid_held_echoes
                .contains_key(&(batch_index, dealer_addr)),
            "the voter holds the vote it will resolve against"
        );
    }
    let party_p2p = MockP2PChannel::new(voters, setup.address(1));
    let admitted_12 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let certified = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &party_p2p,
        &admitted_12,
        None,
        &test_metrics(),
    )
    .await
    .unwrap()
    .certified;
    assert_eq!(
        certified,
        HashSet::from([dealer_addr, second_dealer_addr]),
        "the floor takes both dealers, so neither alone can satisfy it"
    );
}

#[tokio::test]
async fn test_run_nonce_generation_avid_consumes_and_converts() {
    let mut rng = rand::thread_rng();
    // W=16, f=4: the W-f floor (12) takes both dealers (6+6).
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let second_dealer_addr = setup.address(2);
    let mut managers: HashMap<Address, MpcManager> = (0..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let (sigs, confirm_target) =
        avid_confirm_signatures(&setup, &mut managers, 0, batch_index, &mut rng);
    let (second_sigs, second_target) =
        avid_confirm_signatures(&setup, &mut managers, 2, batch_index, &mut rng);
    let make_full_cert = |target: &AvssVoteMessagesHash, sigs: Vec<MemberSignature>| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, target.clone());
        for sig in sigs {
            agg.add_signature(sig).unwrap();
        }
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        }
    };
    let cert = make_full_cert(&confirm_target, sigs);
    let second_cert = make_full_cert(&second_target, second_sigs);

    let party = Arc::new(FairRwLock::new(managers.remove(&setup.address(1)).unwrap()));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![cert, second_cert]);
    let outputs = run_nonce_generation_for_test(
        &party,
        batch_index,
        &mock_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(outputs.len(), 2, "both certified dealers consumed");
    let mgr = party.read().unwrap();
    assert!(
        mgr.dealer_avid_nonce_outputs
            .contains_key(&(batch_index, dealer_addr))
    );
    assert!(
        mgr.dealer_avid_nonce_outputs
            .contains_key(&(batch_index, second_dealer_addr))
    );
}

#[test]
fn test_decoded_shares_match_optimistic_shares() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    // Confirmers {0..4}, decoder = node 5. Decode needs W−2f=4 shards; the Vote cert needs W−f=5.
    let mut fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let decoder_addr = setup.address(5);

    let mut vote_sigs = Vec::new();
    let mut avid_vote = None;
    let mut echoes = Vec::new();
    for j in [0usize, 1, 2, 3, 4] {
        let voter = &mut fx.confirmers[j];
        let (dispersal, confirm_cert) = extract_dispersal(&dispersals[j].1);
        let (vote, av, es) = voter
            .avid_nonce_echo_and_vote(
                fx.dealer_addr,
                batch_index,
                fx.common.clone(),
                dispersal,
                confirm_cert,
            )
            .unwrap();
        vote_sigs.push(MemberSignature::new(
            voter.mpc_config.epoch,
            voter.address,
            vote,
        ));
        avid_vote = Some(av);
        echoes.push((j as PartyId, extract_echo_for(&es, decoder_addr)));
    }
    let avid_vote = avid_vote.unwrap();
    assert_eq!(
        vote_sigs.len() as u32,
        MpcManager::avid_vote_quorum(
            &fx.confirmers[0].mpc_config.nodes,
            fx.confirmers[0].mpc_config.max_faulty,
        ),
        "the fixture must supply a full W-f AvidVote quorum",
    );
    let vote_target = AvidVoteMessagesHash {
        dealer_address: fx.dealer_addr,
        messages_hash: hash_avid_vote(&avid_vote),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote_target);
    for s in vote_sigs {
        agg.add_signature(s).unwrap();
    }
    let vote_cert = AvidCertificate::vote(
        TEST_HASHI_ID,
        agg.finish().unwrap(),
        avid_vote,
        Arc::new(setup.committee().clone()),
    )
    .unwrap()
    .to_verified()
    .unwrap();

    let mut rng = rand::thread_rng();
    let mut decoder = setup.create_manager(5);
    let receiver = decoder
        .create_avid_nonce_receiver(fx.dealer_addr, batch_index)
        .unwrap();
    let verified: Vec<_> = echoes
        .into_iter()
        .map(|(sender, echo)| {
            MpcManager::verify_avid_nonce_echo(&receiver, sender, echo, &vote_cert).unwrap()
        })
        .collect();
    let (outcome, _) = decoder
        .decode_avid_nonce_share(
            &receiver,
            fx.dealer_addr,
            batch_index,
            fx.common.clone(),
            &verified,
            &vote_cert,
            &mut rng,
        )
        .unwrap();
    assert!(matches!(
        outcome,
        batch_avss_avid::DecodeAndDecryptOutcome::Valid(..)
    ));
    let decoded = decoder
        .dealer_avid_nonce_outputs
        .get(&(batch_index, fx.dealer_addr))
        .unwrap()
        .output
        .clone();

    let mut optimistic = setup.create_manager(5);
    let avss5 = extract_optimistic(&fx.optimistic[5].1).clone();
    optimistic
        .try_sign_avid_nonce_optimistic(fx.dealer_addr, batch_index, &avss5)
        .unwrap();
    let direct = optimistic
        .dealer_avid_nonce_outputs
        .get(&(batch_index, fx.dealer_addr))
        .unwrap()
        .clone();

    let indices = decoder
        .mpc_config
        .nodes
        .share_ids_of(decoder.party_id().unwrap())
        .unwrap();
    let direct = direct.output;
    assert_eq!(
        bcs::to_bytes(&decoded.public_keys).unwrap(),
        bcs::to_bytes(&direct.public_keys).unwrap(),
        "public keys must match"
    );
    assert_eq!(
        decoded.my_shares.shares.len(),
        direct.my_shares.shares.len(),
        "share-batch counts must match"
    );
    for ((d, o), index) in decoded
        .my_shares
        .shares
        .iter()
        .zip(direct.my_shares.shares.iter())
        .zip(&indices)
    {
        assert_eq!(
            bcs::to_bytes(&d.batch).unwrap(),
            bcs::to_bytes(&o.batch).unwrap(),
            "share values must match for index {}",
            index
        );
        assert_eq!(
            bcs::to_bytes(&d.blinding_share).unwrap(),
            bcs::to_bytes(&o.blinding_share).unwrap(),
            "blinding shares must match for index {}",
            index
        );
    }
}

#[tokio::test]
async fn test_run_nonce_generation_avid_recovers_from_replayed_certs() {
    let mut rng = rand::thread_rng();
    // W=16, f=4: the W-f floor (12) takes both dealers (6+6).
    let setup = TestSetup::with_weights(&[6, 1, 6, 1, 1, 1]);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let second_dealer_addr = setup.address(2);
    let mut managers: HashMap<Address, MpcManager> = (0..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let (sigs, confirm_target) =
        avid_confirm_signatures(&setup, &mut managers, 0, batch_index, &mut rng);
    let (second_sigs, second_target) =
        avid_confirm_signatures(&setup, &mut managers, 2, batch_index, &mut rng);
    let make_full_cert = |target: &AvssVoteMessagesHash, sigs: Vec<MemberSignature>| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, target.clone());
        for sig in sigs {
            agg.add_signature(sig).unwrap();
        }
        CertificateV1::NonceGeneration {
            batch_index,
            cert: UnclassifiedNonceCert::from_signed(&agg.finish().unwrap(), batch_index)
                .as_dealer_messages_hash()
                .unwrap(),
            timestamp_ms: 0,
        }
    };
    let cert = make_full_cert(&confirm_target, sigs);
    let second_cert = make_full_cert(&second_target, second_sigs);

    let party = Arc::new(FairRwLock::new(managers.remove(&setup.address(1)).unwrap()));
    let mock_p2p = MockP2PChannel::new(managers, setup.address(1));
    let mut prefetched = crate::communication::PrefetchedTobChannel::new(vec![
        (dealer_addr, cert),
        (second_dealer_addr, second_cert),
    ]);
    let outputs = run_nonce_generation_for_test(
        &party,
        batch_index,
        &mock_p2p,
        &mut prefetched,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert_eq!(outputs.len(), 2, "both certified dealers recovered");
    let mgr = party.read().unwrap();
    assert!(
        mgr.dealer_avid_nonce_outputs
            .contains_key(&(batch_index, dealer_addr))
    );
    assert!(
        mgr.dealer_avid_nonce_outputs
            .contains_key(&(batch_index, second_dealer_addr))
    );
    assert!(
        mgr.public_messages_store
            .get_avid_dealer_builder(mgr.mpc_config.epoch, batch_index)
            .unwrap()
            .is_none(),
        "recovery must not deal a round of its own"
    );
}

#[tokio::test]
async fn test_run_as_avid_nonce_party_recovers_via_complaint() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let victim = setup.address(5);
    // The dealer encrypts node 5's shares to a garbage key: node 5 cannot confirm, the round
    // goes pessimistic, and node 5's later decode reconstructs the (faithfully dispersed)
    // ciphertext but fails decryption — the reveal-complaint path.
    let mut dealer_mgr = setup.create_manager(0);
    dealer_mgr.test_corrupt_shares_for = Some(victim);
    let others: HashMap<_, _> = (1..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let dealer_p2p = MockP2PChannel::new(others, dealer_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![]);
    let dealer = Arc::new(FairRwLock::new(dealer_mgr));
    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &dealer_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();
    assert_eq!(
        mock_tob.pending_messages(),
        Some(1),
        "Vote cert published — the victim could not confirm"
    );

    let mut nodes = std::mem::take(&mut *dealer_p2p.managers.lock().unwrap());
    let Ok(dealer) = Arc::try_unwrap(dealer) else {
        panic!("dealer Arc still shared");
    };
    nodes.insert(dealer_addr, dealer.into_inner().unwrap());
    let victim_mgr = nodes.remove(&victim).unwrap();
    assert!(
        victim_mgr.current_avid_round_state.is_empty(),
        "the victim never verified its optimistic message"
    );
    let party = Arc::new(FairRwLock::new(victim_mgr));
    let party_p2p = MockP2PChannel::new(nodes, victim);
    let metrics = test_metrics();
    let admitted_13 = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    let result = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &party_p2p,
        &admitted_13,
        None,
        &metrics,
    )
    .await;
    let admission = result.expect("the decided set is consumed without a channel");
    assert!(admission.certified.contains(&dealer_addr));
    let mgr = party.read().unwrap();
    assert!(
        mgr.dealer_avid_nonce_outputs
            .contains_key(&(batch_index, dealer_addr)),
        "the victim recovered its share via the complaint path"
    );
    assert!(
        metrics.mpc_avid_complaints_recovered_total.get() >= 1,
        "the complaint recovery must be counted"
    );
}

async fn skips_after_a_complaint_no_responder_answers(
    prepare_responder: impl Fn(&mut MpcManager, Address),
    prepare_victim: impl FnOnce(&TestSetup, &mut MpcManager),
    reply_after_a_withheld_one: Option<proto::ComplainResponse>,
) -> (Address, usize, Vec<LocalSkip>, usize) {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let victim = setup.address(5);
    let mut dealer_mgr = setup.create_manager(0);
    dealer_mgr.test_corrupt_shares_for = Some(victim);
    let others: HashMap<_, _> = (1..6)
        .map(|i| (setup.address(i), setup.create_manager(i)))
        .collect();
    let dealer_p2p = MockP2PChannel::new(others, dealer_addr);
    let mut mock_tob = MockOrderedBroadcastChannel::new(vec![]);
    let dealer = Arc::new(FairRwLock::new(dealer_mgr));
    MpcManager::run_as_avid_nonce_dealer(
        &dealer,
        batch_index,
        &dealer_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();

    let mut nodes = std::mem::take(&mut *dealer_p2p.managers.lock().unwrap());
    let Ok(dealer) = Arc::try_unwrap(dealer) else {
        panic!("dealer Arc still shared");
    };
    nodes.insert(dealer_addr, dealer.into_inner().unwrap());
    let mut victim_mgr = nodes.remove(&victim).unwrap();
    let dealer_public_keys = {
        let party =
            MpcManager::certified_dealer_party_id(&victim_mgr.committee, &dealer_addr).unwrap();
        usize::from(victim_mgr.mpc_config.nodes.weight_of(party).unwrap())
            * usize::from(victim_mgr.batch_size_per_weight)
    };
    prepare_victim(&setup, &mut victim_mgr);
    for responder in nodes.values_mut() {
        prepare_responder(responder, victim);
    }
    let party = Arc::new(FairRwLock::new(victim_mgr));
    let mut party_p2p = MockP2PChannel::new(nodes, victim);
    party_p2p.reply_after_a_withheld_one = reply_after_a_withheld_one;
    let admitted = admitted_from_tob(&mut mock_tob, &party, batch_index, None).await;
    tokio::time::pause();
    let admission = MpcManager::run_as_avid_nonce_party(
        &party,
        batch_index,
        &party_p2p,
        &admitted,
        None,
        &test_metrics(),
    )
    .await
    .unwrap();
    assert!(!admission.certified.contains(&dealer_addr));
    (
        dealer_addr,
        dealer_public_keys,
        admission.local_skips,
        party_p2p.withheld_replies(),
    )
}

#[tokio::test]
async fn test_avid_party_records_a_withheld_complaint_as_the_skip_reason() {
    let (dealer, dealer_public_keys, skips, _) = skips_after_a_complaint_no_responder_answers(
        |responder, _| {
            responder.complaint_response_policy =
                ComplaintResponsePolicy::AllowList { dealers: vec![] };
        },
        |_, _| {},
        None,
    )
    .await;
    assert_eq!(
        skips,
        [LocalSkip {
            dealer,
            reason: LocalSkipReason::ComplaintWithheld {
                verified_public_keys: dealer_public_keys,
            },
        }]
    );
}

#[tokio::test]
async fn test_avid_party_records_a_flagged_callers_complaint_as_not_recovered() {
    let (dealer, _, skips, withheld_replies) = skips_after_a_complaint_no_responder_answers(
        |responder, victim| {
            responder
                .identified_bad_nodes
                .insert(responder.mpc_config.epoch, victim);
        },
        |_, _| {},
        None,
    )
    .await;
    assert_eq!(withheld_replies, 0);
    assert_eq!(
        skips,
        [LocalSkip {
            dealer,
            reason: LocalSkipReason::ComplaintNotRecovered,
        }]
    );
}

#[tokio::test]
async fn test_avid_party_does_not_record_a_withheld_complaint_over_its_own_mismatched_round_state()
{
    let (dealer, _, skips, withheld_replies) = skips_after_a_complaint_no_responder_answers(
        |responder, _| {
            responder.complaint_response_policy =
                ComplaintResponsePolicy::AllowList { dealers: vec![] };
        },
        |setup, victim| {
            let other_dealer = setup.create_manager(0);
            let other_builder = other_dealer
                .create_avid_nonce_dealer_builder(0, &mut rand::thread_rng())
                .unwrap();
            let other_messages = other_dealer.avid_nonce_optimistic_messages(&other_builder, 0);
            let (_, to_victim) = other_messages
                .iter()
                .find(|(to, _)| *to == victim.address)
                .unwrap();
            victim
                .try_sign_avid_nonce_optimistic(setup.address(0), 0, extract_optimistic(to_victim))
                .unwrap();
        },
        None,
    )
    .await;
    assert!(withheld_replies > 0);
    assert_eq!(
        skips,
        [LocalSkip {
            dealer,
            reason: LocalSkipReason::NoOutput,
        }]
    );
}

#[tokio::test]
async fn test_avid_party_with_another_weight_table_never_reaches_a_withheld_complaint() {
    let (dealer, _, skips, withheld_replies) = skips_after_a_complaint_no_responder_answers(
        |responder, _| {
            responder.complaint_response_policy =
                ComplaintResponsePolicy::AllowList { dealers: vec![] };
        },
        |setup, victim| {
            let dealer_party =
                MpcManager::certified_dealer_party_id(&victim.committee, &setup.address(0))
                    .unwrap();
            let reweighted = victim
                .mpc_config
                .nodes
                .iter()
                .map(|n| Node {
                    id: n.id,
                    pk: n.pk.clone(),
                    weight: n.weight + u16::from(n.id == dealer_party),
                })
                .collect();
            victim.mpc_config.nodes = Nodes::new(reweighted).unwrap();
        },
        None,
    )
    .await;
    assert_eq!(withheld_replies, 0);
    assert_eq!(
        skips,
        [LocalSkip {
            dealer,
            reason: LocalSkipReason::RetrievalFailed,
        }]
    );
}

#[tokio::test]
async fn test_avid_party_counts_a_signer_that_withheld_and_then_sent_an_unusable_response() {
    let (dealer, dealer_public_keys, skips, withheld_replies) =
        skips_after_a_complaint_no_responder_answers(
            |responder, _| {
                responder.complaint_response_policy =
                    ComplaintResponsePolicy::AllowList { dealers: vec![] };
            },
            |_, _| {},
            Some(proto::ComplainResponse::default()),
        )
        .await;
    assert_eq!(withheld_replies, 1);
    assert_eq!(
        skips,
        [LocalSkip {
            dealer,
            reason: LocalSkipReason::ComplaintWithheld {
                verified_public_keys: dealer_public_keys,
            },
        }]
    );
}

#[test]
fn test_nonce_party_phase_names_a_certified_dealer_without_an_output() {
    let setup = TestSetup::new(6);
    let mgr = setup.create_manager(1);
    let outcome = MpcManager::finish_nonce_party_phase(
        &mgr,
        0,
        None,
        NoncePartyAdmission {
            certified: HashSet::from([setup.address(0), setup.address(2)]),
            local_skips: Vec::new(),
        },
        1,
        vec![setup.address(0)],
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        outcome.local_skips,
        [LocalSkip {
            dealer: setup.address(2),
            reason: LocalSkipReason::Unmaterialised,
        }]
    );
}

#[tokio::test(start_paused = true)]
async fn test_a_withheld_reply_is_noted_whatever_the_later_tries_return() {
    let tries = AtomicUsize::new(0);
    let (result, withheld) = retry_noting_a_withheld_reply(
        || {
            let reply = match tries.fetch_add(1, Ordering::Relaxed) {
                0 => ChannelError::ComplaintWithheld("first".into()),
                _ => ChannelError::ResponseTooLarge("later".into()),
            };
            async move { Err::<(), _>(reply) }
        },
        ComplaintTries::WithRetries,
    )
    .await;
    assert!(matches!(result, Err(ChannelError::ResponseTooLarge(_))));
    assert!(withheld);
    assert!(tries.load(Ordering::Relaxed) > 1);

    let withheld_then_answered = |tries: &AtomicUsize| {
        let outcome = match tries.fetch_add(1, Ordering::Relaxed) {
            0 => Err(ChannelError::ComplaintWithheld("first".into())),
            _ => Ok(7u8),
        };
        async move { outcome }
    };
    let tries = AtomicUsize::new(0);
    let (result, withheld) = retry_noting_a_withheld_reply(
        || withheld_then_answered(&tries),
        ComplaintTries::WithRetries,
    )
    .await;
    assert!(matches!(result, Ok(7)));
    assert!(withheld);

    let tries = AtomicUsize::new(0);
    let (result, withheld) =
        retry_noting_a_withheld_reply(|| withheld_then_answered(&tries), ComplaintTries::Once)
            .await;
    assert!(matches!(result, Err(ChannelError::ComplaintWithheld(_))));
    assert!(withheld);
    assert_eq!(tries.load(Ordering::Relaxed), 1);

    let (result, withheld) = retry_noting_a_withheld_reply(
        || async { Err::<(), _>(ChannelError::RequestFailed("refused".into())) },
        ComplaintTries::WithRetries,
    )
    .await;
    assert!(matches!(result, Err(ChannelError::RequestFailed(_))));
    assert!(!withheld);
}

#[test]
fn test_a_skipped_batchs_key_counts_must_add_up() {
    let withheld = |keys: usize| LocalSkip {
        dealer: Address::new([1; 32]),
        reason: LocalSkipReason::ComplaintWithheld {
            verified_public_keys: keys,
        },
    };
    let built = |keys: usize| batch_avss_avid::ReceiverOutput {
        my_shares: batch_avss_avid::SharesForNode { shares: vec![] },
        public_keys: vec![<G as fastcrypto::groups::GroupElement>::generator(); keys],
    };
    let adds_up = |outputs, local_skips| {
        NoncePartyOutcome {
            outputs,
            local_skips,
        }
        .skipped_only_over_withheld_complaints(3, 10)
    };

    assert!(adds_up(vec![built(10)], vec![withheld(20)]));
    assert!(adds_up(vec![], vec![withheld(10), withheld(20)]));
    assert!(!adds_up(vec![built(10)], vec![withheld(19)]));
    assert!(!adds_up(vec![built(10)], vec![withheld(21)]));
    assert!(!adds_up(vec![built(30)], vec![]));
    assert!(!adds_up(
        vec![built(10)],
        vec![
            withheld(20),
            LocalSkip {
                dealer: Address::new([2; 32]),
                reason: LocalSkipReason::NoOutput,
            },
        ],
    ));
}

#[test]
fn test_avid_voter_state_survives_restart() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let dealer_addr = setup.address(0);
    let mut dealer = setup.create_manager(0);
    let flow = dealer
        .prepare_avid_nonce_dealer_flow(batch_index, &mut rng)
        .unwrap();

    let voter_store = SharedMemoryStore::new();
    let mut voter = setup.create_manager_with_store(1, Arc::new(voter_store.clone()));
    let mut others: HashMap<usize, MpcManager> = [2, 3, 4, 5]
        .into_iter()
        .zip([2, 3, 4, 5].map(|i| setup.create_manager(i)))
        .collect();
    let mut confirm_sigs = vec![flow.my_signature.clone()];
    for i in [1usize, 2, 3, 4, 5] {
        let addr = setup.address(i);
        let (_, msg) = flow
            .recipient_messages
            .iter()
            .find(|(a, _)| *a == addr)
            .unwrap()
            .clone();
        let mgr = if i == 1 {
            &mut voter
        } else {
            others.get_mut(&i).unwrap()
        };
        let response = mgr
            .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg })
            .unwrap();
        confirm_sigs.push(MemberSignature::new(
            mgr.mpc_config.epoch,
            addr,
            response.signature,
        ));
    }
    let cert = |sigs: &[MemberSignature]| {
        let mut agg = setup
            .committee()
            .signature_aggregator(TEST_HASHI_ID, flow.confirm_target.clone());
        for sig in sigs {
            agg.add_signature(sig.clone()).unwrap();
        }
        agg.finish().unwrap()
    };

    let cert_a = cert(&confirm_sigs[..5]);
    let sigs_b: Vec<MemberSignature> = confirm_sigs[..4]
        .iter()
        .chain(confirm_sigs[5..].iter())
        .cloned()
        .collect();
    let cert_b = cert(&sigs_b);
    let dispersals_a = dealer
        .create_avid_nonce_dispersal_messages(&flow.builder, cert_a, batch_index)
        .unwrap();
    let dispersals_b = dealer
        .create_avid_nonce_dispersal_messages(&flow.builder, cert_b, batch_index)
        .unwrap();

    let mut vote_sigs = Vec::new();
    for i in [0usize, 1, 2, 3, 4] {
        let addr = setup.address(i);
        let (_, msg) = dispersals_a
            .iter()
            .find(|(a, _)| *a == addr)
            .unwrap()
            .clone();
        let mgr = match i {
            0 => &mut dealer,
            1 => &mut voter,
            _ => others.get_mut(&i).unwrap(),
        };
        let response = mgr
            .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg })
            .unwrap();
        vote_sigs.push(MemberSignature::new(
            mgr.mpc_config.epoch,
            addr,
            response.signature,
        ));
    }
    assert_eq!(
        vote_sigs.len() as u32,
        MpcManager::avid_vote_quorum(&voter.mpc_config.nodes, voter.mpc_config.max_faulty),
        "the fixture must supply a full W-f AvidVote quorum",
    );
    let (held_vote, held_echoes, _) = voter
        .avid_held_echoes
        .get(&(batch_index, dealer_addr))
        .unwrap()
        .as_ref()
        .clone();
    let echo_before = extract_echo_for(&held_echoes, setup.address(5));
    let vote_target = AvidVoteMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: hash_avid_vote(&held_vote),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote_target);
    for sig in vote_sigs {
        agg.add_signature(sig).unwrap();
    }
    let vote_cert = AvidCertificate::vote(
        TEST_HASHI_ID,
        agg.finish().unwrap(),
        held_vote.clone(),
        Arc::new(setup.committee().clone()),
    )
    .unwrap()
    .to_verified()
    .unwrap();

    let mut restarted = setup.create_manager_with_store(1, Arc::new(voter_store.clone()));
    assert!(restarted.avid_held_echoes.is_empty());

    assert_eq!(
        restarted.avid_local_material(
            batch_index,
            &dealer_addr,
            CertKind::AvidVote,
            &hash_avid_vote(&held_vote),
        ),
        LocalMaterial::Matches {
            expected_common: MessagesHash::from(held_vote.common_message_hash.digest)
        }
    );

    let request = RetrieveMessagesRequest {
        dealer: dealer_addr,
        protocol_type: ProtocolTypeIndicator::NonceGeneration,
        epoch: restarted.mpc_config.epoch,
        batch_index: Some(batch_index),
    };
    let response = restarted
        .handle_retrieve_messages_request(setup.address(5), &request)
        .unwrap();
    let Messages::AvidNonceRetrieval(bundle) = response.messages else {
        panic!("expected an AVID retrieval bundle");
    };
    let served_echo = bundle.echo.expect("pending recipient gets its echo");
    assert_eq!(
        bcs::to_bytes(&served_echo).unwrap(),
        bcs::to_bytes(&echo_before).unwrap()
    );
    assert_eq!(
        bcs::to_bytes(&bundle.avid_vote.unwrap()).unwrap(),
        bcs::to_bytes(&held_vote).unwrap()
    );

    let mut laggard = setup.create_manager(5);
    let receiver = laggard
        .create_avid_nonce_receiver(dealer_addr, batch_index)
        .unwrap();
    let mut verified = Vec::new();
    for (i, echo) in [(1usize, served_echo)]
        .into_iter()
        .chain([2, 3, 4].map(|i| {
            let (_, held, _) = others[&i]
                .avid_held_echoes
                .get(&(batch_index, dealer_addr))
                .unwrap()
                .as_ref()
                .clone();
            (i, extract_echo_for(&held, setup.address(5)))
        }))
    {
        verified.push(
            MpcManager::verify_avid_nonce_echo(
                &receiver,
                setup.committee().index_of(&setup.address(i)).unwrap() as PartyId,
                echo,
                &vote_cert,
            )
            .unwrap(),
        );
    }
    let common = restarted
        .get_avid_round_state(batch_index, &dealer_addr)
        .unwrap()
        .unwrap()
        .common
        .clone();
    let (outcome, _) = laggard
        .decode_avid_nonce_share(
            &receiver,
            dealer_addr,
            batch_index,
            common,
            &verified,
            &vote_cert,
            &mut rng,
        )
        .unwrap();
    assert!(matches!(
        outcome,
        batch_avss_avid::DecodeAndDecryptOutcome::Valid(..)
    ));

    let (_, msg_b) = dispersals_b
        .iter()
        .find(|(a, _)| *a == setup.address(1))
        .unwrap()
        .clone();
    let result = restarted
        .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg_b });
    assert!(
        matches!(
            result,
            Err(MpcError::InvalidMessage { ref reason, .. }) if reason.contains("different dispersal")
        ),
        "double-vote across restart must be rejected: {result:?}"
    );
}

#[test]
fn test_handle_avid_nonce_complaint_responds_and_gates() {
    let mut rng = rand::thread_rng();
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let victim = setup.address(5);
    // Corrupt round harvested at the unit level: confirmers 0..4 verify fine, the victim's
    // decode fails decryption, yielding a real AvssComplaint.
    let mut dealer_mgr = setup.create_manager(0);
    dealer_mgr.test_corrupt_shares_for = Some(victim);
    let flow = dealer_mgr
        .prepare_avid_nonce_dealer_flow(batch_index, &mut rng)
        .unwrap();
    let dealer_addr = setup.address(0);
    let mut confirmers: Vec<MpcManager> = Vec::new();
    let mut sigs = vec![flow.my_signature.clone()];
    for i in 1..5 {
        let addr = setup.address(i);
        let mut mgr = setup.create_manager(i);
        let (_, msg) = flow
            .recipient_messages
            .iter()
            .find(|(a, _)| *a == addr)
            .unwrap()
            .clone();
        let response = mgr
            .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg })
            .unwrap();
        sigs.push(MemberSignature::new(
            mgr.mpc_config.epoch,
            addr,
            response.signature,
        ));
        confirmers.push(mgr);
    }
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, flow.confirm_target.clone());
    for sig in &sigs {
        agg.add_signature(sig.clone()).unwrap();
    }
    let confirm_cert = agg.finish().unwrap();
    let dispersals = dealer_mgr
        .create_avid_nonce_dispersal_messages(&flow.builder, confirm_cert, batch_index)
        .unwrap();

    let mut vote_sigs = Vec::new();
    let mut echoes_for_victim = Vec::new();
    for (i, mgr) in confirmers.iter_mut().enumerate() {
        let addr = setup.address(i + 1);
        let (_, msg) = dispersals.iter().find(|(a, _)| *a == addr).unwrap().clone();
        let response = mgr
            .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg })
            .unwrap();
        vote_sigs.push(MemberSignature::new(
            mgr.mpc_config.epoch,
            addr,
            response.signature,
        ));
        let (_, held, _) = mgr
            .avid_held_echoes
            .get(&(batch_index, dealer_addr))
            .unwrap()
            .as_ref()
            .clone();
        echoes_for_victim.push((
            setup.committee().index_of(&addr).unwrap() as PartyId,
            extract_echo_for(&held, victim),
        ));
    }
    // The dealer also votes on its own dispersal, so the Vote cert reaches W − f.
    let (_, msg) = dispersals
        .iter()
        .find(|(a, _)| *a == dealer_addr)
        .unwrap()
        .clone();
    let response = dealer_mgr
        .handle_send_messages_request(dealer_addr, &SendMessagesRequest { messages: msg })
        .unwrap();
    vote_sigs.push(MemberSignature::new(
        dealer_mgr.mpc_config.epoch,
        dealer_addr,
        response.signature,
    ));
    assert_eq!(
        vote_sigs.len() as u32,
        MpcManager::avid_vote_quorum(
            &confirmers[0].mpc_config.nodes,
            confirmers[0].mpc_config.max_faulty,
        ),
        "the fixture must supply a full W-f AvidVote quorum",
    );
    let (held_vote, _, _) = confirmers[0]
        .avid_held_echoes
        .get(&(batch_index, dealer_addr))
        .unwrap()
        .as_ref()
        .clone();
    let vote_target = AvidVoteMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: hash_avid_vote(&held_vote),
        batch_index,
    };
    let mut agg = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote_target);
    for sig in vote_sigs {
        agg.add_signature(sig).unwrap();
    }
    let vote_cert = AvidCertificate::vote(
        TEST_HASHI_ID,
        agg.finish().unwrap(),
        held_vote,
        Arc::new(setup.committee().clone()),
    )
    .unwrap()
    .to_verified()
    .unwrap();

    let common = confirmers[0]
        .current_avid_round_state
        .get(&(batch_index, dealer_addr))
        .unwrap()
        .common
        .clone();
    let mut victim_mgr = setup.create_manager(5);
    let receiver = victim_mgr
        .create_avid_nonce_receiver(dealer_addr, batch_index)
        .unwrap();
    let verified: Vec<_> = echoes_for_victim
        .into_iter()
        .map(|(sender, echo)| {
            MpcManager::verify_avid_nonce_echo(&receiver, sender, echo, &vote_cert).unwrap()
        })
        .collect();
    let (outcome, _) = victim_mgr
        .decode_avid_nonce_share(
            &receiver,
            dealer_addr,
            batch_index,
            common,
            &verified,
            &vote_cert,
            &mut rng,
        )
        .unwrap();
    let batch_avss_avid::DecodeAndDecryptOutcome::InvalidDecryption(complaint) = outcome else {
        panic!("expected an InvalidDecryption complaint");
    };

    let request = ComplainRequest {
        dealer: dealer_addr,
        share_index: None,
        batch_index: Some(batch_index),
        complaint: ProtocolComplaint::AvidReveal(complaint.clone()),
        protocol_type: ProtocolTypeIndicator::NonceGeneration,
        epoch: setup.epoch(),
    };
    let responder = &mut confirmers[0];
    responder.current_avid_round_state.clear();
    let response = responder
        .handle_complain_request(victim, &request)
        .expect("responder answers from the store");
    assert!(matches!(
        response,
        ComplaintResponse::NonceGenerationAvid(_)
    ));
    assert!(
        !responder
            .identified_bad_nodes
            .contains(setup.epoch(), &victim)
    );

    let mut voteless = setup.create_manager(3);
    let result = voteless.handle_complain_request(victim, &request);
    assert!(
        matches!(
            result,
            Err(MpcError::ComplaintRefused(ComplaintRefusal::NoHeldVote))
        ),
        "{result:?}"
    );
    assert!(
        !voteless
            .identified_bad_nodes
            .contains(setup.epoch(), &victim)
    );

    let wrong_accuser = setup.address(2);
    let result = confirmers[1].handle_complain_request(wrong_accuser, &request);
    assert!(
        matches!(
            result,
            Err(MpcError::BadComplaint {
                reason: BadComplaint::RevealInvalid,
                ..
            })
        ),
        "a complaint from the wrong accuser must not be answered: {result:?}"
    );

    let (blame_vote, _, _) = confirmers[0]
        .avid_held_echoes
        .get(&(batch_index, dealer_addr))
        .unwrap()
        .as_ref()
        .clone();
    let blame_target = AvidVoteMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: hash_avid_vote(&blame_vote),
        batch_index,
    };
    let mut thin = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, blame_target.clone());
    thin.add_signature(setup.signing_keys[0].sign(
        TEST_HASHI_ID,
        setup.epoch(),
        setup.address(0),
        &blame_target,
    ))
    .unwrap();
    let blame_request = ComplainRequest {
        dealer: dealer_addr,
        share_index: None,
        batch_index: Some(batch_index),
        complaint: ProtocolComplaint::AvidBlame {
            complaint: batch_avss_avid::AvidComplaint {
                shards: BTreeMap::new(),
            },
            vote_cert: thin.finish().unwrap(),
        },
        protocol_type: ProtocolTypeIndicator::NonceGeneration,
        epoch: setup.epoch(),
    };

    let result = confirmers[1].handle_complain_request(victim, &blame_request);
    assert!(
        matches!(
            result,
            Err(MpcError::BadComplaint {
                reason: BadComplaint::CertificateInvalid,
                ..
            })
        ),
        "a blame complaint carrying a sub-quorum vote cert must be refused: {result:?}"
    );

    let unvoted_target = AvidVoteMessagesHash {
        dealer_address: dealer_addr,
        messages_hash: MessagesHash::from([7u8; 32]),
        batch_index,
    };
    let mut unvoted = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, unvoted_target.clone());
    for i in 0..6usize {
        unvoted
            .add_signature(setup.signing_keys[i].sign(
                TEST_HASHI_ID,
                setup.epoch(),
                setup.address(i),
                &unvoted_target,
            ))
            .unwrap();
    }
    let unvoted_request = ComplainRequest {
        complaint: ProtocolComplaint::AvidBlame {
            complaint: batch_avss_avid::AvidComplaint {
                shards: BTreeMap::new(),
            },
            vote_cert: unvoted.finish().unwrap(),
        },
        ..blame_request.clone()
    };
    let result = confirmers[2].handle_complain_request(setup.address(1), &unvoted_request);
    assert!(
        matches!(
            result,
            Err(MpcError::ComplaintRefused(
                ComplaintRefusal::VoteNotCertified
            ))
        ),
        "{result:?}"
    );
    assert!(
        !confirmers[2]
            .identified_bad_nodes
            .contains(setup.epoch(), &setup.address(1))
    );

    let mut full = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, blame_target.clone());
    for i in 0..6usize {
        full.add_signature(setup.signing_keys[i].sign(
            TEST_HASHI_ID,
            setup.epoch(),
            setup.address(i),
            &blame_target,
        ))
        .unwrap();
    }
    let full_blame_request = ComplainRequest {
        dealer: dealer_addr,
        share_index: None,
        batch_index: Some(batch_index),
        complaint: ProtocolComplaint::AvidBlame {
            complaint: batch_avss_avid::AvidComplaint {
                shards: BTreeMap::new(),
            },
            vote_cert: full.finish().unwrap(),
        },
        protocol_type: ProtocolTypeIndicator::NonceGeneration,
        epoch: setup.epoch(),
    };
    let result = confirmers[1].handle_complain_request(setup.address(3), &full_blame_request);
    assert!(
        matches!(
            result,
            Err(MpcError::BadComplaint {
                reason: BadComplaint::NotPendingRecipient,
                ..
            })
        ),
        "a full-quorum AvidVote cert must clear certificate verification; verifying it \
         in the legacy domain would reject every blame complaint: {result:?}"
    );
}

#[test]
fn test_prune_nonce_state_drops_old_avid_round_state() {
    let setup = TestSetup::new(5);
    let manager = setup.create_manager(0);
    let fake_dealer = setup.address(2);
    let state = crate::db::tests::create_test_avid_round_state();

    let manager = Arc::new(FairRwLock::new(manager));
    {
        let mut mgr = manager.write().unwrap();
        for b in [0u32, 1, 2] {
            mgr.current_avid_round_state
                .insert((b, fake_dealer), Arc::new(state.clone()));
        }
    }

    // cutoff = 3 - (PRUNE_KEEP_RECENT_BATCHES - 1) = 2, so batches < 2 are dropped.
    MpcManager::prune_nonce_state(&manager, 3);

    let mgr = manager.read().unwrap();
    assert!(
        !mgr.current_avid_round_state.contains_key(&(0, fake_dealer)),
        "batch 0 avid round state should be pruned"
    );
    assert!(
        !mgr.current_avid_round_state.contains_key(&(1, fake_dealer)),
        "batch 1 avid round state should be pruned"
    );
    assert!(
        mgr.current_avid_round_state.contains_key(&(2, fake_dealer)),
        "batch 2 avid round state should be retained (most recent before cutoff)"
    );
}

#[test]
fn test_handle_get_public_mpc_output_serves_current_and_previous() {
    let rotation_setup = RotationTestSetup::new();
    let (mut manager, output) = rotation_setup.create_receiver_with_completed_dkg(0);
    let current_epoch = manager.mpc_config.epoch;
    let previous_epoch = current_epoch - 1;

    let expected_public = PublicMpcOutput::from_mpc_output(&output);

    // Both slots empty: queries for N and N-1 get "not yet available".
    for epoch in [current_epoch, previous_epoch] {
        let err = manager
            .decoded_public_output(&GetPublicMpcOutputRequest { epoch })
            .unwrap_err();
        assert!(
            matches!(err, MpcError::NotFound(ref msg) if msg.contains("not yet available")),
            "epoch {epoch}: expected 'not yet available', got {err:?}",
        );
    }

    // Query for an out-of-range epoch with both slots empty.
    let err = manager
        .decoded_public_output(&GetPublicMpcOutputRequest {
            epoch: current_epoch + 1,
        })
        .unwrap_err();
    assert!(
        matches!(err, MpcError::NotFound(ref msg) if msg.contains("no DKG output for epoch")),
        "expected out-of-range NotFound, got {err:?}",
    );
    let err = manager
        .decoded_public_output(&GetPublicMpcOutputRequest {
            epoch: previous_epoch - 1,
        })
        .unwrap_err();
    assert!(
        matches!(err, MpcError::NotFound(ref msg) if msg.contains("no DKG output for epoch")),
        "expected out-of-range NotFound, got {err:?}",
    );

    // Set only previous_output: N-1 served, N still unavailable.
    manager.set_previous_output(output.clone());
    let response = manager
        .decoded_public_output(&GetPublicMpcOutputRequest {
            epoch: previous_epoch,
        })
        .unwrap();
    assert_eq!(response.output, expected_public);
    let err = manager
        .decoded_public_output(&GetPublicMpcOutputRequest {
            epoch: current_epoch,
        })
        .unwrap_err();
    assert!(
        matches!(err, MpcError::NotFound(ref msg) if msg.contains("not yet available")),
        "current epoch should still be unavailable, got {err:?}",
    );

    // Set current_output: N now served alongside N-1.
    manager.set_current_output(output.clone());
    let response = manager
        .decoded_public_output(&GetPublicMpcOutputRequest {
            epoch: current_epoch,
        })
        .unwrap();
    assert_eq!(response.output, expected_public);
    let response = manager
        .decoded_public_output(&GetPublicMpcOutputRequest {
            epoch: previous_epoch,
        })
        .unwrap();
    assert_eq!(response.output, expected_public);

    // Out-of-range requests still rejected.
    let err = manager
        .decoded_public_output(&GetPublicMpcOutputRequest {
            epoch: current_epoch + 1,
        })
        .unwrap_err();
    assert!(
        matches!(err, MpcError::NotFound(ref msg) if msg.contains("no DKG output for epoch")),
        "expected out-of-range NotFound, got {err:?}",
    );
}

fn make_jumped_committee_set(setup: &mut TestSetup, prev_epoch: u64) {
    let current_epoch = setup.committee_set.epoch();
    assert!(prev_epoch < current_epoch - 1, "use a real gap");

    let members = setup
        .committee_set
        .current_committee()
        .unwrap()
        .members()
        .to_vec();
    let prev_committee = Committee::new(
        members,
        prev_epoch,
        TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    );
    let committees = setup.committee_set.committees_mut();
    committees.retain(|&epoch, _| epoch == current_epoch);
    committees.insert(prev_epoch, prev_committee.into());
}

fn make_single_committee_set(setup: &mut TestSetup) {
    let current_epoch = setup.committee_set.epoch();
    setup
        .committee_set
        .committees_mut()
        .retain(|&epoch, _| epoch == current_epoch);
}

#[test]
fn test_mpc_manager_new_jumped_state_picks_actual_predecessor() {
    let mut setup = TestSetup::new(5);
    let current_epoch = setup.committee_set.epoch(); // 100
    let prev_epoch = current_epoch - 3; // 97; gap of 3, intermediate epochs absent.
    make_jumped_committee_set(&mut setup, prev_epoch);

    let manager = setup.create_manager(0);

    assert_eq!(
        manager.previous_epoch, prev_epoch,
        "constructor should resolve previous_epoch to the actual stored \
         predecessor (97), not current-1 (99)"
    );
    let prev_committee = manager
        .previous_committee
        .as_ref()
        .expect("previous_committee should be populated for a jumped state");
    assert_eq!(
        prev_committee.epoch(),
        prev_epoch,
        "previous_committee should be the committee at {prev_epoch}",
    );
}

#[test]
fn test_mpc_manager_new_post_initial_dkg_single_committee() {
    let mut setup = TestSetup::new(5);
    let current_epoch = setup.committee_set.epoch();
    make_single_committee_set(&mut setup);

    let manager = setup.create_manager(0);

    assert_eq!(
        manager.previous_epoch, current_epoch,
        "previous_epoch falls back to current when no predecessor is stored"
    );
    assert!(
        manager.previous_committee.is_none(),
        "previous_committee should be None when only one committee is stored"
    );
}

#[test]
fn test_handle_get_public_mpc_output_jumped_state_uses_previous_epoch() {
    let mut setup = TestSetup::new(5);
    let current_epoch = setup.committee_set.epoch();
    let prev_epoch = current_epoch - 3;
    make_jumped_committee_set(&mut setup, prev_epoch);

    let mut manager = setup.create_manager(0);
    assert_eq!(manager.previous_epoch, prev_epoch);

    let rotation_setup = RotationTestSetup::new();
    let (_, output) = rotation_setup.create_receiver_with_completed_dkg(0);
    manager.set_previous_output(output.clone());
    let expected_public = PublicMpcOutput::from_mpc_output(&output);

    let response = manager
        .decoded_public_output(&GetPublicMpcOutputRequest { epoch: prev_epoch })
        .expect("request for actual source epoch should succeed");
    assert_eq!(response.output, expected_public);

    let stale_epoch = current_epoch - 1;
    assert!(stale_epoch != prev_epoch, "test setup mistake");
    let err = manager
        .decoded_public_output(&GetPublicMpcOutputRequest { epoch: stale_epoch })
        .unwrap_err();
    assert!(
        matches!(err, MpcError::NotFound(ref msg) if msg.contains("no DKG output for epoch")),
        "request for stale current-1 should be rejected as out-of-range, got {err:?}",
    );
}

#[tokio::test]
async fn test_fetch_public_mpc_output_uses_previous_epoch() {
    let mut setup = TestSetup::new(5);
    let current_epoch = setup.committee_set.epoch();
    let prev_epoch = current_epoch - 3;
    make_jumped_committee_set(&mut setup, prev_epoch);

    let manager = setup.create_manager(0);
    assert_eq!(manager.previous_epoch, prev_epoch);
    assert!(manager.previous_committee.is_some());

    // Spy channel: captures the requested epoch and returns failure so the
    // function exits without needing a real quorum.
    use std::sync::Mutex;
    struct SpyChannel {
        captured: Arc<Mutex<Vec<u64>>>,
    }
    #[async_trait::async_trait]
    impl P2PChannel for SpyChannel {
        async fn send_messages(
            &self,
            _party: &Address,
            _request: &SendMessagesRequest,
        ) -> ChannelResult<SendMessagesResponse> {
            unimplemented!()
        }
        async fn retrieve_messages(
            &self,
            _party: &Address,
            _request: &RetrieveMessagesRequest,
        ) -> ChannelResult<proto::RetrieveMessagesResponse> {
            unimplemented!()
        }
        async fn complain(
            &self,
            _party: &Address,
            _request: &ComplainRequest,
            _response_limit: Option<usize>,
        ) -> ChannelResult<proto::ComplainResponse> {
            unimplemented!()
        }
        async fn get_public_mpc_output(
            &self,
            _party: &Address,
            request: &GetPublicMpcOutputRequest,
            _response_limit: usize,
        ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
            self.captured.lock().unwrap().push(request.epoch);
            Err(ChannelError::RequestFailed("spy".into()))
        }
        async fn get_partial_signatures(
            &self,
            _party: &Address,
            _request: &GetPartialSignaturesRequest,
        ) -> ChannelResult<GetPartialSignaturesResponse> {
            unimplemented!()
        }
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let spy = SpyChannel {
        captured: captured.clone(),
    };

    let mgr_arc = Arc::new(FairRwLock::new(manager));
    let _ =
        MpcManager::fetch_public_mpc_output_from_quorum(&mgr_arc, &spy, 1, &[], &test_metrics())
            .await;

    let captured = captured.lock().unwrap();
    assert!(
        !captured.is_empty(),
        "spy should have captured at least one request"
    );
    for epoch in captured.iter() {
        assert_eq!(
            *epoch, prev_epoch,
            "fetch should request the actual source epoch ({prev_epoch}), \
             not current-1; got {epoch}",
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_public_output_member_that_never_answers_is_timed_out_and_retried_once() {
    let mut setup = TestSetup::new(5);
    let current_epoch = setup.committee_set.epoch();
    make_jumped_committee_set(&mut setup, current_epoch - 3);
    let manager = setup.create_manager(0);
    let members = manager.previous_committee.as_ref().unwrap().members().len();
    let limit =
        public_output_response_limit(manager.previous_nodes.as_ref().unwrap().total_weight());

    struct SilentChannel {
        calls: Arc<std::sync::Mutex<HashMap<Address, Vec<usize>>>>,
    }
    #[async_trait::async_trait]
    impl P2PChannel for SilentChannel {
        async fn send_messages(
            &self,
            _party: &Address,
            _request: &SendMessagesRequest,
        ) -> ChannelResult<SendMessagesResponse> {
            unimplemented!()
        }
        async fn retrieve_messages(
            &self,
            _party: &Address,
            _request: &RetrieveMessagesRequest,
        ) -> ChannelResult<proto::RetrieveMessagesResponse> {
            unimplemented!()
        }
        async fn complain(
            &self,
            _party: &Address,
            _request: &ComplainRequest,
            _response_limit: Option<usize>,
        ) -> ChannelResult<proto::ComplainResponse> {
            unimplemented!()
        }
        async fn get_public_mpc_output(
            &self,
            party: &Address,
            _request: &GetPublicMpcOutputRequest,
            response_limit: usize,
        ) -> ChannelResult<proto::GetPublicMpcOutputResponse> {
            self.calls
                .lock()
                .unwrap()
                .entry(*party)
                .or_default()
                .push(response_limit);
            std::future::pending().await
        }
        async fn get_partial_signatures(
            &self,
            _party: &Address,
            _request: &GetPartialSignaturesRequest,
        ) -> ChannelResult<GetPartialSignaturesResponse> {
            unimplemented!()
        }
    }

    let calls = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let channel = SilentChannel {
        calls: calls.clone(),
    };
    let fetched = tokio::time::timeout(
        Duration::from_secs(120),
        MpcManager::fetch_public_mpc_output_from_quorum(
            &Arc::new(FairRwLock::new(manager)),
            &channel,
            1,
            &[],
            &test_metrics(),
        ),
    )
    .await
    .expect("the fetch waited on a member that never answers");

    assert!(
        matches!(fetched, Err(MpcError::NotEnoughApprovals { .. })),
        "{fetched:?}"
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), members);
    assert!(
        calls.values().all(|limits| *limits == [limit; 2]),
        "{calls:?}"
    );
}

#[test]
fn party_rejects_a_self_signed_cert() {
    let setup = TestSetup::new(4);
    let mut rng = rand::thread_rng();
    let dealer = setup.address(0);
    let dealer_manager = setup.create_manager(0);
    let messages = Messages::Dkg(dealer_manager.create_dealer_message(&mut rng));
    let self_signature = setup.signing_keys[0].sign(
        TEST_HASHI_ID,
        setup.epoch(),
        dealer,
        &DealerMessagesHash {
            dealer_address: dealer,
            messages_hash: messages.compute_hash(),
        },
    );
    let self_signed = CertificateV1::Dkg(
        create_test_certificate(setup.committee(), &messages, dealer, vec![self_signature])
            .unwrap(),
    );

    let party = setup.create_manager(1);
    let quorum = party.key_generation_cert_quorum(setup.epoch()).unwrap();
    assert_eq!(
        quorum,
        party.mpc_config.threshold as u32 + party.mpc_config.max_faulty as u32,
        "key-generation certs are gated at t+f, the quorum dealers form them at"
    );
    assert!(
        quorum > 1,
        "the fixture must have a quorum a lone dealer cannot reach"
    );
    let err = party
        .verify_certificate(self_signed)
        .expect_err("a lone signer is below t + f");
    assert!(
        matches!(err, MpcError::InvalidCertificate(_)),
        "unexpected error: {err:?}"
    );
}

#[test]
fn cert_verification_context_rejects_unknown_epochs() {
    let setup = TestSetup::new(4);
    let party = setup.create_manager(1);
    let epoch = setup.epoch();
    assert!(party.cert_verification_context(epoch).is_ok());
    assert!(party.cert_verification_context(epoch - 1).is_ok());
    assert!(
        party.cert_verification_context(epoch - 2).is_err(),
        "an epoch below previous must not be treated as previous"
    );
    assert!(party.cert_verification_context(epoch + 1).is_err());
}

#[test]
fn previous_epoch_certs_verify_against_previous_parameters() {
    let setup = TestSetup::new(4);
    let mut rng = rand::thread_rng();
    let dealer = setup.address(0);
    let messages = Messages::Dkg(setup.create_manager(0).create_dealer_message(&mut rng));
    let target = DealerMessagesHash {
        dealer_address: dealer,
        messages_hash: messages.compute_hash(),
    };
    let prev_epoch = setup.epoch() - 1;
    let prev_committee = setup
        .committee_set
        .committees()
        .get(&prev_epoch)
        .expect("TestSetup installs a previous committee")
        .clone();

    let party = setup.create_manager(1);
    let quorum = CertificateV1::Dkg(
        create_test_certificate(
            &prev_committee,
            &messages,
            dealer,
            (0..4)
                .map(|i| {
                    setup.signing_keys[i].sign(TEST_HASHI_ID, prev_epoch, setup.address(i), &target)
                })
                .collect(),
        )
        .unwrap(),
    );
    assert_eq!(
        quorum.epoch(),
        prev_epoch,
        "fixture must actually exercise the previous-epoch arm"
    );
    party
        .verify_certificate(quorum)
        .expect("a previous-epoch quorum cert must verify against the previous committee");

    let single = CertificateV1::Dkg(
        create_test_certificate(
            &prev_committee,
            &messages,
            dealer,
            vec![setup.signing_keys[0].sign(TEST_HASHI_ID, prev_epoch, setup.address(0), &target)],
        )
        .unwrap(),
    );
    assert_eq!(
        party.certificate_rejection_reason(&single),
        "weight",
        "and the previous epoch's quorum must still be enforced on that arm"
    );
}

#[test]
fn dealer_skip_weight_ignores_unverifiable_certs() {
    let setup = TestSetup::new(4);
    let mut rng = rand::thread_rng();
    let dealer = setup.address(0);
    let dealer_manager = setup.create_manager(0);
    let messages = Messages::Dkg(dealer_manager.create_dealer_message(&mut rng));
    let target = DealerMessagesHash {
        dealer_address: dealer,
        messages_hash: messages.compute_hash(),
    };

    let self_signed = CertificateV1::Dkg(
        create_test_certificate(
            setup.committee(),
            &messages,
            dealer,
            vec![setup.signing_keys[0].sign(TEST_HASHI_ID, setup.epoch(), dealer, &target)],
        )
        .unwrap(),
    );
    let quorum_signed = CertificateV1::Dkg(
        create_test_certificate(
            setup.committee(),
            &messages,
            dealer,
            (0..4)
                .map(|i| {
                    setup.signing_keys[i].sign(
                        TEST_HASHI_ID,
                        setup.epoch(),
                        setup.address(i),
                        &target,
                    )
                })
                .collect(),
        )
        .unwrap(),
    );

    let party = setup.create_manager(1);
    let (weights, rejected) = party.verified_dealer_weight(&[(dealer, self_signed)]);
    assert!(
        weights.is_empty(),
        "a self-signed cert must contribute no weight to the skip decision"
    );
    assert_eq!(
        rejected,
        [("dkg", "weight")],
        "and be reported as a weight failure, not a signature one"
    );
    let (weights, rejected) = party.verified_dealer_weight(&[(dealer, quorum_signed)]);
    assert_eq!(
        weights.len(),
        1,
        "a properly certified dealer must still count"
    );
    assert!(rejected.is_empty(), "and must not be reported as rejected");
}

#[tokio::test]
async fn self_signed_certs_do_not_suppress_the_dealer_phase() {
    let setup = setup_run_test();
    let threshold = setup.test_manager.read().unwrap().mpc_config.threshold;

    let mut self_signed = Vec::new();
    let mut unverified_weight = 0u16;
    for (idx, messages) in setup.dealer_messages.iter().enumerate() {
        let dealer_idx = idx + 1;
        let dealer = setup.setup.address(dealer_idx);
        let target = DealerMessagesHash {
            dealer_address: dealer,
            messages_hash: messages.compute_hash(),
        };
        let own = setup.setup.signing_keys[dealer_idx].sign(
            TEST_HASHI_ID,
            setup.setup.epoch(),
            dealer,
            &target,
        );
        let cert =
            create_test_certificate(setup.setup.committee(), messages, dealer, vec![own]).unwrap();
        self_signed.push((dealer, CertificateV1::Dkg(cert)));
        let party_id = setup.setup.committee().index_of(&dealer).unwrap() as u16;
        unverified_weight += setup
            .test_manager
            .read()
            .unwrap()
            .mpc_config
            .nodes
            .weight_of(party_id)
            .unwrap();
        if unverified_weight >= threshold {
            break;
        }
    }
    assert!(
        unverified_weight >= threshold,
        "fixture must be able to fake a skip: {unverified_weight} < {threshold}"
    );

    let mut mock_tob = MockOrderedBroadcastChannel::new(setup.certificates)
        .with_override_certified_dealers(self_signed);

    MpcManager::run_dkg(
        &setup.test_manager,
        &setup.mock_p2p,
        &mut mock_tob,
        &test_metrics(),
    )
    .await
    .unwrap();

    assert!(
        mock_tob.published_count() > 0,
        "self-signed certs must not convince the node to skip its dealer phase"
    );
}

#[tokio::test]
async fn party_phase_rejects_a_sub_quorum_cert() {
    let setup = setup_run_test();

    let sub_quorum: Vec<CertificateV1> = setup
        .dealer_messages
        .iter()
        .enumerate()
        .map(|(idx, messages)| {
            let dealer_idx = idx + 1;
            let dealer = setup.setup.address(dealer_idx);
            let target = DealerMessagesHash {
                dealer_address: dealer,
                messages_hash: messages.compute_hash(),
            };
            let own = setup.setup.signing_keys[dealer_idx].sign(
                TEST_HASHI_ID,
                setup.setup.epoch(),
                dealer,
                &target,
            );
            CertificateV1::Dkg(
                create_test_certificate(setup.setup.committee(), messages, dealer, vec![own])
                    .unwrap(),
            )
        })
        .collect();
    assert!(
        !sub_quorum.is_empty(),
        "fixture must feed the party phase something to reject"
    );

    let mut mock_tob =
        MockOrderedBroadcastChannel::new(sub_quorum).with_override_certified_dealers(vec![]);
    let metrics = test_metrics();

    let result = MpcManager::run_dkg(
        &setup.test_manager,
        &setup.mock_p2p,
        &mut mock_tob,
        &metrics,
    )
    .await;

    assert!(
        result.is_err(),
        "a party must not complete DKG on certificates no dealer could have published"
    );
    assert!(
        metrics
            .mpc_certs_rejected_total
            .with_label_values(&[MPC_LABEL_DKG, "weight"])
            .get()
            >= 1,
        "and must refuse them on weight, not merely fail to reach the threshold"
    );
}

#[tokio::test]
async fn recovery_drops_certs_the_live_path_would_reject() {
    let setup = TestSetup::new(4);
    let mut rng = rand::thread_rng();
    let dealer = setup.address(0);
    let dealer_manager = setup.create_manager(0);
    let messages = Messages::Dkg(dealer_manager.create_dealer_message(&mut rng));
    let target = DealerMessagesHash {
        dealer_address: dealer,
        messages_hash: messages.compute_hash(),
    };

    let self_signed = CertificateV1::Dkg(
        create_test_certificate(
            setup.committee(),
            &messages,
            dealer,
            vec![setup.signing_keys[0].sign(TEST_HASHI_ID, setup.epoch(), dealer, &target)],
        )
        .unwrap(),
    );
    let quorum_signed = CertificateV1::Dkg(
        create_test_certificate(
            setup.committee(),
            &messages,
            dealer,
            (0..4)
                .map(|i| {
                    setup.signing_keys[i].sign(
                        TEST_HASHI_ID,
                        setup.epoch(),
                        setup.address(i),
                        &target,
                    )
                })
                .collect(),
        )
        .unwrap(),
    );

    let mgr = Arc::new(FairRwLock::new(setup.create_manager(1)));
    let verified = crate::mpc::service::verify_fetched_certificates(
        &mgr,
        vec![self_signed, quorum_signed],
        &test_metrics(),
    )
    .await;

    assert_eq!(
        verified.len(),
        1,
        "recovery must keep only the quorum-signed cert"
    );
    assert!(matches!(verified[0].inner(), CertificateV1::Dkg(_)));
}

#[test]
fn send_messages_does_not_persist_a_dkg_dealing_from_outside_the_committee() {
    let setup = TestSetup::new(5);
    let mut rng = rand::thread_rng();
    let mut receiver = setup.create_manager(1);
    let request = SendMessagesRequest {
        messages: Messages::Dkg(setup.create_manager(0).create_dealer_message(&mut rng)),
    };
    let outsider = Address::new([0xAB; 32]);
    assert!(setup.committee().index_of(&outsider).is_none());

    let err = receiver
        .handle_send_messages_request(outsider, &request)
        .expect_err("a dealing from outside the committee must be rejected");
    assert!(
        format!("{err}").contains("Dealer not in committee"),
        "{err}"
    );
    assert!(
        receiver
            .public_messages_store
            .get_dealer_message(setup.epoch(), &outsider)
            .unwrap()
            .is_none()
    );
    assert!(!receiver.current_dkg_messages.contains_key(&outsider));
}

#[test]
fn try_sign_dkg_message_rejects_a_dealer_outside_the_committee() {
    let setup = TestSetup::new(5);
    let mut rng = rand::thread_rng();
    let mut signer = setup.create_manager(1);
    let messages = Messages::Dkg(setup.create_manager(0).create_dealer_message(&mut rng));
    let outsider = Address::new([0xAB; 32]);
    assert!(setup.committee().index_of(&outsider).is_none());

    let err = signer
        .try_sign_dkg_message(outsider, &messages)
        .expect_err("a dealer outside the committee must not get a signature");
    assert!(
        format!("{err}").contains("Dealer not in committee"),
        "{err}"
    );
}

#[test]
fn formation_and_acceptance_quorums_agree() {
    let setup = TestSetup::new(5);
    let mut rng = rand::thread_rng();
    let mut dealer = setup.create_manager(0);
    let messages = Messages::Dkg(dealer.create_dealer_message(&mut rng));
    let signature = dealer
        .try_sign_dkg_message(setup.address(0), &messages)
        .unwrap();

    let formation = dealer
        .build_dealer_flow_data(messages, Some(signature))
        .required_reduced_weight;
    let acceptance = dealer.key_generation_cert_quorum(setup.epoch()).unwrap();
    assert_eq!(
        formation, acceptance,
        "a dealer forming below the reader's quorum is excluded permanently"
    );
}

#[test]
fn reduced_weights_are_stable_for_a_fixed_committee() {
    const ALLOWED_DELTA: u16 = 1000;
    let setup = TestSetup::new(4);
    let stakes: [u64; 4] = [1000, 2500, 3000, 3500];
    let members: Vec<_> = setup
        .committee()
        .members()
        .iter()
        .zip(stakes)
        .map(|(m, stake)| {
            CommitteeMember::new(
                m.validator_address(),
                m.public_key().clone(),
                m.encryption_public_key().clone(),
                stake,
            )
        })
        .collect();
    let weighted: RuntimeCommittee = Committee::new(
        members,
        setup.epoch(),
        ALLOWED_DELTA,
        TEST_MAX_FAULTY_IN_BASIS_POINTS,
    )
    .into();

    let (nodes, threshold, max_faulty) =
        build_reduced_nodes(&weighted, TEST_WEIGHT_DIVISOR, TEST_CHAIN_ID).unwrap();

    let weights: Vec<u16> = nodes.iter().map(|n| n.weight).collect();
    assert_eq!(
        weights,
        vec![10, 25, 30, 35],
        "per-node reduced weights moved"
    );
    assert_eq!(nodes.total_weight(), 100, "W moved");
    assert_eq!(threshold, 31, "t moved");
    assert_eq!(max_faulty, 30, "f moved");
    assert!(
        u32::from(threshold) + u32::from(max_faulty) <= u32::from(nodes.total_weight()),
        "t + f must stay within W or no certificate can ever be formed"
    );
    assert!(
        u32::from(threshold) + 2 * u32::from(max_faulty) <= u32::from(nodes.total_weight()),
        "knapsack restores t + 2f <= W here, which prop_reduce violated on this fixture \
         (82 + 2*82 > 242). Recorded, not guaranteed: it still fails on real Sui weights."
    );
}

const GOLDEN_SUI_EPOCHS: [(&str, &str); 8] = [
    (
        "100",
        include_str!("golden_fixtures/sui_real_all_voting_power_epoch_100_details.txt"),
    ),
    (
        "200",
        include_str!("golden_fixtures/sui_real_all_voting_power_epoch_200_details.txt"),
    ),
    (
        "400",
        include_str!("golden_fixtures/sui_real_all_voting_power_epoch_400_details.txt"),
    ),
    (
        "800",
        include_str!("golden_fixtures/sui_real_all_voting_power_epoch_800_details.txt"),
    ),
    (
        "974",
        include_str!("golden_fixtures/sui_real_all_voting_power_epoch_974_details.txt"),
    ),
    (
        "1000",
        include_str!("golden_fixtures/sui_real_all_voting_power_epoch_1000_details.txt"),
    ),
    (
        "1100",
        include_str!("golden_fixtures/sui_real_all_voting_power_epoch_1100_details.txt"),
    ),
    (
        "1200",
        include_str!("golden_fixtures/sui_real_all_voting_power_epoch_1200_details.txt"),
    ),
];

const GOLDEN_CONFIG_GRID: [(u16, u16); 16] = [
    (3333, 0),
    (3333, 400),
    (3333, 800),
    (3333, 1200),
    (3000, 0),
    (3000, 400),
    (3000, 800),
    (3000, 1200),
    (2500, 0),
    (2500, 400),
    (2500, 800),
    (2500, 1200),
    (2000, 0),
    (2000, 400),
    (2000, 800),
    (2000, 1200),
];

const GOLDEN_SUBSET_CONFIGS: [(u16, u16); 4] = [(3333, 800), (3333, 0), (2500, 800), (2000, 1200)];

const GOLDEN_E2E_CONFIGS: [(u16, u16); 5] = [
    (3333, 800),
    (3333, 0),
    (2500, 800),
    (2000, 1200),
    (3000, 800),
];

const GOLDEN_E2E_DIVISOR: u16 = 100;

const GOLDEN_DEV_CHAIN_ID: &str = "testchain";

const GOLDEN_SYNTHETIC_CONFIGS: [(u16, u16); 4] = [(3333, 800), (3333, 0), (3333, 3332), (1, 0)];

#[derive(serde::Serialize)]
struct ReductionGolden {
    case: String,
    committee_weight: u64,
    divisor: u16,
    chain_id: &'static str,
    max_faulty_bps: u16,
    allowed_delta_bps: u16,
    outcome: ReductionGoldenOutcome,
}

#[derive(serde::Serialize)]
enum ReductionGoldenOutcome {
    Reduced {
        weights: String,
        total_weight: u16,
        threshold: u16,
        max_faulty: u16,
        share_ids_digest: String,
    },
    Error(&'static str),
}

fn golden_sui_weights(contents: &str) -> Vec<u64> {
    contents
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.rsplit(',').next().unwrap().trim().parse().unwrap())
        .collect()
}

fn golden_error_kind(error: &MpcError) -> &'static str {
    match error {
        MpcError::InvalidConfig(_) => "InvalidConfig",
        MpcError::InvalidThreshold(_) => "InvalidThreshold",
        MpcError::CryptoError(_) => "CryptoError",
        other => panic!("unexpected reduction error: {other:?}"),
    }
}

fn golden_committee(
    weights: &[u64],
    (max_faulty_bps, allowed_delta_bps): (u16, u16),
) -> RuntimeCommittee {
    let mut rng = rand::thread_rng();
    let signing_public_key = Bls12381PrivateKey::generate(&mut rng).public_key();
    let encryption_public_key = EncryptionPrivateKey::new(&mut rng).public_key();
    let members = weights
        .iter()
        .enumerate()
        .map(|(index, &weight)| {
            let mut address = [0u8; 32];
            address[30..].copy_from_slice(&(index as u16).to_be_bytes());
            CommitteeMember::new(
                Address::new(address),
                signing_public_key.clone(),
                encryption_public_key.clone(),
                weight,
            )
        })
        .collect();
    Committee::new(members, 1, allowed_delta_bps, max_faulty_bps).into()
}

fn golden_reduction(
    case: String,
    weights: &[u64],
    (max_faulty_bps, allowed_delta_bps): (u16, u16),
    divisor: u16,
    chain_id: &'static str,
) -> ReductionGolden {
    let committee = golden_committee(weights, (max_faulty_bps, allowed_delta_bps));
    let outcome = match build_reduced_nodes(&committee, divisor, chain_id) {
        Ok((nodes, threshold, max_faulty)) => {
            let share_ids: Vec<Vec<u16>> = (0..nodes.num_nodes())
                .map(|party| {
                    nodes
                        .share_ids_of(party as u16)
                        .unwrap()
                        .into_iter()
                        .map(|share| share.get())
                        .collect()
                })
                .collect();
            let digest = fastcrypto::hash::Sha256::digest(bcs::to_bytes(&share_ids).unwrap());
            ReductionGoldenOutcome::Reduced {
                weights: nodes
                    .iter()
                    .map(|node| node.weight.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                total_weight: nodes.total_weight(),
                threshold,
                max_faulty,
                share_ids_digest: hex::encode(&digest.digest[..8]),
            }
        }
        Err(error) => ReductionGoldenOutcome::Error(golden_error_kind(&error)),
    };
    ReductionGolden {
        case,
        committee_weight: weights.iter().sum(),
        divisor,
        chain_id,
        max_faulty_bps,
        allowed_delta_bps,
        outcome,
    }
}

struct GoldenInput {
    family: &'static str,
    case: String,
    weights: Vec<u64>,
    config: (u16, u16),
    divisor: u16,
    chain_id: &'static str,
}

fn golden_corpus() -> Vec<GoldenInput> {
    let mainnet = crate::constants::SUI_MAINNET_CHAIN_ID;
    let mut corpus = Vec::new();
    let mut push = |family, case, weights: &[u64], config, divisor, chain_id| {
        corpus.push(GoldenInput {
            family,
            case,
            weights: weights.to_vec(),
            config,
            divisor,
            chain_id,
        })
    };
    for (epoch, contents) in GOLDEN_SUI_EPOCHS {
        let weights = golden_sui_weights(contents);
        for config in GOLDEN_CONFIG_GRID {
            push(
                "sui_mainnet",
                format!("sui_epoch_{epoch}"),
                &weights,
                config,
                1,
                mainnet,
            );
        }
        for (subset, dropped) in [("keep_90", 9..10), ("keep_70", 7..10)] {
            let kept: Vec<u64> = weights
                .iter()
                .enumerate()
                .filter(|(index, _)| !dropped.contains(&(index % 10)))
                .map(|(_, &weight)| weight)
                .collect();
            for config in GOLDEN_SUBSET_CONFIGS {
                push(
                    "sui_mainnet_subsets",
                    format!("sui_epoch_{epoch}_{subset}"),
                    &kept,
                    config,
                    1,
                    mainnet,
                );
            }
        }
    }
    for members in 1..=100u64 {
        for config in [(3333, 800), (3333, 0)] {
            push(
                "equal_weights",
                format!("equal_{members}"),
                &vec![10_000 / members; members as usize],
                config,
                1,
                mainnet,
            );
        }
    }
    let e2e_shapes: [(&str, Vec<u64>); 6] = [
        ("e2e_1_node", vec![10_000]),
        ("e2e_3_nodes", vec![3334, 3333, 3333]),
        ("e2e_4_nodes", vec![2500; 4]),
        (
            "e2e_7_nodes",
            vec![1429, 1429, 1429, 1429, 1428, 1428, 1428],
        ),
        ("e2e_19_of_20_registered", vec![500; 19]),
        ("e2e_20_nodes", vec![500; 20]),
    ];
    for (shape, weights) in &e2e_shapes {
        for config in GOLDEN_E2E_CONFIGS {
            push(
                "dev",
                shape.to_string(),
                weights,
                config,
                GOLDEN_E2E_DIVISOR,
                GOLDEN_DEV_CHAIN_ID,
            );
        }
    }
    for (shape, weights) in &e2e_shapes {
        for config in GOLDEN_E2E_CONFIGS {
            push(
                "edge_cases",
                format!("{shape}_production"),
                weights,
                config,
                1,
                mainnet,
            );
        }
    }
    for (case, weights, config, divisor, chain_id) in [
        (
            "threshold_not_above_max_faulty",
            vec![1, 1, 1],
            (3333, 0),
            1,
            mainnet,
        ),
        (
            "below_production_floor",
            vec![10; 5],
            (3333, 800),
            1,
            mainnet,
        ),
        (
            "member_below_divisor",
            vec![40, 3000, 3000, 3960],
            (3333, 800),
            GOLDEN_E2E_DIVISOR,
            GOLDEN_DEV_CHAIN_ID,
        ),
        (
            "member_above_max_weight",
            vec![10_001, 1],
            (3333, 800),
            1,
            mainnet,
        ),
    ] {
        push(
            "edge_cases",
            case.to_string(),
            &weights,
            config,
            divisor,
            chain_id,
        );
    }
    let synthetic_shapes: [(&str, Vec<u64>); 6] = [
        ("whale_40pct", [vec![4000], vec![100; 60]].concat()),
        ("two_whales_33pct", [vec![3300; 2], vec![100; 34]].concat()),
        (
            "three_whales_32pct_and_dust",
            [vec![3200; 3], vec![1; 400]].concat(),
        ),
        ("equal_150", vec![66; 150]),
        ("near_equal_150", [vec![67; 100], vec![66; 50]].concat()),
        ("ones_at_floor", vec![1; 100]),
    ];
    for (shape, weights) in &synthetic_shapes {
        for config in GOLDEN_SYNTHETIC_CONFIGS {
            push("synthetic", shape.to_string(), weights, config, 1, mainnet);
        }
    }
    corpus
}

#[test]
fn weight_reduction_v1_goldens() {
    let mut families: BTreeMap<&str, Vec<ReductionGolden>> = BTreeMap::new();
    for input in golden_corpus() {
        families
            .entry(input.family)
            .or_default()
            .push(golden_reduction(
                input.case,
                &input.weights,
                input.config,
                input.divisor,
                input.chain_id,
            ));
    }

    insta::with_settings!({
        snapshot_path => "golden_snapshots",
        prepend_module_to_snapshot => false,
        omit_expression => true,
        description => "Append-only goldens of build_reduced_nodes: do not re-accept a mismatch.",
    }, {
        for (family, goldens) in &families {
            insta::assert_yaml_snapshot!(format!("weight_reduction_v1_{family}"), goldens);
        }
    });
}

#[test]
fn derived_thresholds_are_accepted_by_the_reducer() {
    for f_bps in [1000u16, 2000, 2500, 3000, 3333] {
        for stakes in [
            [1000u64, 2500, 3000, 3500],
            [2500, 2500, 2500, 2500],
            [100, 300, 600, 9000],
        ] {
            let setup = TestSetup::new(4);
            let members: Vec<_> = setup
                .committee()
                .members()
                .iter()
                .zip(stakes)
                .map(|(m, stake)| {
                    CommitteeMember::new(
                        m.validator_address(),
                        m.public_key().clone(),
                        m.encryption_public_key().clone(),
                        stake,
                    )
                })
                .collect();
            let committee: RuntimeCommittee = Committee::new(
                members,
                setup.epoch(),
                TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
                f_bps,
            )
            .into();
            build_reduced_nodes(&committee, TEST_WEIGHT_DIVISOR, TEST_CHAIN_ID).unwrap();
        }
    }
}

#[test]
fn an_underivable_previous_committee_does_not_block_startup() {
    let mut setup = TestSetup::new(4);
    let epoch = setup.epoch();
    let members = setup.committee().members().to_vec();
    let broken = Committee::with_config(
        members,
        epoch - 1,
        hashi_types::move_types::Config::from_entries(vec![(
            "mpc_max_faulty_in_basis_points".to_string(),
            hashi_types::move_types::ConfigValue::U64(5000),
        )]),
    );
    setup
        .committee_set
        .committees_mut()
        .insert(epoch - 1, broken.into());

    let manager = setup.create_manager(0);
    assert!(manager.previous_committee.is_none());
    assert!(manager.previous_nodes.is_none());
    assert!(manager.previous_reconfig_output_threshold.is_none());
    assert!(manager.previous_reconfig_output_max_faulty.is_none());
    assert!(manager.mpc_config.threshold > 0);
}

#[test]
fn a_committee_below_the_reduction_floor_is_rejected_not_panicked_on() {
    let setup = TestSetup::new(4);
    let members: Vec<_> = setup
        .committee()
        .members()
        .iter()
        .map(|m| {
            CommitteeMember::new(
                m.validator_address(),
                m.public_key().clone(),
                m.encryption_public_key().clone(),
                10,
            )
        })
        .collect();
    let committee: RuntimeCommittee = Committee::new(members, setup.epoch(), 0, 3333).into();
    let err = build_reduced_nodes(
        &committee,
        TEST_WEIGHT_DIVISOR,
        crate::constants::SUI_TESTNET_CHAIN_ID,
    )
    .unwrap_err();
    assert!(
        matches!(err, MpcError::InvalidConfig(ref m) if m.contains("below the reduction floor")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn derived_threshold_rejects_max_faulty_at_or_above_a_third() {
    for f_bps in [3334u16, 4000, 5000, 10000] {
        let setup = TestSetup::new(4);
        let members: Vec<_> = setup
            .committee()
            .members()
            .iter()
            .map(|m| {
                CommitteeMember::new(
                    m.validator_address(),
                    m.public_key().clone(),
                    m.encryption_public_key().clone(),
                    2500,
                )
            })
            .collect();
        let committee: RuntimeCommittee = Committee::new(
            members,
            setup.epoch(),
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            f_bps,
        )
        .into();
        let err = build_reduced_nodes(&committee, TEST_WEIGHT_DIVISOR, TEST_CHAIN_ID).unwrap_err();
        assert!(
            matches!(err, MpcError::InvalidThreshold(ref m) if m.contains("must exceed max_faulty")),
            "unexpected error for f_bps={f_bps}: {err:?}"
        );
    }
}

#[test]
fn an_inverted_faulty_bound_yields_an_unreachable_quorum() {
    assert_eq!(MpcManager::fail_closed_sub(10, 3), 7);
    assert_eq!(MpcManager::fail_closed_sub(10, 9), 1);
    assert_eq!(
        MpcManager::fail_closed_sub(10, 10),
        u32::MAX,
        "f == w must not yield a zero quorum"
    );
    assert_eq!(
        MpcManager::fail_closed_sub(1, 1),
        u32::MAX,
        "weight-1 committee"
    );
    assert_eq!(MpcManager::fail_closed_sub(10, 11), u32::MAX);
}

#[test]
fn a_dealer_outside_the_committee_does_not_self_quarantine() {
    let setup = TestSetup::new(4);
    let party = setup.create_manager(1);
    let outsider = Address::new([200u8; 32]);
    assert!(
        party.committee.index_of(&outsider).is_none(),
        "fixture must actually be outside the committee"
    );

    let err = MpcManager::certified_dealer_party_id(&party.committee, &outsider)
        .expect_err("an out-of-committee dealer must not resolve to a party id");
    assert!(
        !matches!(
            MpcManager::classify_reconstruction(Err(err)),
            Err(MpcOutputRecoveryOutcome::Suspicious(_))
        ),
        "a certificate naming a dealer outside the committee must not self-quarantine the node"
    );
}

#[test]
fn departing_rotation_dealer_is_verified_not_rejected() {
    let setup = TestSetup::new(4);
    let party = setup.create_manager(1);
    let mut rng = rand::thread_rng();

    let departed = Address::new([200u8; 32]);
    let messages = Messages::Dkg(setup.create_manager(0).create_dealer_message(&mut rng));
    let target = DealerMessagesHash {
        dealer_address: departed,
        messages_hash: messages.compute_hash(),
    };
    let cert = CertificateV1::Rotation(
        create_test_certificate(
            setup.committee(),
            &messages,
            departed,
            (0..4)
                .map(|i| {
                    setup.signing_keys[i].sign(
                        TEST_HASHI_ID,
                        setup.epoch(),
                        setup.address(i),
                        &target,
                    )
                })
                .collect(),
        )
        .unwrap(),
    );

    let (verified, rejected) = party.verified_dealer_weight(&[(departed, cert)]);
    assert!(
        verified.contains_key(&departed),
        "a quorum-signed cert must stay verified even when its dealer has no current weight"
    );
    assert_eq!(
        verified[&departed], 0,
        "and contribute no weight, rather than being dropped"
    );
    assert!(
        rejected.is_empty(),
        "and must not reach the metric that exists to surface Byzantine self-certification"
    );
}

#[test]
fn publish_outcome_labels_are_distinct_and_stable() {
    use ChannelError;

    let cases: [(ChannelError, &str); 7] = [
        (ChannelError::RequestFailed(String::new()), "request_failed"),
        (ChannelError::NotReady(String::new()), "not_ready"),
        (
            ChannelError::ClientNotFound(Address::ZERO),
            "client_not_found",
        ),
        (ChannelError::Timeout, "timeout"),
        (ChannelError::Superseded(String::new()), "superseded"),
        (ChannelError::Closed, "closed"),
        (ChannelError::Other(String::new()), "other"),
    ];

    for (err, expected) in &cases {
        assert_eq!(&publish_outcome_label(err), expected);
    }
}

#[tokio::test]
async fn test_publish_outcomes_are_counted_separately() {
    for (outcome, expected_label) in [
        (PublishOutcome::Diverged, "diverged"),
        (PublishOutcome::AlreadyPresent, "already_present"),
    ] {
        let num_validators = 5;
        let setup = TestSetup::new(num_validators);
        let test_manager = Arc::new(FairRwLock::new(setup.create_manager(0)));
        let other_managers: HashMap<_, _> = (1..num_validators)
            .map(|i| (setup.address(i), setup.create_manager(i)))
            .collect();
        let mock_p2p = MockP2PChannel::new(other_managers, setup.address(0));
        let mut mock_tob =
            MockOrderedBroadcastChannel::new(Vec::new()).with_publish_outcome(outcome);

        let metrics = test_metrics();
        let result =
            MpcManager::run_dkg_as_dealer(&test_manager, &mock_p2p, &mut mock_tob, &metrics).await;

        assert!(result.is_ok(), "{outcome:?} should not fail the dealer");
        assert_eq!(
            metrics
                .mpc_cert_publish_total
                .with_label_values(&[MPC_LABEL_DKG, expected_label])
                .get(),
            1,
            "{outcome:?} should count as {expected_label}",
        );
        assert_eq!(
            metrics
                .mpc_cert_publish_total
                .with_label_values(&[MPC_LABEL_DKG, "ok"])
                .get(),
            0,
            "{outcome:?} must not be counted as ok",
        );
    }
}

struct BlockingDealerMessageStore {
    message: avss::Message,
    entered: std::sync::mpsc::SyncSender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl PublicMessagesStore for BlockingDealerMessageStore {
    fn get_dealer_message(
        &self,
        _epoch: u64,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.entered.send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        Ok(Some(encoded(&self.message)))
    }

    fn list_all_dealer_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(Vec::new())
    }

    fn list_all_rotation_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(Vec::new())
    }

    fn store_dealer_message(
        &self,
        _epoch: u64,
        _dealer: &Address,
        _message: &avss::Message,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn store_rotation_messages(
        &self,
        _epoch: u64,
        _dealer: &Address,
        _messages: &RotationMessages,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn get_rotation_messages(
        &self,
        _epoch: u64,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn store_avid_round_state(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
        _state: &AvidRoundState,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn get_avid_round_state(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.entered.send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        Ok(None)
    }

    fn list_avid_round_states(&self, _batch_index: u32) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        Ok(Vec::new())
    }

    fn store_avid_held_echoes(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
        _held: &HeldAvidEchoes,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn get_avid_held_echoes(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn store_avid_dealer_builder(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _builder: &batch_avss_avid::AvssMessageBuilder,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn get_avid_dealer_builder(
        &self,
        _epoch: u64,
        _batch_index: u32,
    ) -> anyhow::Result<Option<batch_avss_avid::AvssMessageBuilder>> {
        Ok(None)
    }
}

#[test]
fn retrieve_messages_does_not_starve_the_runtime() {
    // One worker thread, so a handler that blocks it starves every other task.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let dealer_message = setup
        .create_manager(0)
        .create_dealer_message(&mut rand::thread_rng());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let manager = setup.create_manager_with_store(
        0,
        Arc::new(BlockingDealerMessageStore {
            message: dealer_message,
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
        }),
    );
    let epoch = manager.mpc_config.epoch;

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let service = crate::grpc::HttpService::new(hashi);

    let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
        epoch: Some(epoch),
        dealer: Some(setup.address(2).to_string()),
        protocol_type: Some(proto::MpcProtocolType::Dkg as i32),
        batch_index: None,
    });
    request.extensions_mut().insert(setup.address(1));

    let handler = rt.spawn(async move {
        use proto::mpc_service_server::MpcService;
        service.retrieve_messages(request).await
    });

    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("handler never reached the storage read");
    let (canary_tx, canary_rx) = std::sync::mpsc::channel();
    rt.spawn(async move {
        let _ = canary_tx.send(());
    });
    let polled = canary_rx.recv_timeout(Duration::from_secs(10));

    release_tx.send(()).unwrap();
    let response = rt.block_on(handler).unwrap();

    polled.expect("worker thread was blocked by the storage read");
    assert!(matches!(
        response.unwrap().into_inner().messages,
        Some(proto::retrieve_messages_response::Messages::DkgMessage(_))
    ));
}

fn output_with_key(public_key: G) -> MpcOutput {
    MpcOutput {
        public_key,
        key_shares: avss::SharesForNode { shares: vec![] },
        commitments: BTreeMap::new(),
        threshold: 1,
    }
}

#[test]
fn get_public_mpc_output_answers_while_the_mpc_write_lock_is_held() {
    use fastcrypto::groups::GroupElement;
    use fastcrypto_threshold::threshold_schnorr::S;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let manager = setup.create_manager(0);
    let epoch = manager.mpc_config.epoch;
    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_manager = hashi.mpc_manager().unwrap();
    let public_key = G::generator() * S::rand(&mut rand::thread_rng());
    mpc_manager
        .write()
        .unwrap()
        .set_current_output(output_with_key(public_key));
    let service = crate::grpc::HttpService::new(hashi);

    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    rt.spawn_blocking(move || {
        let _held = mpc_manager.write().unwrap();
        entered_tx.send(()).unwrap();
        let _ = release_rx.recv();
    });
    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

    let mut request = tonic::Request::new(proto::GetPublicMpcOutputRequest { epoch: Some(epoch) });
    request.extensions_mut().insert(setup.address(1));
    let (answered_tx, answered_rx) = std::sync::mpsc::channel();
    rt.spawn(async move {
        use proto::mpc_service_server::MpcService;
        let _ = answered_tx.send(service.get_public_mpc_output(request).await);
    });
    let response = answered_rx.recv_timeout(Duration::from_secs(10));
    release_tx.send(()).unwrap();

    let response = response
        .expect("the handler did not answer while the MPC write lock was held")
        .unwrap()
        .into_inner();
    let served = GetPublicMpcOutputResponse::try_from(&response).unwrap();
    assert_eq!(served.output.public_key, public_key);
}

#[test]
fn installs_keep_the_epochs_the_incoming_manager_serves() {
    use fastcrypto::groups::GroupElement;
    use fastcrypto_threshold::threshold_schnorr::S;
    let setup = TestSetup::new(4);
    let epoch = setup.epoch();
    let committee = |epoch: u64| {
        Committee::new(
            (0..4)
                .map(|i| {
                    CommitteeMember::new(
                        setup.address(i),
                        setup.signing_keys[i].public_key(),
                        setup.encryption_keys[i].public_key(),
                        1,
                    )
                })
                .collect(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        )
    };
    let manager = |current: u64, pending: Option<u64>, committees: &[u64], target: u64| {
        let mut committee_set = CommitteeSet::new(Address::ZERO, Address::ZERO);
        committee_set
            .set_epoch(current)
            .set_pending_epoch_change(pending)
            .set_committees(
                committees
                    .iter()
                    .map(|&epoch| (epoch, committee(epoch)))
                    .collect(),
            );
        MpcManager::new(
            setup.address(0),
            &committee_set,
            target,
            ProtocolType::Dkg,
            Some(setup.encryption_keys[0].clone()),
            None,
            Some(setup.signing_keys[0].duplicate()),
            Arc::new(InMemoryPublicMessagesStore::new()),
            TEST_CHAIN_ID,
            TEST_HASHI_ID,
            None,
            TEST_BATCH_SIZE_PER_WEIGHT,
            None,
            ComplaintResponsePolicy::AllowAll,
            &test_metrics(),
        )
        .unwrap()
    };
    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    let key = || G::generator() * S::rand(&mut rand::thread_rng());
    let served = |epoch: u64| {
        let shape = hashi.shape_params().unwrap();
        hashi
            .public_outputs()
            .lookup(epoch, shape.epoch(), shape.previous_epoch())
            .ok()
            .map(|response| {
                GetPublicMpcOutputResponse::try_from(&*response)
                    .unwrap()
                    .output
                    .public_key
            })
    };
    let set_outputs = |current: G, previous: G| {
        let installed = hashi.mpc_manager().unwrap();
        let mut installed = installed.write().unwrap();
        installed.set_current_output(output_with_key(current));
        installed.set_previous_output(output_with_key(previous));
    };

    let mut outgoing = manager(epoch, None, &[epoch - 1, epoch], epoch);
    let first = key();
    outgoing.set_current_output(output_with_key(first));
    hashi.set_mpc_manager(outgoing);
    hashi.set_mpc_manager(manager(
        epoch,
        Some(epoch + 1),
        &[epoch - 1, epoch, epoch + 1],
        epoch + 1,
    ));
    assert_eq!(served(epoch), Some(first));

    let (current, previous) = (key(), key());
    set_outputs(current, previous);
    assert_eq!(served(epoch), Some(previous));
    assert_eq!(served(epoch + 1), Some(current));

    hashi.set_mpc_manager(manager(
        epoch,
        Some(epoch + 1),
        &[epoch - 1, epoch, epoch + 1],
        epoch + 1,
    ));
    assert_eq!(served(epoch + 1), Some(current));
    assert_eq!(served(epoch), Some(previous));

    hashi.set_mpc_manager(manager(
        epoch,
        Some(epoch + 2),
        &[epoch - 1, epoch, epoch + 2],
        epoch + 2,
    ));
    assert_eq!(hashi.public_outputs().epochs(), [epoch]);
    assert_eq!(served(epoch), Some(previous));

    hashi.set_mpc_manager(manager(epoch + 3, Some(epoch + 3), &[epoch + 3], epoch + 3));
    let (current, previous) = (key(), key());
    set_outputs(current, previous);
    assert_eq!(served(epoch + 3), Some(current));

    hashi.set_mpc_manager(manager(epoch + 3, Some(epoch + 4), &[epoch + 4], epoch + 4));
    assert_eq!(served(epoch + 3), None);
}

#[test]
fn retrieve_messages_store_read_does_not_hold_the_manager_lock() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let dealer_message = setup
        .create_manager(0)
        .create_dealer_message(&mut rand::thread_rng());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let manager = setup.create_manager_with_store(
        0,
        Arc::new(BlockingDealerMessageStore {
            message: dealer_message,
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
        }),
    );
    let epoch = manager.mpc_config.epoch;

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let service = crate::grpc::HttpService::new(hashi);

    let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
        epoch: Some(epoch),
        dealer: Some(setup.address(2).to_string()),
        protocol_type: Some(proto::MpcProtocolType::Dkg as i32),
        batch_index: None,
    });
    request.extensions_mut().insert(setup.address(1));

    let handler = rt.spawn(async move {
        use proto::mpc_service_server::MpcService;
        service.retrieve_messages(request).await
    });

    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("handler never reached the storage read");
    let writable = mpc_lock.try_write().is_ok();

    release_tx.send(()).unwrap();
    let response = rt.block_on(handler).unwrap();

    assert!(
        writable,
        "manager write lock was held across the storage read"
    );
    assert!(matches!(
        response.unwrap().into_inner().messages,
        Some(proto::retrieve_messages_response::Messages::DkgMessage(_))
    ));
}

#[test]
fn a_non_members_retrieval_is_refused_without_waiting_for_the_mpc_lock() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let manager = setup.create_manager(0);
    let epoch = manager.mpc_config.epoch;

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let refused = hashi.metrics.mpc_rpc_caller_refused_total.clone();
    let service = crate::grpc::HttpService::new(hashi);

    let outsider = Address::new([0xee; 32]);
    let retrieve = |epoch: u64| {
        let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
            epoch: Some(epoch),
            dealer: Some(setup.address(2).to_string()),
            protocol_type: Some(proto::MpcProtocolType::Dkg as i32),
            batch_index: None,
        });
        request.extensions_mut().insert(outsider);
        let service = service.clone();
        rt.block_on(async move {
            use proto::mpc_service_server::MpcService;
            tokio::time::timeout(Duration::from_secs(5), service.retrieve_messages(request)).await
        })
    };

    let held = mpc_lock.write().unwrap();
    let not_member = retrieve(epoch);
    let unknown_epoch = retrieve(epoch + 1);
    drop(held);

    let not_member = not_member
        .expect("the membership refusal waited for the MPC lock")
        .unwrap_err();
    assert_eq!(not_member.code(), tonic::Code::PermissionDenied);
    let unknown_epoch = unknown_epoch
        .expect("the epoch refusal waited for the MPC lock")
        .unwrap_err();
    assert_eq!(unknown_epoch.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        refused
            .with_label_values(&["retrieve_messages", &outsider.to_string(), "not_member"])
            .get(),
        1
    );
}

#[test]
fn a_requester_over_its_store_read_permits_is_shed_and_others_are_admitted() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let dealer_message = setup
        .create_manager(0)
        .create_dealer_message(&mut rand::thread_rng());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let mut manager = setup.create_manager_with_store(
        0,
        Arc::new(BlockingDealerMessageStore {
            message: dealer_message.clone(),
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
        }),
    );
    let epoch = manager.mpc_config.epoch;
    manager
        .persist_and_cache_dkg_message(epoch, setup.address(0), &dealer_message)
        .unwrap();

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let metrics = hashi.metrics.clone();
    let service = crate::grpc::HttpService::new(hashi);
    let retrieve = |requester: Address, dealer: Address| {
        let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
            epoch: Some(epoch),
            dealer: Some(dealer.to_string()),
            protocol_type: Some(proto::MpcProtocolType::Dkg as i32),
            batch_index: None,
        });
        request.extensions_mut().insert(requester);
        let service = service.clone();
        rt.spawn(async move {
            use proto::mpc_service_server::MpcService;
            service.retrieve_messages(request).await
        })
    };
    let (requester, other, stored, cached) = (
        setup.address(1),
        setup.address(3),
        setup.address(2),
        setup.address(0),
    );

    let mut handlers: Vec<_> = (0..4)
        .map(|_| {
            let handler = retrieve(requester, stored);
            entered_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("a retrieval within the permits never reached the store");
            handler
        })
        .collect();
    let shed = rt
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), retrieve(requester, stored)).await
        })
        .expect("the retrieval over the permits reached the store")
        .unwrap()
        .unwrap_err();
    let from_memory = rt
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), retrieve(requester, cached)).await
        })
        .expect("a retrieval served from memory waited for a permit")
        .unwrap();
    handlers.push(retrieve(other, stored));
    let other_entered = entered_rx.recv_timeout(Duration::from_secs(10));
    for _ in 0..handlers.len() {
        release_tx.send(()).unwrap();
    }
    let responses: Vec<_> = handlers
        .into_iter()
        .map(|handler| rt.block_on(handler).unwrap())
        .collect();

    assert_eq!(shed.code(), tonic::Code::Unavailable);
    assert!(
        shed.message()
            .contains(crate::grpc::PEER_INFLIGHT_LIMIT_MSG),
        "{}",
        shed.message()
    );
    assert!(from_memory.is_ok(), "{from_memory:?}");
    other_entered.expect("another requester was refused a permit");
    assert!(responses.iter().all(Result::is_ok), "{responses:?}");
    let label = requester.to_string();
    assert_eq!(
        metrics
            .peer_store_reads_shed_total
            .with_label_values(&[&label])
            .get(),
        1
    );
    assert_eq!(
        metrics
            .peer_store_reads_max
            .with_label_values(&[&label])
            .get(),
        4
    );
}

#[test]
fn a_retrieval_abandoned_while_queued_on_the_manager_lock_never_reads_the_store() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let dealer_message = setup
        .create_manager(0)
        .create_dealer_message(&mut rand::thread_rng());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (_release_tx, release_rx) = std::sync::mpsc::channel();
    let manager = setup.create_manager_with_store(
        0,
        Arc::new(BlockingDealerMessageStore {
            message: dealer_message,
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
        }),
    );
    let epoch = manager.mpc_config.epoch;

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let metrics = hashi.metrics.clone();
    let service = crate::grpc::HttpService::new(hashi.clone());
    let requester = setup.address(1);
    let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
        epoch: Some(epoch),
        dealer: Some(setup.address(2).to_string()),
        protocol_type: Some(proto::MpcProtocolType::Dkg as i32),
        batch_index: None,
    });
    request.extensions_mut().insert(requester);
    let idle_refs = Arc::strong_count(&mpc_lock);
    let wait_for_refs = |refs: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&mpc_lock) != refs {
            assert!(
                std::time::Instant::now() < deadline,
                "manager refs never reached {refs}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    };

    let held = mpc_lock.write().unwrap();
    let handler = rt.spawn(async move {
        use proto::mpc_service_server::MpcService;
        service.retrieve_messages(request).await
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !mpc_lock.turnstile_held() {
        assert!(
            std::time::Instant::now() < deadline,
            "the retrieval never queued on the manager lock"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    handler.abort();
    assert!(rt.block_on(handler).unwrap_err().is_cancelled());
    drop(held);
    wait_for_refs(idle_refs);

    assert!(
        entered_rx.try_recv().is_err(),
        "the abandoned retrieval read the store"
    );
    assert_eq!(
        metrics
            .peer_store_reads_max
            .with_label_values(&[&requester.to_string()])
            .get(),
        0
    );
}

#[test]
fn stored_rows_refused_at_load_and_while_serving_are_counted() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let epoch = setup.epoch();
    let encs_count = 1 + usize::from(setup.dkg_config().threshold) * 33 + 64;
    let miscounted = |dealer: usize| {
        let honest = setup
            .create_manager(dealer)
            .create_dealer_message(&mut rand::thread_rng());
        let mut bytes = bcs::to_bytes(&honest).unwrap();
        bytes[encs_count] += 1;
        bytes.insert(bytes.len() - 96, 0);
        bcs::from_bytes::<avss::Message>(&bytes).unwrap()
    };

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    let metrics = hashi.metrics.clone();
    let store = Arc::new(InMemoryPublicMessagesStore::new());
    store
        .store_dealer_message(epoch, &setup.address(1), &miscounted(1))
        .unwrap();
    let manager = setup.create_manager_with_store_and_metrics(0, store.clone(), &metrics);
    let previous_epoch = manager.previous_epoch;
    store
        .store_dealer_message(previous_epoch, &setup.address(3), &miscounted(3))
        .unwrap();
    hashi.set_mpc_manager(manager);
    let service = crate::grpc::HttpService::new(hashi);
    let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
        epoch: Some(previous_epoch),
        dealer: Some(setup.address(3).to_string()),
        protocol_type: Some(proto::MpcProtocolType::Dkg as i32),
        batch_index: None,
    });
    request.extensions_mut().insert(setup.address(2));
    let served = rt
        .block_on(async {
            use proto::mpc_service_server::MpcService;
            service.retrieve_messages(request).await
        })
        .unwrap_err();

    assert_eq!(served.code(), tonic::Code::NotFound, "{}", served.message());
    let refused = |phase: &str| {
        let refused = metrics
            .mpc_stored_rows_refused_total
            .with_label_values(&["dkg", phase])
            .get();
        let first = metrics
            .mpc_stored_rows_refused_first_timestamp_seconds
            .with_label_values(&["dkg", phase])
            .get();
        (refused, first > 0)
    };
    assert_eq!(refused("load"), (1, true));
    assert_eq!(refused("serve"), (1, true));
    assert_eq!(metrics.mpc_committee_members.get(), 4);
}

#[test]
fn avid_retrieval_store_read_does_not_hold_the_manager_lock() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let dealer_message = setup
        .create_manager(0)
        .create_dealer_message(&mut rand::thread_rng());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let manager = setup.create_manager_with_store(
        0,
        Arc::new(BlockingDealerMessageStore {
            message: dealer_message,
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
        }),
    );
    let epoch = manager.mpc_config.epoch;

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let service = crate::grpc::HttpService::new(hashi);

    let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
        epoch: Some(epoch),
        dealer: Some(setup.address(2).to_string()),
        protocol_type: Some(proto::MpcProtocolType::NonceGeneration as i32),
        batch_index: Some(0),
    });
    request.extensions_mut().insert(setup.address(1));

    let handler = rt.spawn(async move {
        use proto::mpc_service_server::MpcService;
        service.retrieve_messages(request).await
    });

    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("handler never reached the AVID storage read");
    let writable = mpc_lock.try_write().is_ok();

    release_tx.send(()).unwrap();
    let _ = rt.block_on(handler).unwrap();

    assert!(
        writable,
        "manager write lock was held across the AVID storage read"
    );
}

#[test]
fn send_messages_count_checks_before_the_manager_lock() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let manager = setup.create_manager(0);
    let epoch = manager.mpc_config.epoch;
    let threshold = manager.mpc_config.threshold;
    let honest = bcs::to_bytes(
        &setup
            .create_manager(1)
            .create_dealer_message(&mut rand::thread_rng()),
    )
    .unwrap();
    let encs_count = 1 + usize::from(threshold) * 33 + 64;
    assert_eq!(
        (honest[0], honest[encs_count]),
        (threshold as u8, setup.num_validators() as u8)
    );
    let mut undecodable = honest.clone();
    undecodable[1..1 + 33].fill(0xff);
    assert!(bcs::from_bytes::<avss::Message>(&undecodable).is_err());
    let mut miscounted = undecodable.clone();
    miscounted[encs_count] += 1;
    miscounted.insert(miscounted.len() - 96, 0);
    let paddable: PaddableAvssMessage = bcs::from_bytes(&honest).unwrap();
    let honest_len = paddable.encs[2].len();
    let padded = bcs::to_bytes(&pad_ciphertext(&bcs::from_bytes(&honest).unwrap(), 2)).unwrap();
    stored_rows::check_dkg_message(&manager.shape_params(), epoch, &setup.address(1), &padded)
        .unwrap();

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let metrics = hashi.metrics.clone();
    let service = crate::grpc::HttpService::new(hashi);
    let send = |message: Vec<u8>| {
        let mut request = tonic::Request::new(proto::SendMessagesRequest {
            epoch: Some(epoch),
            messages: Some(proto::send_messages_request::Messages::DkgMessage(
                message.into(),
            )),
        });
        request.extensions_mut().insert(setup.address(1));
        let service = service.clone();
        rt.spawn(async move {
            use proto::mpc_service_server::MpcService;
            service.send_messages(request).await
        })
    };

    let held = mpc_lock.write().unwrap();
    let refusals = [miscounted, undecodable, padded].map(|message| {
        let handler = send(message);
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(10), handler).await })
    });
    drop(held);
    let [miscounted, undecodable, padded] = refusals.map(|refused| {
        refused
            .expect("the refusal waited for the manager lock")
            .unwrap()
            .unwrap_err()
    });
    assert_eq!(
        [miscounted.code(), undecodable.code(), padded.code()],
        [tonic::Code::InvalidArgument; 3]
    );
    assert!(
        miscounted.message().contains("ciphertext.encs"),
        "{}",
        miscounted.message()
    );
    assert!(
        undecodable.message().contains("dkg_message"),
        "{}",
        undecodable.message()
    );
    assert!(
        padded.message().contains(&format!(
            "ciphertext.encs: {} bytes, expected {honest_len}",
            honest_len + 1
        )),
        "{}",
        padded.message()
    );
    let sender = setup.address(1).to_string();
    assert_eq!(
        metrics
            .mpc_peer_refusals_total
            .with_label_values(&[&sender, "request"])
            .get(),
        3
    );
    assert!(
        metrics
            .mpc_peer_refusals_first_timestamp_seconds
            .with_label_values(&[&sender, "request"])
            .get()
            > 0
    );
    assert_eq!(
        ["count", "decode"].map(|reason| metrics
            .mpc_refusals_total
            .with_label_values(&["request", "send_messages", "dkg", reason])
            .get()),
        [2, 1]
    );

    let accepted = rt.block_on(send(honest)).unwrap();
    assert!(accepted.is_ok(), "{accepted:?}");

    let callers = [setup.address(1), Address::new([0xee; 32])];
    let refused = callers.map(|caller| {
        let mut empty = tonic::Request::new(proto::SendMessagesRequest {
            epoch: Some(epoch),
            messages: None,
        });
        empty.extensions_mut().insert(caller);
        rt.block_on(async {
            use proto::mpc_service_server::MpcService;
            service.send_messages(empty).await
        })
        .unwrap_err()
        .code()
    });
    assert_eq!(refused, [tonic::Code::InvalidArgument; 2]);
    assert_eq!(
        callers.map(|caller| metrics
            .mpc_peer_refusals_total
            .with_label_values(&[&caller.to_string(), "request"])
            .get()),
        [4, 0]
    );
}

#[test]
fn send_messages_with_no_payload_counts_a_departing_rotation_dealer_and_not_an_outsider() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let mut rotation_setup = RotationTestSetup::new();
    let (receiver, dkg_output) = rotation_setup.create_receiver_with_memory_store(0);
    let store = Arc::clone(&receiver.public_messages_store);
    let departing_idx = 4;
    let epoch = rotation_setup.shrink_to_next_epoch(departing_idx);
    let manager = rotation_setup.rotation_manager_at_target(0, dkg_output, store);
    let callers = [
        rotation_setup.setup.address(departing_idx),
        Address::new([0xee; 32]),
    ];

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let metrics = hashi.metrics.clone();
    let service = crate::grpc::HttpService::new(hashi);

    let refused = callers.map(|caller| {
        let mut empty = tonic::Request::new(proto::SendMessagesRequest {
            epoch: Some(epoch),
            messages: None,
        });
        empty.extensions_mut().insert(caller);
        rt.block_on(async {
            use proto::mpc_service_server::MpcService;
            service.send_messages(empty).await
        })
        .unwrap_err()
        .code()
    });
    assert_eq!(refused, [tonic::Code::InvalidArgument; 2]);
    assert_eq!(
        callers.map(|caller| metrics
            .mpc_peer_refusals_total
            .with_label_values(&[&caller.to_string(), "request"])
            .get()),
        [1, 0]
    );
    assert_eq!(
        metrics
            .mpc_refusals_total
            .with_label_values(&["request", "send_messages", "unspecified", "decode"])
            .get(),
        1
    );
}

#[test]
fn send_messages_refuses_a_wrong_length_avid_ciphertext_before_the_manager_lock() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::with_weights(&[2, 2, 1, 1, 1]);
    let batch_index = 1;
    let voter = 3;
    let voter_addr = setup.address(voter);
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 4]);
    let manager = setup.create_manager(voter);
    let nodes = &manager.mpc_config.nodes;
    assert_ne!(
        nodes.weight_of(0).unwrap(),
        nodes.weight_of(voter as u16).unwrap()
    );
    let epoch = manager.mpc_config.epoch;
    let addressed = |messages: &[(Address, Messages)]| {
        messages
            .iter()
            .find(|(addr, _)| *addr == voter_addr)
            .unwrap()
            .1
            .clone()
    };
    let honest_round_one = addressed(&fx.optimistic);
    let honest_dispersal = addressed(
        &fx.dealer
            .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
            .unwrap(),
    );
    let honest_len = extract_optimistic(&honest_round_one).ciphertext.0.len();
    let mut padded = extract_optimistic(&honest_round_one).clone();
    padded.ciphertext.0.push(0);
    let padded_dispersal = with_optimistic_message(&honest_dispersal, Some(padded.clone()));
    let padded_round_one = Messages::NonceGenerationAvid(AvidNonceMessage {
        batch_index,
        kind: AvidNonceMessageKind::Optimistic(padded),
    });

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let metrics = hashi.metrics.clone();
    let service = crate::grpc::HttpService::new(hashi);
    let send = |messages: Messages| {
        let mut request = tonic::Request::new(SendMessagesRequest { messages }.to_proto(epoch));
        request.extensions_mut().insert(fx.dealer_addr);
        let service = service.clone();
        rt.spawn(async move {
            use proto::mpc_service_server::MpcService;
            service.send_messages(request).await
        })
    };

    let held = mpc_lock.write().unwrap();
    let refusals = [padded_round_one, padded_dispersal].map(|messages| {
        let handler = send(messages);
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(10), handler).await })
    });
    drop(held);
    for refused in refusals {
        let refused = refused
            .expect("the refusal waited for the manager lock")
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        assert!(
            refused.message().contains(&format!(
                "ciphertext: {} bytes, expected {honest_len}",
                honest_len + 1
            )),
            "{}",
            refused.message()
        );
    }
    assert_eq!(
        metrics
            .mpc_peer_refusals_total
            .with_label_values(&[&fx.dealer_addr.to_string(), "request"])
            .get(),
        2
    );
    assert_eq!(
        metrics
            .mpc_refusals_total
            .with_label_values(&[
                "request",
                "send_messages",
                crate::metrics::MPC_LABEL_NONCE_GENERATION,
                "count",
            ])
            .get(),
        2
    );

    for messages in [honest_round_one, honest_dispersal] {
        let accepted = rt.block_on(send(messages)).unwrap();
        assert!(accepted.is_ok(), "{accepted:?}");
    }
}

#[test]
fn a_rotation_map_is_checked_before_the_manager_lock() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let mut rotation_setup = RotationTestSetup::new();
    let dealer = rotation_setup.setup.address(0);
    let completed_dkg = |index| {
        let (manager, output) = rotation_setup.create_receiver_with_memory_store(index);
        (output, Arc::clone(&manager.public_messages_store))
    };
    let (dealer_output, dealer_store) = completed_dkg(0);
    let (receiver_output, receiver_store) = completed_dkg(2);
    rotation_setup.shrink_to_next_epoch(3);
    let messages = Messages::Rotation(
        rotation_setup
            .rotation_manager_at_target(0, dealer_output.clone(), dealer_store)
            .create_rotation_messages(&dealer_output, &mut rand::thread_rng()),
    );
    let receiver = rotation_setup.rotation_manager_at_target(2, receiver_output, receiver_store);
    let epoch = receiver.mpc_config.epoch;
    let Some(proto::send_messages_request::Messages::RotationMessages(honest)) =
        SendMessagesRequest { messages }.to_proto(epoch).messages
    else {
        unreachable!()
    };
    let honest = honest.iter().collect::<Result<Vec<_>, _>>().unwrap();
    let mut unowned_first = honest.clone();
    unowned_first[0].0 = u16::MAX.into();
    let mut duplicated = honest.clone();
    duplicated.last_mut().unwrap().0 = honest[0].0;
    let mut oversized = honest.clone();
    oversized.push((u16::MAX.into(), honest[0].1.clone()));
    let entry = honest[0].1.value.as_deref().unwrap();
    let paddable: PaddableAvssMessage = bcs::from_bytes(entry).unwrap();
    let honest_len = paddable.encs[1].len();
    let mut padded = honest.clone();
    padded[0].1 = bcs::to_bytes(&pad_ciphertext(&bcs::from_bytes(entry).unwrap(), 1))
        .unwrap()
        .into();

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(receiver);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let service = crate::grpc::HttpService::new(hashi);
    let send = |map: proto::RotationMessages| {
        let wire = prost::Message::encode_to_vec(&proto::SendMessagesRequest {
            epoch: Some(epoch),
            messages: Some(proto::send_messages_request::Messages::RotationMessages(
                map,
            )),
        });
        let mut request = tonic::Request::new(
            <proto::SendMessagesRequest as prost::Message>::decode(wire.as_slice()).unwrap(),
        );
        request.extensions_mut().insert(dealer);
        let service = service.clone();
        rt.spawn(async move {
            use proto::mpc_service_server::MpcService;
            service.send_messages(request).await
        })
    };

    let held = mpc_lock.write().unwrap();
    for (entries, reason) in [
        (
            unowned_first,
            "rotation_messages: share index 65535 is zero or not owned by the dealer".to_string(),
        ),
        (
            duplicated,
            format!(
                "rotation_messages: share index {} appears more than once",
                honest[0].0
            ),
        ),
        (
            oversized,
            format!(
                "rotation_messages: {} entries, at most {} allowed",
                honest.len() + 1,
                honest.len()
            ),
        ),
        (
            padded,
            format!(
                "ciphertext.encs: {} bytes, expected {honest_len}",
                honest_len + 1
            ),
        ),
    ] {
        let handler = send(entries.into_iter().collect());
        let refused = rt
            .block_on(async { tokio::time::timeout(Duration::from_secs(10), handler).await })
            .expect("the refusal waited for the manager lock")
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        assert!(
            refused
                .message()
                .contains(&format!("count check: {reason}")),
            "{}",
            refused.message()
        );
    }
    drop(held);

    let accepted = rt.block_on(send(honest.into_iter().collect())).unwrap();
    assert!(accepted.is_ok(), "{accepted:?}");
}

#[test]
fn complain_admits_a_zero_weight_member_and_refuses_a_non_member() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let (dealer, _, complaint) =
        create_dealer_message_and_complaint(&setup, &mut rand::thread_rng());
    let mut manager = setup.create_manager(2);
    let zero_weighted = manager
        .mpc_config
        .nodes
        .iter()
        .map(|n| Node {
            id: n.id,
            pk: n.pk.clone(),
            weight: if n.id == 1 { 0 } else { n.weight },
        })
        .collect::<Vec<_>>();
    manager.mpc_config.nodes = Nodes::new(zero_weighted).unwrap();
    let request = ComplainRequest {
        epoch: manager.mpc_config.epoch,
        protocol_type: ProtocolTypeIndicator::Dkg,
        dealer,
        batch_index: None,
        share_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
    };

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let refused = hashi.metrics.mpc_rpc_caller_refused_total.clone();
    let service = crate::grpc::HttpService::new(hashi);
    let complain = |caller: Address| {
        let mut proto_request = tonic::Request::new(request.to_proto());
        proto_request.extensions_mut().insert(caller);
        let service = service.clone();
        rt.block_on(async move {
            use proto::mpc_service_server::MpcService;
            service.complain(proto_request).await
        })
    };

    let zero_weight = complain(setup.address(1)).unwrap_err();
    assert_eq!(
        zero_weight.code(),
        tonic::Code::NotFound,
        "{}",
        zero_weight.message()
    );
    let outsider = Address::new([0xee; 32]);
    let refusal = complain(outsider).unwrap_err();
    assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
    assert_eq!(
        refused
            .with_label_values(&["complain", &outsider.to_string(), "not_member"])
            .get(),
        1
    );
}

#[test]
fn a_callers_third_concurrent_write_waits_for_one_of_its_two_lock_runs() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let (dealer, _, complaint) =
        create_dealer_message_and_complaint(&setup, &mut rand::thread_rng());
    let manager = setup.create_manager(2);
    let epoch = manager.mpc_config.epoch;
    let request = ComplainRequest {
        epoch,
        protocol_type: ProtocolTypeIndicator::Dkg,
        dealer,
        batch_index: None,
        share_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
    };

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let metrics = hashi.metrics.clone();
    let service = crate::grpc::HttpService::new(hashi);
    let complain = |caller: Address| {
        let mut proto_request = tonic::Request::new(request.to_proto());
        proto_request.extensions_mut().insert(caller);
        let service = service.clone();
        rt.spawn(async move {
            use proto::mpc_service_server::MpcService;
            service.complain(proto_request).await
        })
    };
    let send_nothing = |caller: Address| {
        let mut request = tonic::Request::new(proto::SendMessagesRequest {
            epoch: Some(epoch),
            messages: None,
        });
        request.extensions_mut().insert(caller);
        let service = service.clone();
        rt.spawn(async move {
            use proto::mpc_service_server::MpcService;
            service.send_messages(request).await
        })
    };
    let idle_refs = Arc::strong_count(&mpc_lock);
    let wait_for_refs = |refs: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&mpc_lock) != refs {
            assert!(
                std::time::Instant::now() < deadline,
                "manager refs never reached {refs}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let (flooder, other) = (setup.address(1), setup.address(3));

    let held = mpc_lock.write().unwrap();
    let mut running: Vec<_> = (0..2).map(|_| complain(flooder)).collect();
    wait_for_refs(idle_refs + 2);
    let third = send_nothing(flooder);
    running[0].abort();
    std::thread::sleep(Duration::from_millis(200));
    let third_waited = !third.is_finished() && Arc::strong_count(&mpc_lock) == idle_refs + 2;
    let other_caller = complain(other);
    wait_for_refs(idle_refs + 3);
    drop(held);
    let aborted = rt.block_on(running.remove(0)).unwrap_err();
    let complaints: Vec<_> = running
        .into_iter()
        .chain([other_caller])
        .map(|handler| rt.block_on(handler).unwrap())
        .collect();
    let third = rt.block_on(third).unwrap();
    wait_for_refs(idle_refs);

    assert!(
        third_waited,
        "a third write ran while its caller's two runs were busy"
    );
    assert!(aborted.is_cancelled());
    assert!(
        complaints.iter().all(|response| response
            .as_ref()
            .is_err_and(|status| status.code() == tonic::Code::NotFound)),
        "{complaints:?}"
    );
    assert_eq!(third.unwrap_err().code(), tonic::Code::InvalidArgument);
    assert!(
        metrics
            .peer_mpc_lock_seconds_total
            .with_label_values(&[&flooder.to_string()])
            .get()
            > 0.0
    );
}

#[test]
fn a_flagged_callers_nonce_complaints_are_refused_before_its_permits() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let (dkg_dealer, _, dkg_complaint) =
        create_dealer_message_and_complaint(&setup, &mut rand::thread_rng());
    let manager = setup.create_manager(2);
    let epoch = manager.mpc_config.epoch;
    let caller = setup.address(1);
    let nonce_dealer = setup.address(3);
    let vote_target = AvidVoteMessagesHash {
        dealer_address: nonce_dealer,
        messages_hash: MessagesHash::from([7u8; 32]),
        batch_index: 0,
    };
    let mut aggregator = setup
        .committee()
        .signature_aggregator(TEST_HASHI_ID, vote_target.clone());
    for i in 0..4 {
        aggregator
            .add_signature(setup.signing_keys[i].sign(
                TEST_HASHI_ID,
                epoch,
                setup.address(i),
                &vote_target,
            ))
            .unwrap();
    }
    let vote_cert = aggregator.finish().unwrap();
    let blame = |dealer: Address, batch_index: u32| ComplainRequest {
        epoch,
        protocol_type: ProtocolTypeIndicator::NonceGeneration,
        dealer,
        batch_index: Some(batch_index),
        share_index: None,
        complaint: ProtocolComplaint::AvidBlame {
            complaint: batch_avss_avid::AvidComplaint {
                shards: BTreeMap::new(),
            },
            vote_cert: vote_cert.clone(),
        },
    };
    let dkg = ComplainRequest {
        epoch,
        protocol_type: ProtocolTypeIndicator::Dkg,
        dealer: dkg_dealer,
        batch_index: None,
        share_index: None,
        complaint: ProtocolComplaint::Avss(dkg_complaint),
    };

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let metrics = hashi.metrics.clone();
    let service = crate::grpc::HttpService::new(hashi.clone());
    let complain = |request: &ComplainRequest| {
        let mut proto_request = tonic::Request::new(request.to_proto());
        proto_request.extensions_mut().insert(caller);
        let service = service.clone();
        rt.spawn(async move {
            use proto::mpc_service_server::MpcService;
            service.complain(proto_request).await
        })
    };
    let idle_refs = Arc::strong_count(&mpc_lock);
    let wait_for_refs = |refs: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&mpc_lock) != refs {
            assert!(
                std::time::Instant::now() < deadline,
                "manager refs never reached {refs}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    };

    let mismatched = rt
        .block_on(complain(&blame(nonce_dealer, 1)))
        .unwrap()
        .unwrap_err();
    hashi.set_mpc_manager(setup.create_manager(2));
    let reinstalled = mpc_lock
        .write()
        .unwrap()
        .handle_complain_request(caller, &blame(nonce_dealer, 0));
    let held = mpc_lock.write().unwrap();
    let dkg_runs: Vec<_> = (0..2).map(|_| complain(&dkg)).collect();
    wait_for_refs(idle_refs + 2);
    let refused: Vec<_> = [blame(nonce_dealer, 0), blame(caller, 0)]
        .iter()
        .map(|request| {
            let run = complain(request);
            rt.block_on(async { tokio::time::timeout(Duration::from_secs(10), run).await })
                .expect("a refused complaint must not wait for a permit")
                .unwrap()
                .unwrap_err()
                .code()
        })
        .collect();
    drop(held);
    let dkg_codes: Vec<_> = dkg_runs
        .into_iter()
        .map(|run| rt.block_on(run).unwrap().unwrap_err().code())
        .collect();

    assert_eq!(
        mismatched.code(),
        tonic::Code::InvalidArgument,
        "{}",
        mismatched.message()
    );
    assert_eq!(
        metrics
            .mpc_complaint_callers_flagged_total
            .with_label_values(&[&caller.to_string(), "certificate_mismatch"])
            .get(),
        1
    );
    assert!(
        matches!(
            reinstalled,
            Err(MpcError::ComplaintRefused(ComplaintRefusal::Flagged))
        ),
        "{reinstalled:?}"
    );
    assert_eq!(refused, [tonic::Code::PermissionDenied; 2]);
    for reason in ["flagged", "own_dealing"] {
        assert_eq!(
            metrics
                .mpc_complaints_refused_total
                .with_label_values(&[&caller.to_string(), reason])
                .get(),
            1,
            "{reason}"
        );
    }
    assert_eq!(dkg_codes, [tonic::Code::NotFound; 2]);
}

#[test]
fn a_callers_fifth_concurrent_retrieval_waits_for_one_of_its_four_lock_runs() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let mut manager = setup.create_manager(0);
    let epoch = manager.mpc_config.epoch;
    let cached = setup.address(0);
    let dealer_message = manager.create_dealer_message(&mut rand::thread_rng());
    manager
        .persist_and_cache_dkg_message(epoch, cached, &dealer_message)
        .unwrap();

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let service = crate::grpc::HttpService::new(hashi);
    let retrieve = |requester: Address| {
        let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
            epoch: Some(epoch),
            dealer: Some(cached.to_string()),
            protocol_type: Some(proto::MpcProtocolType::Dkg as i32),
            batch_index: None,
        });
        request.extensions_mut().insert(requester);
        let service = service.clone();
        rt.spawn(async move {
            use proto::mpc_service_server::MpcService;
            service.retrieve_messages(request).await
        })
    };
    let idle_refs = Arc::strong_count(&mpc_lock);
    let wait_for_refs = |refs: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&mpc_lock) != refs {
            assert!(
                std::time::Instant::now() < deadline,
                "manager refs never reached {refs}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let (requester, other) = (setup.address(1), setup.address(3));

    let held = mpc_lock.write().unwrap();
    let mut handlers: Vec<_> = (0..4).map(|_| retrieve(requester)).collect();
    wait_for_refs(idle_refs + 4);
    handlers.push(retrieve(requester));
    std::thread::sleep(Duration::from_millis(200));
    let fifth_waited = Arc::strong_count(&mpc_lock) == idle_refs + 4;
    handlers.push(retrieve(other));
    wait_for_refs(idle_refs + 5);
    drop(held);
    let responses: Vec<_> = handlers
        .into_iter()
        .map(|handler| rt.block_on(handler).unwrap())
        .collect();
    wait_for_refs(idle_refs);

    assert!(
        fifth_waited,
        "a fifth retrieval ran while its caller's four runs were busy"
    );
    assert!(responses.iter().all(Result::is_ok), "{responses:?}");
}

#[test]
fn a_member_flooding_complaints_does_not_starve_the_mpc_loops_reads() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    let setup = TestSetup::new(4);
    let (dealer, messages, complaint) =
        create_dealer_message_and_complaint(&setup, &mut rand::thread_rng());
    let Messages::Dkg(message) = messages else {
        unreachable!()
    };
    let mut manager = setup.create_manager(2);
    let epoch = manager.mpc_config.epoch;
    manager
        .persist_and_cache_dkg_message(epoch, dealer, &message)
        .unwrap();
    let request = ComplainRequest {
        epoch,
        protocol_type: ProtocolTypeIndicator::Dkg,
        dealer,
        batch_index: None,
        share_index: None,
        complaint: ProtocolComplaint::Avss(complaint),
    }
    .to_proto();

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(manager);
    let mpc_lock = hashi.mpc_manager().unwrap();
    let service = crate::grpc::HttpService::new(hashi);
    let flooder = setup.address(1);
    let flooding = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flood: Vec<_> = (0..64)
        .map(|_| {
            let (service, request, flooding) = (service.clone(), request.clone(), flooding.clone());
            rt.spawn(async move {
                use proto::mpc_service_server::MpcService;
                while flooding.load(std::sync::atomic::Ordering::Relaxed) {
                    let mut call = tonic::Request::new(request.clone());
                    call.extensions_mut().insert(flooder);
                    let _ = service.complain(call).await;
                }
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));

    let (reads_done, reads_finished) = std::sync::mpsc::channel();
    let reader = {
        let mpc_lock = mpc_lock.clone();
        std::thread::spawn(move || {
            for _ in 0..20 {
                drop(mpc_lock.read().unwrap());
            }
            reads_done.send(()).unwrap();
        })
    };
    let reads = reads_finished.recv_timeout(Duration::from_secs(30));
    flooding.store(false, std::sync::atomic::Ordering::Relaxed);
    for handler in flood {
        rt.block_on(handler).unwrap();
    }
    reader.join().unwrap();

    assert!(
        reads.is_ok(),
        "the MPC loop's reads starved behind the flood"
    );
}

#[test]
fn a_stored_row_that_fails_the_count_check_is_skipped_and_never_decoded() {
    let setup = TestSetup::new(4);
    let epoch = setup.epoch();
    let dealer = setup.address(1);
    let honest = setup
        .create_manager(1)
        .create_dealer_message(&mut rand::thread_rng());
    let encs_count = 1 + usize::from(setup.dkg_config().threshold) * 33 + 64;
    let mut miscounted = bcs::to_bytes(&honest).unwrap();
    miscounted[encs_count] += 1;
    miscounted.insert(miscounted.len() - 96, 0);
    let store = Arc::new(InMemoryPublicMessagesStore::new());
    store
        .store_dealer_message(epoch, &dealer, &bcs::from_bytes(&miscounted).unwrap())
        .unwrap();
    let mut manager = setup.create_manager_with_store(0, store);

    assert!(!manager.current_dkg_messages.contains_key(&dealer));
    assert!(matches!(
        manager.read_dkg_message(epoch, &dealer),
        Err(MpcError::StoredRowRefused { .. })
    ));
    let resend = manager.handle_send_messages_request(
        dealer,
        &SendMessagesRequest {
            messages: Messages::Dkg(honest),
        },
    );
    assert!(
        matches!(&resend, Err(MpcError::InvalidMessage { reason, .. }) if reason == "Dealer's message differs from this node's stored copy"),
        "{resend:?}"
    );
    let retrieved = manager.handle_retrieve_messages_request(
        setup.address(2),
        &RetrieveMessagesRequest {
            dealer,
            protocol_type: ProtocolTypeIndicator::Dkg,
            epoch,
            batch_index: None,
        },
    );
    assert!(
        matches!(retrieved, Err(MpcError::NotFound(_))),
        "{retrieved:?}"
    );
}

#[test]
fn a_previous_epoch_dkg_row_that_fails_the_count_check_is_not_served() {
    let setup = TestSetup::new(4);
    let dealer = setup.address(1);
    let honest = setup
        .create_manager(1)
        .create_dealer_message(&mut rand::thread_rng());
    let encs_count = 1 + usize::from(setup.dkg_config().threshold) * 33 + 64;
    let mut miscounted = bcs::to_bytes(&honest).unwrap();
    miscounted[encs_count] += 1;
    miscounted.insert(miscounted.len() - 96, 0);
    let manager = setup.create_manager_with_store(0, Arc::new(InMemoryPublicMessagesStore::new()));
    manager
        .public_messages_store
        .store_dealer_message(
            manager.previous_epoch,
            &dealer,
            &bcs::from_bytes(&miscounted).unwrap(),
        )
        .unwrap();

    let retrieved = manager.handle_retrieve_messages_request(
        setup.address(2),
        &RetrieveMessagesRequest {
            dealer,
            protocol_type: ProtocolTypeIndicator::Dkg,
            epoch: manager.previous_epoch,
            batch_index: None,
        },
    );
    assert!(
        matches!(&retrieved, Err(MpcError::StoredRowRefused { reason, .. }) if reason.contains("ciphertext.encs")),
        "{retrieved:?}"
    );
}

#[test]
fn a_manager_rebuilt_during_a_pending_reconfig_takes_rotation_ownership_from_the_input_committee() {
    let mut setup = TestSetup::new(5);
    let epoch = setup.epoch();
    let committee = |size: usize, epoch: u64| {
        Committee::new(
            (0..size)
                .map(|i| {
                    CommitteeMember::new(
                        setup.address(i),
                        setup.signing_keys[i].public_key(),
                        setup.encryption_keys[i].public_key(),
                        1,
                    )
                })
                .collect(),
            epoch,
            TEST_WEIGHT_REDUCTION_ALLOWED_DELTA,
            TEST_MAX_FAULTY_IN_BASIS_POINTS,
        )
    };
    let committees = BTreeMap::from([
        (epoch - 1, committee(4, epoch - 1)),
        (epoch, committee(5, epoch)),
    ]);
    setup
        .committee_set
        .set_pending_epoch_change(Some(epoch + 1))
        .set_committees(committees);

    let shape = setup.create_manager(0).shape_params();

    assert_eq!(shape.previous_epoch(), epoch - 1);
    assert_eq!(
        shape
            .dealing_committee_for_epoch(epoch)
            .map(|dealing| dealing.avss_shape().num_nodes),
        Some(4)
    );
}

struct RacingAvidStore {
    round_state: AvidRoundState,
    held: HeldAvidEchoes,
    published: std::sync::Mutex<bool>,
    first_read: std::sync::Mutex<bool>,
    entered: std::sync::mpsc::SyncSender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl RacingAvidStore {
    fn pause_after_first_read(&self) {
        let mut first = self.first_read.lock().unwrap();
        if !*first {
            return;
        }
        *first = false;
        drop(first);
        self.entered.send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
    }
}

impl PublicMessagesStore for RacingAvidStore {
    fn store_dealer_message(
        &self,
        _epoch: u64,
        _dealer: &Address,
        _message: &avss::Message,
    ) -> anyhow::Result<()> {
        unimplemented!()
    }

    fn get_dealer_message(
        &self,
        _epoch: u64,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        unimplemented!()
    }

    fn list_all_dealer_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        unimplemented!()
    }

    fn store_rotation_messages(
        &self,
        _epoch: u64,
        _dealer: &Address,
        _messages: &RotationMessages,
    ) -> anyhow::Result<()> {
        unimplemented!()
    }

    fn get_rotation_messages(
        &self,
        _epoch: u64,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        unimplemented!()
    }

    fn list_all_rotation_messages(&self) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        unimplemented!()
    }

    fn store_avid_round_state(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
        _state: &AvidRoundState,
    ) -> anyhow::Result<()> {
        unimplemented!()
    }

    fn get_avid_round_state(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let published = *self.published.lock().unwrap();
        let answer = published.then(|| encoded(&self.round_state));
        self.pause_after_first_read();
        Ok(answer)
    }

    fn list_avid_round_states(&self, _batch_index: u32) -> anyhow::Result<Vec<(Address, Vec<u8>)>> {
        unimplemented!()
    }

    fn store_avid_held_echoes(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
        _held: &HeldAvidEchoes,
    ) -> anyhow::Result<()> {
        unimplemented!()
    }

    fn get_avid_held_echoes(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _dealer: &Address,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let published = *self.published.lock().unwrap();
        let answer = published.then(|| encoded(&self.held));
        self.pause_after_first_read();
        Ok(answer)
    }

    fn store_avid_dealer_builder(
        &self,
        _epoch: u64,
        _batch_index: u32,
        _builder: &batch_avss_avid::AvssMessageBuilder,
    ) -> anyhow::Result<()> {
        unimplemented!()
    }

    fn get_avid_dealer_builder(
        &self,
        _epoch: u64,
        _batch_index: u32,
    ) -> anyhow::Result<Option<batch_avss_avid::AvssMessageBuilder>> {
        unimplemented!()
    }
}

#[test]
fn avid_retrieval_never_serves_a_vote_without_its_common_message() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    let source = Arc::new(InMemoryPublicMessagesStore::new());
    let mut voter = setup.create_manager_with_store(1, source.clone());
    voter
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: fx.optimistic[1].1.clone(),
            },
        )
        .unwrap();
    voter
        .handle_send_messages_request(
            fx.dealer_addr,
            &SendMessagesRequest {
                messages: dispersals[1].1.clone(),
            },
        )
        .unwrap();
    let epoch = voter.mpc_config.epoch;
    let round_state: AvidRoundState = bcs::from_bytes(
        &source
            .get_avid_round_state(epoch, batch_index, &fx.dealer_addr)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let held: HeldAvidEchoes = bcs::from_bytes(
        &source
            .get_avid_held_echoes(epoch, batch_index, &fx.dealer_addr)
            .unwrap()
            .unwrap(),
    )
    .unwrap();

    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let store = Arc::new(RacingAvidStore {
        round_state,
        held,
        published: std::sync::Mutex::new(false),
        first_read: std::sync::Mutex::new(true),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });

    let pending = AvidPending {
        epoch,
        batch_index,
        dealer: fx.dealer_addr,
        requester: setup.address(4),
        round_state: Lookup::Pending,
        held: Lookup::Pending,
    };

    let shape = voter.shape_params();
    let reader = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || finish_avid_retrieval(&*store, pending, &shape))
    };

    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("retrieval never reached a fallback store read");
    *store.published.lock().unwrap() = true;
    release_tx.send(()).unwrap();

    let retrieval = reader.join().unwrap().unwrap();
    assert!(
        retrieval.vote().is_none() || retrieval.common().is_some(),
        "served an AVID vote with no common message"
    );
}

#[test]
fn stored_avid_state_is_refused_when_the_snapshot_is_for_another_epoch() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let store = Arc::new(InMemoryPublicMessagesStore::new());
    let mut voter = setup.create_manager_with_store(1, store.clone());
    for messages in [fx.optimistic[1].1.clone(), dispersals[1].1.clone()] {
        voter
            .handle_send_messages_request(fx.dealer_addr, &SendMessagesRequest { messages })
            .unwrap();
    }
    let epoch = voter.mpc_config.epoch;
    let shape = voter.shape_params();
    let ahead = ShapeParams::new(
        epoch + 1,
        epoch,
        shape.protocol_type().clone(),
        voter.batch_size_per_weight,
        shape.min_batch_presigs(),
        voter.mpc_config.max_faulty,
        shape.current().clone(),
        None,
        None,
    );
    let pending = || AvidPending {
        epoch,
        batch_index,
        dealer: fx.dealer_addr,
        requester: setup.address(4),
        round_state: Lookup::Pending,
        held: Lookup::Pending,
    };

    assert!(finish_avid_retrieval(&*store, pending(), &shape).is_ok());
    let refused = finish_avid_retrieval(&*store, pending(), &ahead).map(drop);
    assert!(
        matches!(&refused, Err(MpcError::StoredRowRefused { reason, .. }) if reason.contains("no AVID parameters for epoch")),
        "{refused:?}"
    );
}

#[tokio::test]
async fn retrieve_messages_serves_stored_avid_state_while_a_newer_snapshot_is_published() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let store = Arc::new(InMemoryPublicMessagesStore::new());
    let mut voter = setup.create_manager_with_store(1, store.clone());
    for messages in [fx.optimistic[1].1.clone(), dispersals[1].1.clone()] {
        voter
            .handle_send_messages_request(fx.dealer_addr, &SendMessagesRequest { messages })
            .unwrap();
    }
    let restarted = setup.create_manager_with_store(1, store);
    let epoch = restarted.mpc_config.epoch;
    let shape = restarted.shape_params();
    let ahead = ShapeParams::new(
        epoch + 1,
        epoch,
        shape.protocol_type().clone(),
        restarted.batch_size_per_weight,
        shape.min_batch_presigs(),
        restarted.mpc_config.max_faulty,
        shape.current().clone(),
        None,
        None,
    );

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(restarted);
    *hashi.shape_params.write().unwrap() = Some(Arc::new(ahead));
    let service = crate::grpc::HttpService::new(hashi);

    let mut request = tonic::Request::new(proto::RetrieveMessagesRequest {
        epoch: Some(epoch),
        dealer: Some(fx.dealer_addr.to_string()),
        protocol_type: Some(proto::MpcProtocolType::NonceGeneration as i32),
        batch_index: Some(batch_index),
    });
    request.extensions_mut().insert(setup.address(4));

    use proto::mpc_service_server::MpcService;
    let response = service
        .retrieve_messages(request)
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        response.messages,
        Some(proto::retrieve_messages_response::Messages::AvidNonceRetrievalMessage(
            ref retrieval
        )) if retrieval.common.is_some()
    ));
}

#[test]
fn avid_retrieval_shares_the_held_state_instead_of_cloning_it() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();
    let mut voter = setup.create_manager(1);
    for messages in [fx.optimistic[1].1.clone(), dispersals[1].1.clone()] {
        voter
            .handle_send_messages_request(fx.dealer_addr, &SendMessagesRequest { messages })
            .unwrap();
    }
    let request = RetrieveMessagesRequest {
        dealer: fx.dealer_addr,
        protocol_type: ProtocolTypeIndicator::NonceGeneration,
        epoch: voter.mpc_config.epoch,
        batch_index: Some(batch_index),
    };

    let Ok(RetrieveOutcome::NeedsAvidStore(pending)) =
        voter.begin_retrieve(setup.address(4), &request)
    else {
        panic!("expected an AVID retrieval");
    };
    let (Lookup::Resolved(round_state), Lookup::Resolved(held)) =
        (&pending.round_state, &pending.held)
    else {
        panic!("round state and held echoes are in memory");
    };
    let key = (batch_index, fx.dealer_addr);
    assert!(Arc::ptr_eq(
        round_state,
        &voter.current_avid_round_state[&key]
    ));
    assert!(Arc::ptr_eq(held, &voter.avid_held_echoes[&key]));
}

#[test]
fn avid_failed_round_state_write_leaves_no_held_echoes_behind() {
    let setup = TestSetup::new(6);
    let batch_index = 0u32;
    let fx = avid_pessimistic_fixture(&setup, 0, batch_index, &[0, 1, 2, 3, 4]);
    let dispersals = fx
        .dealer
        .create_avid_nonce_dispersal_messages(&fx.builder, fx.confirm_cert.clone(), batch_index)
        .unwrap();

    let mut store = InMemoryPublicMessagesStore::new();
    store.fail_avid_round_state_writes = true;
    let store = Arc::new(store);
    let mut voter = setup.create_manager_with_store(1, store.clone());
    let epoch = voter.mpc_config.epoch;

    let optimistic = voter.handle_send_messages_request(
        fx.dealer_addr,
        &SendMessagesRequest {
            messages: fx.optimistic[1].1.clone(),
        },
    );
    assert!(
        matches!(optimistic, Err(MpcError::StorageError(_))),
        "optimistic phase must fail on the round state write: {optimistic:?}"
    );

    let dispersal = voter.handle_send_messages_request(
        fx.dealer_addr,
        &SendMessagesRequest {
            messages: dispersals[1].1.clone(),
        },
    );
    assert!(
        matches!(dispersal, Err(MpcError::NotReady(_))),
        "dispersal must be blocked by the missing round state: {dispersal:?}"
    );

    assert!(
        store
            .get_avid_held_echoes(epoch, batch_index, &fx.dealer_addr)
            .unwrap()
            .is_none(),
        "persisted held echoes with no durable common message"
    );
    assert!(voter.current_avid_round_state.is_empty());
    assert!(voter.dealer_avid_nonce_outputs.is_empty());
    assert!(voter.current_avid_verified_common.is_empty());
}

#[test]
fn the_snapshot_is_published_before_the_swap_waits_for_the_manager_lock() {
    let setup = TestSetup::new(4);
    let current = setup.create_manager(0);
    let epoch = current.mpc_config.epoch;
    let mut next = setup.create_manager(0);
    next.mpc_config.epoch = epoch + 1;

    let tmpdir = tempfile::Builder::new().tempdir().unwrap();
    let mut config = crate::config::Config::new_for_testing();
    config.db = Some(tmpdir.path().into());
    let hashi = crate::Hashi::new_with_registry(
        crate::ServerVersion::new("unknown", "unknown"),
        None,
        config,
        &prometheus::Registry::new(),
    )
    .unwrap();
    hashi.set_mpc_manager(current);

    let lock = hashi.mpc_manager().unwrap();
    let held = lock.write().unwrap();
    let installer = {
        let hashi = Arc::clone(&hashi);
        std::thread::spawn(move || hashi.set_mpc_manager(next))
    };
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    {
        let hashi = Arc::clone(&hashi);
        std::thread::spawn(move || {
            while hashi
                .shape_params()
                .is_none_or(|shape| shape.epoch() != epoch + 1)
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = seen_tx.send(());
        });
    }
    assert!(seen_rx.recv_timeout(Duration::from_secs(10)).is_ok());
    assert_eq!(held.mpc_config.epoch, epoch);

    drop(held);
    installer.join().unwrap();
    assert_eq!(lock.read().unwrap().mpc_config.epoch, epoch + 1);
}
