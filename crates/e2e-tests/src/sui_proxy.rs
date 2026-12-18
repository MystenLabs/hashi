// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::any::Any;
use std::any::TypeId;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::Context;
use anyhow::Result;
use futures::StreamExt;
use sui_rpc::proto::sui::rpc::v2 as rpc;
use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerService;
use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerServiceServer;
use sui_rpc::proto::sui::rpc::v2::move_package_service_server::MovePackageService;
use sui_rpc::proto::sui::rpc::v2::move_package_service_server::MovePackageServiceServer;
use sui_rpc::proto::sui::rpc::v2::signature_verification_service_server::SignatureVerificationService;
use sui_rpc::proto::sui::rpc::v2::signature_verification_service_server::SignatureVerificationServiceServer;
use sui_rpc::proto::sui::rpc::v2::state_service_server::StateService;
use sui_rpc::proto::sui::rpc::v2::state_service_server::StateServiceServer;
use sui_rpc::proto::sui::rpc::v2::subscription_service_server::SubscriptionService;
use sui_rpc::proto::sui::rpc::v2::subscription_service_server::SubscriptionServiceServer;
use sui_rpc::proto::sui::rpc::v2::transaction_execution_service_server::TransactionExecutionService;
use sui_rpc::proto::sui::rpc::v2::transaction_execution_service_server::TransactionExecutionServiceServer;
use sui_sdk_types::Transaction;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::Request;
use tonic::Response;
use tonic::Status;
use tonic::codec::CompressionEncoding;
use tonic::codegen::BoxStream;
use tonic::metadata::MetadataMap;

use crate::tcp_proxy::TcpProxy;

pub trait Answer: Any + Send + Clone + PartialEq {}

type Rewrite = Arc<dyn Fn(&mut dyn Any) + Send + Sync>;
type Withhold = Arc<dyn Fn(&dyn Any) -> bool + Send + Sync>;
type Hold = Arc<dyn Fn(&rpc::ExecuteTransactionRequest) -> bool + Send + Sync>;

const STREAM_BUFFER: usize = 1024;

#[derive(Default)]
struct Rules {
    rewrites: HashMap<TypeId, Vec<Rewrite>>,
    withholds: HashMap<TypeId, Vec<Withhold>>,
    holds: Vec<Hold>,
}

#[derive(Default)]
struct Tally {
    rewritten: HashMap<TypeId, usize>,
    withheld: HashMap<TypeId, usize>,
}

struct Answers {
    upstream: sui_rpc::Client,
    delay: watch::Sender<Duration>,
    cleared: watch::Sender<()>,
    rules: Mutex<Rules>,
    tally: Mutex<Tally>,
    held: Mutex<Vec<rpc::ExecuteTransactionRequest>>,
}

#[derive(Clone)]
struct Forward(Arc<Answers>);

pub struct SuiProxy {
    tcp: TcpProxy,
    answers: Arc<Answers>,
    server: tokio::task::JoinHandle<()>,
}

macro_rules! serve {
    ($server:ident, $forward:expr) => {
        $server::new($forward.clone())
            .max_decoding_message_size(usize::MAX)
            .max_encoding_message_size(usize::MAX)
            .accept_compressed(CompressionEncoding::Zstd)
            .send_compressed(CompressionEncoding::Zstd)
    };
}

impl SuiProxy {
    pub async fn start(upstream: &str) -> Result<Self> {
        let answers = Arc::new(Answers {
            upstream: sui_rpc::Client::new(upstream)?.with_max_decoding_message_size(usize::MAX),
            delay: watch::Sender::new(Duration::ZERO),
            cleared: watch::Sender::new(()),
            rules: Mutex::default(),
            tally: Mutex::default(),
            held: Mutex::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let tcp = TcpProxy::start(listener.local_addr()?).await?;
        let forward = Forward(Arc::clone(&answers));
        let incoming = Box::pin(futures::stream::unfold(listener, |listener| async move {
            let accepted = listener.accept().await.map(|(stream, _)| {
                let _ = stream.set_nodelay(true);
                stream
            });
            Some((accepted, listener))
        }));
        let router = tonic::transport::Server::builder()
            .add_service(serve!(LedgerServiceServer, forward))
            .add_service(serve!(StateServiceServer, forward))
            .add_service(serve!(TransactionExecutionServiceServer, forward))
            .add_service(serve!(SubscriptionServiceServer, forward))
            .add_service(serve!(MovePackageServiceServer, forward))
            .add_service(serve!(SignatureVerificationServiceServer, forward));
        let server = tokio::spawn(async move {
            let _ = router.serve_with_incoming(incoming).await;
        });
        Ok(Self {
            tcp,
            answers,
            server,
        })
    }

    pub fn url(&self) -> String {
        self.tcp.url()
    }

    pub fn sever(&self) {
        self.tcp.sever();
    }

    pub fn restore(&self) {
        self.tcp.restore();
    }

    pub fn delay_answers(&self, delay: Duration) {
        self.answers.delay.send_replace(delay);
    }

    pub fn rewrite<M: Answer>(&self, rewrite: impl Fn(&mut M) + Send + Sync + 'static) {
        let rewrite: Rewrite = Arc::new(move |answer| {
            if let Some(answer) = answer.downcast_mut::<M>() {
                rewrite(answer);
            }
        });
        self.answers
            .rules
            .lock()
            .unwrap()
            .rewrites
            .entry(TypeId::of::<M>())
            .or_default()
            .push(rewrite);
    }

    pub fn withhold<M: Answer>(&self, withhold: impl Fn(&M) -> bool + Send + Sync + 'static) {
        let withhold: Withhold =
            Arc::new(move |answer| answer.downcast_ref::<M>().is_some_and(&withhold));
        self.answers
            .rules
            .lock()
            .unwrap()
            .withholds
            .entry(TypeId::of::<M>())
            .or_default()
            .push(withhold);
    }

    pub fn rewritten<M: Answer>(&self) -> usize {
        let tally = self.answers.tally.lock().unwrap();
        tally
            .rewritten
            .get(&TypeId::of::<M>())
            .copied()
            .unwrap_or(0)
    }

    pub fn withheld<M: Answer>(&self) -> usize {
        let tally = self.answers.tally.lock().unwrap();
        tally.withheld.get(&TypeId::of::<M>()).copied().unwrap_or(0)
    }

    pub fn hold_transactions(
        &self,
        hold: impl Fn(&rpc::ExecuteTransactionRequest) -> bool + Send + Sync + 'static,
    ) {
        self.answers
            .rules
            .lock()
            .unwrap()
            .holds
            .push(Arc::new(hold));
    }

    pub fn held_transactions(&self) -> Vec<rpc::ExecuteTransactionRequest> {
        self.answers.held.lock().unwrap().clone()
    }

    pub async fn release_held(&self, digest: &str) -> Result<rpc::ExecuteTransactionResponse> {
        let request = self
            .answers
            .held
            .lock()
            .unwrap()
            .iter()
            .find(|request| held_digest(request).as_deref() == Some(digest))
            .cloned()
            .with_context(|| format!("no transaction {digest} is held"))?;
        let mut upstream = self.answers.upstream.clone();
        let released = upstream
            .execution_client()
            .execute_transaction(request)
            .await?
            .into_inner();
        self.answers
            .held
            .lock()
            .unwrap()
            .retain(|request| held_digest(request).as_deref() != Some(digest));
        Ok(released)
    }

    pub fn clear(&self) {
        *self.answers.rules.lock().unwrap() = Rules::default();
        self.answers.delay.send_replace(Duration::ZERO);
        self.answers.cleared.send_replace(());
    }
}

impl Drop for SuiProxy {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn held_digest(request: &rpc::ExecuteTransactionRequest) -> Option<String> {
    Transaction::try_from(request.transaction())
        .ok()
        .map(|transaction| transaction.digest().to_string())
}

fn strip_encoding(metadata: &mut MetadataMap) {
    metadata.remove("grpc-encoding");
    metadata.remove("grpc-accept-encoding");
}

impl Answers {
    async fn hold_back(&self, received: Instant) {
        let mut delays = self.delay.subscribe();
        loop {
            let due = received.checked_add(*delays.borrow_and_update());
            if due.is_some_and(|due| due <= Instant::now()) {
                return;
            }
            tokio::select! {
                () = async {
                    match due {
                        Some(due) => tokio::time::sleep_until(due).await,
                        None => std::future::pending().await,
                    }
                } => return,
                changed = delays.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
    }

    fn passes<M: Answer>(&self, answer: &mut M) -> bool {
        let kind = TypeId::of::<M>();
        let (withholds, rewrites) = {
            let rules = self.rules.lock().unwrap();
            (
                rules.withholds.get(&kind).cloned().unwrap_or_default(),
                rules.rewrites.get(&kind).cloned().unwrap_or_default(),
            )
        };
        if withholds.iter().any(|withhold| withhold(&*answer)) {
            *self.tally.lock().unwrap().withheld.entry(kind).or_default() += 1;
            return false;
        }
        if !rewrites.is_empty() {
            let genuine = answer.clone();
            for rewrite in &rewrites {
                rewrite(&mut *answer);
            }
            if *answer != genuine {
                *self
                    .tally
                    .lock()
                    .unwrap()
                    .rewritten
                    .entry(kind)
                    .or_default() += 1;
            }
        }
        true
    }

    async fn unary<M, F>(&self, call: F) -> Result<Response<M>, Status>
    where
        M: Answer,
        F: Future<Output = Result<Response<M>, Status>>,
    {
        let answered = call.await;
        self.hold_back(Instant::now()).await;
        let mut response = answered?;
        strip_encoding(response.metadata_mut());
        let mut cleared = self.cleared.subscribe();
        if self.passes(response.get_mut()) {
            return Ok(response);
        }
        let _ = cleared.changed().await;
        Err(Status::unavailable(
            "withheld by the e2e Sui proxy until cleared",
        ))
    }

    fn stream<M: Answer>(
        self: &Arc<Self>,
        response: Response<tonic::Streaming<M>>,
    ) -> Response<BoxStream<M>> {
        let (mut metadata, mut upstream, extensions) = response.into_parts();
        strip_encoding(&mut metadata);
        let (sender, receiver) = tokio::sync::mpsc::channel(STREAM_BUFFER);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = sender.closed() => return,
                    item = upstream.next() => {
                        let Some(item) = item else { return };
                        if sender.send((Instant::now(), item)).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let answers = Arc::clone(self);
        let items = futures::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        })
        .filter_map(move |(received, item)| {
            let answers = Arc::clone(&answers);
            async move {
                answers.hold_back(received).await;
                match item {
                    Ok(mut answer) => answers.passes(&mut answer).then_some(Ok(answer)),
                    Err(status) => Some(Err(status)),
                }
            }
        });
        Response::from_parts(metadata, Box::pin(items), extensions)
    }
}

macro_rules! forward {
    ($service:ident via $client:ident {
        $(unary $method:ident($request:ident) -> $answer:ident;)*
        $(stream $streamed:ident($stream_request:ident) -> $stream_answer:ident;)*
    }) => {
        $(impl Answer for rpc::$answer {})*
        $(impl Answer for rpc::$stream_answer {})*

        #[tonic::async_trait]
        impl $service for Forward {
            $(
                async fn $method(
                    &self,
                    request: Request<rpc::$request>,
                ) -> Result<Response<rpc::$answer>, Status> {
                    let mut upstream = self.0.upstream.clone();
                    self.0
                        .unary(async move { upstream.$client().$method(request.into_inner()).await })
                        .await
                }
            )*
            $(
                async fn $streamed(
                    &self,
                    request: Request<rpc::$stream_request>,
                ) -> Result<Response<BoxStream<rpc::$stream_answer>>, Status> {
                    let mut upstream = self.0.upstream.clone();
                    let response = upstream.$client().$streamed(request.into_inner()).await?;
                    Ok(self.0.stream(response))
                }
            )*
        }
    };
}

forward!(LedgerService via ledger_client {
    unary get_service_info(GetServiceInfoRequest) -> GetServiceInfoResponse;
    unary get_object(GetObjectRequest) -> GetObjectResponse;
    unary batch_get_objects(BatchGetObjectsRequest) -> BatchGetObjectsResponse;
    unary get_transaction(GetTransactionRequest) -> GetTransactionResponse;
    unary batch_get_transactions(BatchGetTransactionsRequest) -> BatchGetTransactionsResponse;
    unary get_checkpoint(GetCheckpointRequest) -> GetCheckpointResponse;
    unary get_epoch(GetEpochRequest) -> GetEpochResponse;
    unary get_protocol_config(GetProtocolConfigRequest) -> GetProtocolConfigResponse;
    stream list_object_versions(ListObjectVersionsRequest) -> ListObjectVersionsResponse;
    stream list_checkpoints(ListCheckpointsRequest) -> ListCheckpointsResponse;
    stream list_transactions(ListTransactionsRequest) -> ListTransactionsResponse;
    stream list_events(ListEventsRequest) -> ListEventsResponse;
});

forward!(StateService via state_client {
    unary list_dynamic_fields(ListDynamicFieldsRequest) -> ListDynamicFieldsResponse;
    unary list_owned_objects(ListOwnedObjectsRequest) -> ListOwnedObjectsResponse;
    unary get_coin_info(GetCoinInfoRequest) -> GetCoinInfoResponse;
    unary get_balance(GetBalanceRequest) -> GetBalanceResponse;
    unary batch_get_balances(BatchGetBalancesRequest) -> BatchGetBalancesResponse;
    unary list_balances(ListBalancesRequest) -> ListBalancesResponse;
    stream list_objects(ListObjectsRequest) -> ListObjectsResponse;
});

forward!(SubscriptionService via subscription_client {
    stream subscribe_checkpoints(SubscribeCheckpointsRequest) -> SubscribeCheckpointsResponse;
    stream subscribe_transactions(SubscribeTransactionsRequest) -> SubscribeTransactionsResponse;
    stream subscribe_events(SubscribeEventsRequest) -> SubscribeEventsResponse;
});

forward!(MovePackageService via package_client {
    unary get_package(GetPackageRequest) -> GetPackageResponse;
    unary get_datatype(GetDatatypeRequest) -> GetDatatypeResponse;
    unary get_function(GetFunctionRequest) -> GetFunctionResponse;
    unary list_package_versions(ListPackageVersionsRequest) -> ListPackageVersionsResponse;
    unary list_system_packages(ListSystemPackagesRequest) -> ListSystemPackagesResponse;
});

forward!(SignatureVerificationService via signature_verification_client {
    unary verify_signature(VerifySignatureRequest) -> VerifySignatureResponse;
});

impl Answer for rpc::ExecuteTransactionResponse {}
impl Answer for rpc::SimulateTransactionResponse {}

#[tonic::async_trait]
impl TransactionExecutionService for Forward {
    async fn execute_transaction(
        &self,
        request: Request<rpc::ExecuteTransactionRequest>,
    ) -> Result<Response<rpc::ExecuteTransactionResponse>, Status> {
        let request = request.into_inner();
        let holds = self.0.rules.lock().unwrap().holds.clone();
        if holds.iter().any(|hold| hold(&request)) {
            self.0.held.lock().unwrap().push(request);
            return Err(Status::unavailable("held by the e2e Sui proxy"));
        }
        let mut upstream = self.0.upstream.clone();
        self.0
            .unary(async move {
                upstream
                    .execution_client()
                    .execute_transaction(request)
                    .await
            })
            .await
    }

    async fn simulate_transaction(
        &self,
        request: Request<rpc::SimulateTransactionRequest>,
    ) -> Result<Response<rpc::SimulateTransactionResponse>, Status> {
        let mut upstream = self.0.upstream.clone();
        self.0
            .unary(async move {
                upstream
                    .execution_client()
                    .simulate_transaction(request.into_inner())
                    .await
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::OnceLock;
    use std::time::Duration;
    use std::time::Instant;

    use anyhow::Result;
    use anyhow::anyhow;
    use hashi::cli::client::CreateProposalParams;
    use hashi::cli::client::build_create_proposal_transaction;
    use hashi::cli::client::fetch_initial_shared_version;
    use hashi::sui_tx_executor::SuiTxExecutor;
    use hashi_types::move_types::ConfigValue;
    use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;
    use sui_rpc::proto::sui::rpc::v2::GetProtocolConfigRequest;
    use sui_rpc::proto::sui::rpc::v2::GetProtocolConfigResponse;
    use sui_rpc::proto::sui::rpc::v2::GetTransactionRequest;
    use sui_rpc::proto::sui::rpc::v2::SubscribeCheckpointsResponse;
    use sui_sdk_types::Input;
    use sui_sdk_types::Transaction;
    use sui_sdk_types::TransactionKind;

    use crate::TestNetworksBuilder;
    use crate::test_helpers::init_test_logging;

    const PROXIED: usize = 3;
    const KEY: &str = "bitcoin_deposit_time_delay_ms";

    async fn eventually(what: &str, condition: impl Fn() -> bool) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(120), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .map_err(|_| anyhow!("timed out waiting until {what}"))
    }

    fn proposes(request: &ExecuteTransactionRequest) -> bool {
        Transaction::try_from(request.transaction()).is_ok_and(|transaction| {
            matches!(&transaction.kind, TransactionKind::ProgrammableTransaction(programmable)
                if programmable.inputs.iter().any(|input| matches!(input, Input::Pure(value)
                    if value.windows(KEY.len()).any(|window| window == KEY.as_bytes()))))
        })
    }

    #[tokio::test]
    async fn a_proxy_holds_withholds_delays_and_rewrites_a_nodes_sui_answers() -> Result<()> {
        init_test_logging();
        let networks = TestNetworksBuilder::new()
            .with_nodes(4)
            .with_sui_rpc_proxy_for_node(PROXIED)
            .build()
            .await?;
        networks.hashi_network.nodes()[0]
            .wait_for_mpc_key(Duration::from_secs(60))
            .await?;
        let proxy = networks
            .hashi_network
            .sui_rpc_proxy()
            .expect("proxy configured via the builder");
        let healthy = networks.hashi_network.nodes()[0].hashi().clone();
        let proxied = networks.hashi_network.nodes()[PROXIED].hashi().clone();
        let height = |node: &hashi::Hashi| node.metrics.sui_verified_checkpoint_height.get();

        let hashi_ids = networks.hashi_network.ids();
        let mut executor = SuiTxExecutor::from_config(&proxied.config, proxied.onchain_state())?;
        let package_id = proxied
            .onchain_state()
            .package_id()
            .unwrap_or(hashi_ids.package_id);
        let hashi_isv = fetch_initial_shared_version(
            &mut networks.sui_network.client.clone(),
            hashi_ids.hashi_object_id,
        )
        .await?;
        proxy.hold_transactions(proposes);
        let builder = build_create_proposal_transaction(
            hashi_ids,
            hashi_isv,
            package_id,
            executor.sender(),
            CreateProposalParams::UpdateConfig {
                key: KEY.to_string(),
                value: ConfigValue::U64(1),
                metadata: vec![],
            },
        );
        assert!(executor.execute(builder).await.is_err());
        let held = proxy.held_transactions();
        assert_eq!(held.len(), 1);
        let digest = Transaction::try_from(held[0].transaction())?
            .digest()
            .to_string();
        let held_at = height(&healthy);
        eventually("the healthy node verifies 5 more checkpoints", || {
            height(&healthy) >= held_at + 5
        })
        .await?;
        let lookup = GetTransactionRequest::default().with_digest(&digest);
        let mut chain = networks.sui_network.client.clone();
        assert!(matches!(
            chain.ledger_client().get_transaction(lookup).await,
            Err(status) if status.code() == tonic::Code::NotFound
        ));
        let released = proxy.release_held(&digest).await?;
        assert!(released.transaction().effects().status().success());
        assert!(proxy.held_transactions().is_empty());
        proxy.clear();

        let first_withheld = Arc::new(OnceLock::new());
        let withheld = Arc::clone(&first_withheld);
        proxy.withhold::<SubscribeCheckpointsResponse>(move |response| {
            if let Some(cursor) = response
                .checkpoint
                .as_ref()
                .is_some_and(|checkpoint| checkpoint.signature.is_some())
                .then_some(response.cursor)
                .flatten()
            {
                let _ = withheld.set(cursor);
            }
            true
        });
        eventually("a clock checkpoint is withheld", || {
            first_withheld.get().is_some()
        })
        .await?;
        let withheld_from = i64::try_from(*first_withheld.get().expect("checked by the wait"))?;
        let healthy_from = height(&healthy);
        eventually("the healthy node verifies 20 more checkpoints", || {
            height(&healthy) >= healthy_from + 20
        })
        .await?;
        let verified = height(&proxied);
        assert!(verified < withheld_from, "{verified} >= {withheld_from}");
        proxy.clear();
        eventually(
            "the proxied node's verified height reaches the first withheld cursor",
            || height(&proxied) >= withheld_from,
        )
        .await?;

        let timestamp =
            |node: &hashi::Hashi| node.metrics.sui_verified_checkpoint_timestamp_ms.get();
        proxy.delay_answers(Duration::from_secs(10));
        let lag = || timestamp(&healthy) - timestamp(&proxied);
        eventually(
            "the proxied node's verified checkpoints lag by the delay",
            || lag() >= 8_000,
        )
        .await?;
        let lagging_from = height(&proxied);
        eventually("the proxied node verifies five delayed checkpoints", || {
            height(&proxied) >= lagging_from + 5 && (8_000..=15_000).contains(&lag())
        })
        .await?;
        proxy.clear();

        let invalid = |node: &hashi::Hashi| {
            node.metrics
                .sui_checkpoint_checks_total
                .with_label_values(&["invalid"])
                .get()
        };
        let previous = Arc::new(Mutex::new(None));
        proxy.rewrite::<SubscribeCheckpointsResponse>(move |response| {
            if let Some(signature) = response
                .checkpoint
                .as_mut()
                .and_then(|checkpoint| checkpoint.signature.as_mut())
            {
                let genuine = signature.signature.take();
                signature.signature = std::mem::replace(&mut *previous.lock().unwrap(), genuine);
            }
        });
        eventually(
            "the proxied node counts another checkpoint's signature as invalid",
            || invalid(&proxied) > 0,
        )
        .await?;
        assert_eq!(invalid(&healthy), 0);
        assert!(proxy.rewritten::<SubscribeCheckpointsResponse>() > 0);
        proxy.clear();

        let mut client = sui_rpc::Client::new(proxy.url())?;
        proxy.rewrite::<GetProtocolConfigResponse>(|response| {
            response
                .protocol_config
                .get_or_insert_default()
                .protocol_version = Some(u64::MAX);
        });
        proxy.delay_answers(Duration::from_secs(3));
        let asked = Instant::now();
        let answer = client
            .ledger_client()
            .get_protocol_config(GetProtocolConfigRequest::default())
            .await?
            .into_inner();
        assert!(asked.elapsed() >= Duration::from_secs(3));
        assert_eq!(
            answer
                .protocol_config
                .and_then(|config| config.protocol_version),
            Some(u64::MAX)
        );
        assert_eq!(proxy.rewritten::<GetProtocolConfigResponse>(), 1);
        proxy.clear();
        proxy.withhold::<GetProtocolConfigResponse>(|_| true);
        let mut withheld_client = client.clone();
        let call = tokio::spawn(async move {
            withheld_client
                .ledger_client()
                .get_protocol_config(GetProtocolConfigRequest::default())
                .await
        });
        eventually("the proxy withholds the protocol config", || {
            proxy.withheld::<GetProtocolConfigResponse>() == 1
        })
        .await?;
        assert!(!call.is_finished());
        proxy.clear();
        let ended = tokio::time::timeout(Duration::from_secs(15), call).await??;
        assert_eq!(ended.unwrap_err().code(), tonic::Code::Unavailable);
        Ok(())
    }
}
