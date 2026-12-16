// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use sui_rpc::Client;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::ExecutionError;
use sui_rpc::proto::sui::rpc::v2::SimulateTransactionRequest;
use sui_rpc::proto::sui::rpc::v2::SimulateTransactionResponse;
use sui_sdk_types::Address;
use sui_sdk_types::Digest;
use sui_sdk_types::GasPayment;
use sui_sdk_types::Transaction;
use sui_sdk_types::TransactionExpiration;
use sui_sdk_types::TransactionKind;
use sui_sdk_types::bcs::ToBcs;
use sui_transaction_builder::ObjectInput;
use sui_transaction_builder::TransactionBuilder;

use super::GasOverrides;

pub const MAX_GAS_PRICE: u64 = 10_000;
const MAX_COMPUTATION_UNITS: u64 = 5_000_000;
const MAX_STORAGE_BUDGET: u64 = 5_000_000_000;

pub fn budget_cap(price: u64) -> u64 {
    price
        .saturating_mul(MAX_COMPUTATION_UNITS)
        .saturating_add(MAX_STORAGE_BUDGET)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Node,
    Sweep,
    Cli,
    Pause,
}

#[derive(Clone)]
pub struct Draft {
    kind: TransactionKind,
    kind_bcs: Vec<u8>,
    sender: Address,
    caller: Caller,
    gas: GasOverrides,
}

impl Draft {
    pub fn new(
        mut builder: TransactionBuilder,
        sender: Address,
        caller: Caller,
    ) -> anyhow::Result<Self> {
        builder.set_sender(sender);
        builder.set_gas_budget(0);
        builder.set_gas_price(0);
        builder.add_gas_objects([ObjectInput::owned(Address::ZERO, 0, Digest::ZERO)]);
        let kind = builder.try_build()?.kind;
        let kind_bcs = kind.to_bcs()?;
        Ok(Self {
            kind,
            kind_bcs,
            sender,
            caller,
            gas: GasOverrides::default(),
        })
    }

    pub fn with_gas(mut self, gas: GasOverrides) -> Self {
        self.gas = gas;
        self
    }

    pub fn sender(&self) -> Address {
        self.sender
    }

    pub fn with_sender(&self, sender: Address) -> Self {
        Self {
            sender,
            ..self.clone()
        }
    }
}

#[derive(Debug)]
pub struct SimulatedExecutionFailure(pub(crate) ExecutionError);

impl SimulatedExecutionFailure {
    pub fn execution_error(&self) -> &ExecutionError {
        &self.0
    }
}

impl std::error::Error for SimulatedExecutionFailure {}

impl std::fmt::Display for SimulatedExecutionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use sui_rpc::proto::sui::rpc::v2::clever_error::Value;
        use sui_rpc::proto::sui::rpc::v2::execution_error::ExecutionErrorKind;

        let error = &self.0;
        write!(f, "transaction simulation failed")?;
        if let Some(command) = error.command_opt() {
            write!(f, " in command {command}")?;
        }
        if let Some(kind) = error
            .kind
            .and_then(|kind| ExecutionErrorKind::try_from(kind).ok())
        {
            write!(f, " ({})", kind.as_str_name())?;
        }
        if let Some(description) = error.description_opt().filter(|d| !d.is_empty()) {
            write!(f, ": {description}")?;
        }
        if let Some(abort) = error.abort_opt() {
            if let Some(location) = &abort.location
                && let (Some(package), Some(module)) =
                    (location.package.as_deref(), location.module.as_deref())
            {
                write!(f, " at {package}::{module}")?;
                if let Some(function) = location.function_name.as_deref() {
                    write!(f, "::{function}")?;
                }
            }
            if let Some(clever) = &abort.clever_error
                && let Some(name) = clever.constant_name.as_deref()
            {
                write!(f, " [{name}")?;
                if let Some(Value::Rendered(value)) = &clever.value {
                    write!(f, " = {value}")?;
                }
                write!(f, "]")?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("simulation changed what the transaction does")]
    KindChanged,
    #[error("simulation changed the sender to {0}")]
    SenderChanged(Address),
    #[error("simulation made {0} pay for gas")]
    GasOwnerChanged(Address),
    #[error("simulation changed the gas payment from the set coin {0}")]
    GasObjectChanged(Address),
    #[error("simulation changed the gas price from {set} to {simulated}")]
    PriceChanged { set: u64, simulated: u64 },
    #[error("simulation changed the gas budget from {set} to {simulated}")]
    BudgetChanged { set: u64, simulated: u64 },
    #[error("simulation paid with {0} coin objects instead of the address balance")]
    CoinPayment(usize),
    #[error("gas price {0} is above the ceiling of {MAX_GAS_PRICE}")]
    PriceAboveCeiling(u64),
    #[error("gas budget {budget} is above the cap of {cap} at price {price}")]
    BudgetAboveCap { budget: u64, price: u64, cap: u64 },
    #[error(
        "expiry {0:?} is neither a window of at most two epochs on this chain nor none with a \
         coin payment"
    )]
    Expiry(Box<TransactionExpiration>),
    #[error(
        "expiry window starts at epoch {start}, more than one epoch after the latest checkpoint \
         epoch {epoch}"
    )]
    WindowStartsLate { start: u64, epoch: u64 },
    #[error(
        "expiry window starts at epoch {start}, after epoch {epoch}, the newest with a verified committee"
    )]
    WindowStartsAfterVerifiedEpoch { start: u64, epoch: u64 },
}

pub fn simulation_request(draft: &Draft) -> SimulateTransactionRequest {
    let mut request = SimulateTransactionRequest::default()
        .with_read_mask(FieldMask::from_paths([
            SimulateTransactionResponse::path_builder()
                .transaction()
                .transaction()
                .finish(),
            SimulateTransactionResponse::path_builder()
                .transaction()
                .effects()
                .finish(),
        ]))
        .with_do_gas_selection(true);
    let transaction = request.transaction_mut();
    transaction.set_sender(draft.sender);
    transaction.set_kind(draft.kind.clone());
    let payment = transaction.gas_payment_mut();
    payment.set_owner(draft.sender);
    if let Some(object) = draft.gas.gas_object {
        payment.set_objects(vec![
            sui_rpc::proto::sui::rpc::v2::ObjectReference::default()
                .with_object_id(object.to_string()),
        ]);
    }
    if let Some(budget) = draft.gas.gas_budget {
        payment.set_budget(budget);
    }
    if let Some(price) = draft.gas.gas_price {
        payment.set_price(price);
    }
    request
}

pub(crate) async fn simulate(client: &mut Client, draft: &Draft) -> anyhow::Result<Transaction> {
    let response = client
        .execution_client()
        .simulate_transaction(simulation_request(draft))
        .await?
        .into_inner();
    let status = response.transaction().effects().status();
    if !status.success() {
        return Err(SimulatedExecutionFailure(status.error().clone()).into());
    }
    response
        .transaction()
        .transaction()
        .bcs()
        .deserialize::<Transaction>()
        .map_err(|e| anyhow::anyhow!("undecodable simulated transaction: {e}"))
}

pub fn check(
    draft: &Draft,
    chain: Digest,
    checkpoint_epoch: Option<u64>,
    simulated: &Transaction,
) -> Result<(), Refusal> {
    if simulated.kind.to_bcs().ok().as_deref() != Some(draft.kind_bcs.as_slice()) {
        return Err(Refusal::KindChanged);
    }
    if simulated.sender != draft.sender {
        return Err(Refusal::SenderChanged(simulated.sender));
    }
    let gas = &simulated.gas_payment;
    if gas.owner != draft.sender {
        return Err(Refusal::GasOwnerChanged(gas.owner));
    }
    if let Some(object) = draft.gas.gas_object
        && !matches!(gas.objects.as_slice(), [only] if *only.object_id() == object)
    {
        return Err(Refusal::GasObjectChanged(object));
    }
    match draft.gas.gas_price {
        Some(set) if gas.price != set => {
            return Err(Refusal::PriceChanged {
                set,
                simulated: gas.price,
            });
        }
        None if gas.price > MAX_GAS_PRICE => return Err(Refusal::PriceAboveCeiling(gas.price)),
        _ => {}
    }
    match draft.gas.gas_budget {
        Some(set) if gas.budget != set => {
            return Err(Refusal::BudgetChanged {
                set,
                simulated: gas.budget,
            });
        }
        None if gas.budget > budget_cap(gas.price) => {
            return Err(Refusal::BudgetAboveCap {
                budget: gas.budget,
                price: gas.price,
                cap: budget_cap(gas.price),
            });
        }
        _ => {}
    }
    if !expiry_allowed(&simulated.expiration, chain, gas) {
        return Err(Refusal::Expiry(Box::new(simulated.expiration.clone())));
    }
    if let Some((start, epoch)) = window_start(&simulated.expiration)
        .zip(checkpoint_epoch)
        .filter(|(start, epoch)| *start > epoch.saturating_add(1))
    {
        return Err(Refusal::WindowStartsLate { start, epoch });
    }
    if matches!(draft.caller, Caller::Node | Caller::Pause) && !gas.objects.is_empty() {
        return Err(Refusal::CoinPayment(gas.objects.len()));
    }
    Ok(())
}

pub(crate) fn window_start(expiration: &TransactionExpiration) -> Option<u64> {
    match expiration {
        TransactionExpiration::ValidDuring { min_epoch, .. }
        | TransactionExpiration::Validity { min_epoch, .. } => *min_epoch,
        _ => None,
    }
}

fn expiry_allowed(expiration: &TransactionExpiration, chain: Digest, gas: &GasPayment) -> bool {
    match expiration {
        TransactionExpiration::None => !gas.objects.is_empty(),
        TransactionExpiration::ValidDuring {
            min_epoch: Some(min),
            max_epoch: Some(max),
            min_timestamp: None,
            max_timestamp: None,
            chain: window_chain,
            ..
        }
        | TransactionExpiration::Validity {
            min_epoch: Some(min),
            max_epoch: Some(max),
            min_timestamp: None,
            max_timestamp: None,
            chain: window_chain,
            ..
        } => *window_chain == chain && min <= max && max - min <= 1,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sui_sdk_types::AllowedProposers;
    use sui_sdk_types::Identifier;
    use sui_sdk_types::ObjectReference;
    use sui_transaction_builder::Function;

    const CHAIN: Digest = Digest::new([1; 32]);

    fn drafted_by(caller: Caller) -> Draft {
        let mut builder = TransactionBuilder::new();
        let hashi = builder.object(ObjectInput::shared(Address::from_static("0x77"), 3, true));
        let value = builder.pure(&7u64);
        builder.move_call(
            Function::new(
                Address::from_static("0x99"),
                Identifier::from_static("m"),
                Identifier::from_static("f"),
            ),
            vec![hashi, value],
        );
        Draft::new(builder, Address::from_static("0x5e"), caller).unwrap()
    }

    fn window(min: u64, max: u64, chain: Digest) -> TransactionExpiration {
        TransactionExpiration::ValidDuring {
            min_epoch: Some(min),
            max_epoch: Some(max),
            min_timestamp: None,
            max_timestamp: None,
            chain,
            nonce: 9,
        }
    }

    fn honest(draft: &Draft) -> Transaction {
        Transaction {
            kind: draft.kind.clone(),
            sender: draft.sender,
            gas_payment: GasPayment {
                objects: vec![],
                owner: draft.sender,
                price: 1_000,
                budget: 5_000_000,
            },
            expiration: window(4, 5, CHAIN),
        }
    }

    fn coin() -> ObjectReference {
        ObjectReference::new(Address::from_static("0xc0"), 2, Digest::ZERO)
    }

    #[test]
    fn check_keeps_the_gas_the_draft_sets() {
        let draft = drafted_by(Caller::Cli).with_gas(GasOverrides {
            gas_object: Some(*coin().object_id()),
            gas_budget: Some(7_000_000),
            gas_price: Some(MAX_GAS_PRICE + 5),
        });
        let request = simulation_request(&draft);
        let payment = request.transaction().gas_payment();
        assert_eq!(
            payment
                .objects
                .iter()
                .map(|object| object.object_id.clone())
                .collect::<Vec<_>>(),
            vec![Some(coin().object_id().to_string())]
        );
        assert_eq!(payment.budget, Some(7_000_000));
        assert_eq!(payment.price, Some(MAX_GAS_PRICE + 5));

        let mut kept = honest(&draft);
        kept.gas_payment.objects = vec![coin()];
        kept.gas_payment.budget = 7_000_000;
        kept.gas_payment.price = MAX_GAS_PRICE + 5;
        assert_eq!(check(&draft, CHAIN, Some(4), &kept), Ok(()));

        let mut other_coin = kept.clone();
        other_coin.gas_payment.objects = vec![ObjectReference::new(
            Address::from_static("0xc1"),
            2,
            Digest::ZERO,
        )];
        let mut extra_coin = kept.clone();
        extra_coin.gas_payment.objects.push(ObjectReference::new(
            Address::from_static("0xc1"),
            2,
            Digest::ZERO,
        ));
        for paid in [other_coin, extra_coin] {
            assert_eq!(
                check(&draft, CHAIN, Some(4), &paid),
                Err(Refusal::GasObjectChanged(*coin().object_id()))
            );
        }

        let mut price = kept.clone();
        price.gas_payment.price = 1_000;
        assert_eq!(
            check(&draft, CHAIN, Some(4), &price),
            Err(Refusal::PriceChanged {
                set: MAX_GAS_PRICE + 5,
                simulated: 1_000,
            })
        );

        let mut budget = kept.clone();
        budget.gas_payment.budget = 8_000_000;
        assert_eq!(
            check(&draft, CHAIN, Some(4), &budget),
            Err(Refusal::BudgetChanged {
                set: 7_000_000,
                simulated: 8_000_000,
            })
        );
    }

    #[test]
    fn check_refuses_what_the_draft_did_not_ask_for() {
        let draft = drafted_by(Caller::Node);
        assert_eq!(check(&draft, CHAIN, Some(4), &honest(&draft)), Ok(()));

        type Rewrite = Box<dyn Fn(&mut Transaction)>;
        let cases: Vec<(Rewrite, Option<Refusal>)> = vec![
            (
                Box::new(|tx| {
                    let TransactionKind::ProgrammableTransaction(ptb) = &mut tx.kind else {
                        unreachable!()
                    };
                    ptb.inputs.push(sui_sdk_types::Input::Pure(vec![1]));
                }),
                Some(Refusal::KindChanged),
            ),
            (
                Box::new(|tx| tx.sender = Address::from_static("0xbad")),
                Some(Refusal::SenderChanged(Address::from_static("0xbad"))),
            ),
            (
                Box::new(|tx| tx.gas_payment.owner = Address::from_static("0xbad")),
                Some(Refusal::GasOwnerChanged(Address::from_static("0xbad"))),
            ),
            (
                Box::new(|tx| tx.gas_payment.price = MAX_GAS_PRICE + 1),
                Some(Refusal::PriceAboveCeiling(MAX_GAS_PRICE + 1)),
            ),
            (
                Box::new(|tx| tx.gas_payment.budget = budget_cap(1_000) + 1),
                Some(Refusal::BudgetAboveCap {
                    budget: budget_cap(1_000) + 1,
                    price: 1_000,
                    cap: budget_cap(1_000),
                }),
            ),
            (Box::new(|tx| tx.expiration = window(4, 6, CHAIN)), None),
            (
                Box::new(|tx| tx.expiration = window(4, 5, Digest::new([2; 32]))),
                None,
            ),
            (Box::new(|tx| tx.expiration = window(5, 4, CHAIN)), None),
            (
                Box::new(|tx| tx.expiration = TransactionExpiration::Epoch(5)),
                None,
            ),
            (
                Box::new(|tx| tx.expiration = TransactionExpiration::None),
                None,
            ),
            (
                Box::new(|tx| {
                    tx.expiration = TransactionExpiration::ValidDuring {
                        min_epoch: Some(4),
                        max_epoch: None,
                        min_timestamp: None,
                        max_timestamp: None,
                        chain: CHAIN,
                        nonce: 9,
                    }
                }),
                None,
            ),
        ];
        for (rewrite, refusal) in cases {
            let mut simulated = honest(&draft);
            rewrite(&mut simulated);
            let expected =
                refusal.unwrap_or_else(|| Refusal::Expiry(Box::new(simulated.expiration.clone())));
            assert_eq!(check(&draft, CHAIN, Some(4), &simulated), Err(expected));
        }

        let mut coin_paid = honest(&draft);
        coin_paid.gas_payment.objects = vec![coin()];
        assert_eq!(
            check(&draft, CHAIN, Some(4), &coin_paid),
            Err(Refusal::CoinPayment(1))
        );
        assert_eq!(
            check(&drafted_by(Caller::Pause), CHAIN, Some(4), &coin_paid),
            Err(Refusal::CoinPayment(1))
        );
        let mut overpriced = coin_paid.clone();
        overpriced.gas_payment.price = MAX_GAS_PRICE + 1;
        assert_eq!(
            check(&draft, CHAIN, Some(4), &overpriced),
            Err(Refusal::PriceAboveCeiling(MAX_GAS_PRICE + 1))
        );
        coin_paid.expiration = TransactionExpiration::None;
        for caller in [Caller::Sweep, Caller::Cli] {
            assert_eq!(
                check(&drafted_by(caller), CHAIN, Some(4), &coin_paid),
                Ok(())
            );
        }

        let mut restricted = honest(&draft);
        restricted.expiration = TransactionExpiration::Validity {
            min_epoch: Some(4),
            max_epoch: Some(5),
            min_timestamp: None,
            max_timestamp: None,
            chain: CHAIN,
            nonce: 9,
            allowed_proposers: Some(AllowedProposers {
                epoch: 4,
                proposers: vec![0, 3],
            }),
        };
        assert_eq!(check(&draft, CHAIN, Some(4), &restricted), Ok(()));

        let starting_at = |start: u64| {
            let mut simulated = honest(&draft);
            simulated.expiration = window(start, start + 1, CHAIN);
            simulated
        };
        assert_eq!(check(&draft, CHAIN, Some(4), &starting_at(5)), Ok(()));
        assert_eq!(check(&draft, CHAIN, Some(4), &starting_at(3)), Ok(()));
        assert_eq!(check(&draft, CHAIN, None, &starting_at(50)), Ok(()));
        assert_eq!(
            check(&draft, CHAIN, Some(4), &starting_at(6)),
            Err(Refusal::WindowStartsLate { start: 6, epoch: 4 })
        );
        let TransactionExpiration::Validity {
            min_epoch,
            max_epoch,
            ..
        } = &mut restricted.expiration
        else {
            unreachable!()
        };
        (*min_epoch, *max_epoch) = (Some(6), Some(7));
        assert_eq!(
            check(&draft, CHAIN, Some(4), &restricted),
            Err(Refusal::WindowStartsLate { start: 6, epoch: 4 })
        );
    }

    #[test]
    fn draft_needs_every_input_resolved() {
        let mut builder = TransactionBuilder::new();
        let hashi = builder.object(
            ObjectInput::new(Address::from_static("0x77"))
                .as_shared()
                .with_mutable(true),
        );
        builder.move_call(
            Function::new(
                Address::from_static("0x99"),
                Identifier::from_static("m"),
                Identifier::from_static("f"),
            ),
            vec![hashi],
        );
        assert!(Draft::new(builder, Address::from_static("0x5e"), Caller::Node).is_err());
    }
}
