// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! UTXO and transaction types for Hashi Bitcoin withdrawals.
//!
//! Two classes of types exist here:
//! - Domain types with checked addresses that implement Serialize but not Deserialize
//! - `*Wire` types with unchecked addresses that implement both Serialize and Deserialize
//!
//! Untrusted input arrives as the `*Wire` form; `TxUTXOs::new` is the single gate
//! that validates it (address-network, amounts, duplicates, fees) and converts it
//! into the checked domain types.
//!
//! Internal-output addresses are derived via `super::taproot`.

use super::BTC_LIB;
use super::BitcoinAddress;
use super::BitcoinKeypair;
use super::BitcoinPubkey;
use super::BitcoinSignature;
use super::DerivationPath;
use super::HashiMasterG;
use super::taproot::taproot_script_pubkey_and_leaf_hash;
use super::taproot::taproot_script_spend_sighashes;
use anyhow::Context;
use anyhow::anyhow;
use bitcoin::Amount;
use bitcoin::Network;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Sequence;
use bitcoin::TapSighashType;
use bitcoin::Transaction;
use bitcoin::TxIn;
use bitcoin::TxOut;
use bitcoin::Txid;
use bitcoin::Witness;
use bitcoin::absolute::LockTime;
use bitcoin::address::NetworkChecked;
use bitcoin::address::NetworkUnchecked;
use bitcoin::amount::CheckedSum;
use bitcoin::secp256k1::Message;
use bitcoin::taproot::Signature;
use bitcoin::taproot::TapLeafHash;
use bitcoin::transaction::Version;
use serde::Deserialize;
use serde::Serialize;
use std::collections::HashSet;

// ---------------------------------
//    Core Data Structures
// ---------------------------------

/// Bridge-owned input UTXO.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct InputUTXO {
    pub outpoint: OutPoint,
    pub amount: Amount,
    pub derivation_path: DerivationPath,
}

/// Output UTXO belonging to a user. Internal to `TxUTXOs`: the checked address
/// is only ever produced by `TxUTXOs::new` after network validation.
#[derive(Serialize, Debug, Clone, PartialEq)]
struct ExternalOutputUTXO {
    /// Bitcoin address to withdraw to
    address: BitcoinAddress<NetworkChecked>,
    /// Amount in satoshis
    amount: Amount,
}

/// Copy of ExternalOutputUTXO with unchecked address
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalOutputUTXOWire {
    /// Bitcoin address to withdraw to
    pub address: BitcoinAddress<NetworkUnchecked>,
    /// Amount in satoshis
    pub amount: Amount,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct InternalOutputUTXO {
    /// The derivation path
    pub derivation_path: DerivationPath,
    /// Amount in satoshis
    pub amount: Amount,
}

/// Withdrawal destination and amount. Internal to `TxUTXOs`; callers build the
/// `OutputUTXOWire` form and let `TxUTXOs::new` validate and convert.
/// External amounts count towards rate limits whereas internal amounts don't.
/// Internal address is derived inside the enclave to ensure that it is actually internal.
#[derive(Serialize, Debug, Clone, PartialEq)]
enum OutputUTXO {
    External(ExternalOutputUTXO),
    Internal(InternalOutputUTXO),
}

/// Copy of OutputUTXO with unchecked address
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OutputUTXOWire {
    External(ExternalOutputUTXOWire),
    Internal(InternalOutputUTXO),
}

/// All the UTXOs associated with a withdrawal transaction
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct TxUTXOs {
    /// Inputs: internal
    inputs: Vec<InputUTXO>,
    /// Outputs: either external or internal
    outputs: Vec<OutputUTXO>,
}

/// Copy of TxUTXOs with unchecked output addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxUTXOsWire {
    /// Inputs: internal
    pub inputs: Vec<InputUTXO>,
    /// Outputs: either external or internal
    pub outputs: Vec<OutputUTXOWire>,
}

// ---------------------------------
//    Implementations
// ---------------------------------

/// Represents an input to be spent.
///
/// All inputs are expected to be P2TR (Pay-to-Taproot) since spending is done via taproot script path.
impl InputUTXO {
    pub fn new(outpoint: OutPoint, amount: Amount, derivation_path: DerivationPath) -> Self {
        Self {
            outpoint,
            amount,
            derivation_path,
        }
    }

    /// Returns a `TxIn` for this UTXO with placeholder witness data.
    ///
    /// The witness will be populated later after signing.
    ///
    /// The sequence is part of the withdrawal construction; see `construct_tx`.
    pub fn txin(&self) -> TxIn {
        TxIn {
            previous_output: self.outpoint,
            // No script sig needed for taproot
            script_sig: ScriptBuf::default(),
            // Enables RBF, disables relative lock time, allows absolute lock time
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            // Witness will be set later
            witness: Witness::default(),
        }
    }

    /// Prevout `TxOut` and tap leaf hash for sighash, derived from the path.
    fn prevout_and_leaf_hash(
        &self,
        enclave_pubkey: &BitcoinPubkey,
        hashi_master_g: &HashiMasterG,
    ) -> (TxOut, TapLeafHash) {
        let (script_pubkey, leaf_hash) = taproot_script_pubkey_and_leaf_hash(
            enclave_pubkey,
            hashi_master_g,
            &self.derivation_path,
        );
        (
            TxOut {
                value: self.amount,
                script_pubkey,
            },
            leaf_hash,
        )
    }
}

impl From<&crate::move_types::Utxo> for InputUTXO {
    /// A `None` derivation path (change) maps to the all-zeros path.
    fn from(u: &crate::move_types::Utxo) -> Self {
        InputUTXO::new(
            OutPoint {
                txid: u.id.txid.into(),
                vout: u.id.vout,
            },
            Amount::from_sat(u.amount),
            u.derivation_path.unwrap_or(DerivationPath::ZERO),
        )
    }
}

impl TxUTXOs {
    /// Build the UTXOs that the guardian signs for a committed withdrawal.
    /// Nodes and the guardian proxy both use this function, so they agree.
    pub fn from_withdrawal_txn(
        txn: &crate::move_types::WithdrawalTransaction,
        network: Network,
    ) -> anyhow::Result<Self> {
        let inputs: Vec<_> = txn.inputs.iter().map(InputUTXO::from).collect();

        // First N outputs are external payouts; any trailing output is internal change.
        let num_requests = txn.request_ids.len();
        let outputs = txn
            .all_outputs()
            .iter()
            .enumerate()
            .map(|(i, output)| {
                if i < num_requests {
                    let script_pubkey =
                        super::script_pubkey_from_witness_program(&output.bitcoin_address)?;
                    let address = BitcoinAddress::from_script(&script_pubkey, network)
                        .map_err(|e| anyhow!("Cannot derive address from output script: {e}"))?;
                    Ok(OutputUTXOWire::external(
                        address.into_unchecked(),
                        Amount::from_sat(output.amount),
                    ))
                } else {
                    Ok(OutputUTXOWire::internal(
                        DerivationPath::ZERO,
                        Amount::from_sat(output.amount),
                    ))
                }
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        Self::new(inputs, outputs, network)
            .map_err(|e| anyhow!("Failed to build guardian TxUTXOs: {e}"))
    }
}

impl InternalOutputUTXO {
    pub fn new(derivation_path: DerivationPath, amount: Amount) -> Self {
        Self {
            derivation_path,
            amount,
        }
    }
}

impl OutputUTXOWire {
    /// External payout to a user-provided (unchecked) address.
    pub fn external(address: BitcoinAddress<NetworkUnchecked>, amount: Amount) -> Self {
        OutputUTXOWire::External(ExternalOutputUTXOWire { address, amount })
    }

    /// Internal change output, derived inside the enclave from `derivation_path`.
    pub fn internal(derivation_path: DerivationPath, amount: Amount) -> Self {
        OutputUTXOWire::Internal(InternalOutputUTXO::new(derivation_path, amount))
    }
}

/// Represents an output destination for a withdrawal.
///
/// Outputs can be **external** (to a user-provided address) or **internal** (change, derived inside enclave).
impl OutputUTXO {
    /// Returns the output amount in satoshis.
    fn amount(&self) -> Amount {
        match self {
            OutputUTXO::External(ExternalOutputUTXO { amount, .. }) => *amount,
            OutputUTXO::Internal(InternalOutputUTXO { amount, .. }) => *amount,
        }
    }

    /// Builds the `TxOut`: external uses the checked address, internal derives
    /// its taproot script via `super::taproot`.
    fn to_txout(&self, enclave_pubkey: &BitcoinPubkey, hashi_master_g: &HashiMasterG) -> TxOut {
        match self {
            OutputUTXO::External(ExternalOutputUTXO { address, amount }) => TxOut {
                value: *amount,
                script_pubkey: address.script_pubkey(),
            },
            OutputUTXO::Internal(InternalOutputUTXO {
                derivation_path,
                amount,
            }) => {
                let scripts = taproot_script_pubkey_and_leaf_hash(
                    enclave_pubkey,
                    hashi_master_g,
                    derivation_path,
                );
                TxOut {
                    value: *amount,
                    script_pubkey: scripts.0,
                }
            }
        }
    }
}

/// Validates that an unchecked address is valid for `network` and returns a checked address.
fn validate_address_for_network(
    address: &BitcoinAddress<NetworkUnchecked>,
    network: Network,
) -> anyhow::Result<BitcoinAddress<NetworkChecked>> {
    // Prefer the library's checked conversion to avoid accidentally assuming correctness.
    address
        .clone()
        .require_network(network)
        .map_err(|_| anyhow!("invalid address {:?} for network {}", address, network))
}

/// Check one output address against `network`. Keep the amount and the output kind.
fn check_output_address(output: &OutputUTXOWire, network: Network) -> anyhow::Result<OutputUTXO> {
    Ok(match output {
        OutputUTXOWire::External(ext) => OutputUTXO::External(ExternalOutputUTXO {
            address: validate_address_for_network(&ext.address, network)?,
            amount: ext.amount,
        }),
        OutputUTXOWire::Internal(int) => OutputUTXO::Internal(int.clone()),
    })
}

/// Check each output address against `network`. Keep the order of the outputs.
fn check_output_addresses(
    outputs: &[OutputUTXOWire],
    network: Network,
) -> anyhow::Result<Vec<OutputUTXO>> {
    let mut checked = Vec::with_capacity(outputs.len());
    for output in outputs.iter() {
        checked.push(check_output_address(output, network)?);
    }
    Ok(checked)
}

impl TxUTXOs {
    /// Constructs a `TxUTXOs`, validating every invariant in one place: external
    /// output addresses must be valid for `network`, amounts must be non-zero,
    /// input and output totals must not overflow,
    /// inputs must be unique, and fees must be positive. The single gate for both
    /// locally-built and wire-parsed UTXO sets.
    pub fn new(
        inputs: Vec<InputUTXO>,
        outputs: Vec<OutputUTXOWire>,
        network: Network,
    ) -> anyhow::Result<Self> {
        if inputs.is_empty() {
            anyhow::bail!("input utxos must not be empty");
        }
        if outputs.is_empty() {
            anyhow::bail!("output utxos must not be empty");
        }

        // Validate each external address against the network, turning untrusted
        // unchecked addresses into checked ones. Internal outputs carry no address.
        let outputs = check_output_addresses(&outputs, network)?;

        let tx_info = Self { inputs, outputs };

        // Reject zero amounts on both sides: a 0-value input is meaningless and a
        // 0-value output is invalid on Bitcoin.
        tx_info.assert_non_zero_amounts()?;

        // Disallow duplicate inputs (same txid,vout), which would result in an invalid transaction.
        tx_info.assert_unique_inputs()?;

        // Enforce the intended invariant: fees > 0.
        tx_info.assert_positive_fees()?;

        Ok(tx_info)
    }

    fn assert_non_zero_amounts(&self) -> anyhow::Result<()> {
        for utxo in &self.inputs {
            if utxo.amount == Amount::ZERO {
                anyhow::bail!("input amount must be > 0");
            }
        }
        for utxo in &self.outputs {
            if utxo.amount() == Amount::ZERO {
                anyhow::bail!("output amount must be > 0");
            }
        }
        Ok(())
    }

    fn assert_unique_inputs(&self) -> anyhow::Result<()> {
        let mut seen_inputs: HashSet<OutPoint> = HashSet::with_capacity(self.inputs.len());
        for utxo in &self.inputs {
            if !seen_inputs.insert(utxo.outpoint) {
                anyhow::bail!("duplicate input outpoint: {}", utxo.outpoint);
            }
        }
        Ok(())
    }

    /// Constructs all outputs (both external and internal).
    ///
    /// For `External` outputs, uses the user-provided address. For `Internal` outputs,
    /// derives a taproot address using the enclave and hashi keys.
    pub fn compute_all_outputs(
        &self,
        enclave_pubkey: &BitcoinPubkey,
        hashi_master_g: &HashiMasterG,
    ) -> Vec<TxOut> {
        self.outputs
            .iter()
            .map(|utxo| utxo.to_txout(enclave_pubkey, hashi_master_g))
            .collect()
    }

    /// BTC that leaves the pool when this txn broadcasts: `inputs - change`,
    /// equivalent to `external outputs + miner_fee`. The amount that consumes
    /// the rate-limiter (miner fee leaves the pool too; change flows back).
    pub fn gross_outflow_amount(&self) -> Amount {
        // Plain loops: Aeneas has no model for the iterator `sum`.
        // `TxUTXOs::new` checks these sums in `assert_positive_fees`.
        // Thus the `expect` calls cannot fail.
        // They are here so that the Lean proof does not depend on that check.
        let mut inputs: u64 = 0;
        for input in self.inputs.iter() {
            inputs = inputs
                .checked_add(input.amount.to_sat())
                .expect("input amounts must not overflow");
        }
        let mut internal: u64 = 0;
        for output in self.outputs.iter() {
            if let OutputUTXO::Internal(x) = output {
                internal = internal
                    .checked_add(x.amount.to_sat())
                    .expect("internal output amounts must not overflow");
            }
        }
        let outflow = inputs
            .checked_sub(internal)
            .expect("internal outputs must not exceed inputs");
        Amount::from_sat(outflow)
    }

    /// Constructs an unsigned Bitcoin transaction for these UTXOs.
    fn unsigned_tx(
        &self,
        enclave_pubkey: &BitcoinPubkey,
        hashi_master_g: &HashiMasterG,
    ) -> Transaction {
        let all_outputs = self.compute_all_outputs(enclave_pubkey, hashi_master_g);
        construct_tx(
            self.inputs.iter().map(|input| input.txin()).collect(),
            all_outputs,
        )
    }

    /// Constructs sighash messages for each input, ready for signing.
    ///
    /// Uses `taproot_script_spend_signature_hash` for script-path spending.
    pub fn signing_messages_and_txid(
        &self,
        enclave_pubkey: &BitcoinPubkey,
        hashi_master_g: &HashiMasterG,
    ) -> (Vec<Message>, Txid) {
        let tx = self.unsigned_tx(enclave_pubkey, hashi_master_g);
        // Derive each input's prevout + tap leaf hash from its path.
        let artifacts: Vec<(TxOut, TapLeafHash)> = self
            .inputs
            .iter()
            .map(|input| input.prevout_and_leaf_hash(enclave_pubkey, hashi_master_g))
            .collect();
        let prevouts: Vec<TxOut> = artifacts.iter().map(|(p, _)| p.clone()).collect();
        let leaf_hashes: Vec<TapLeafHash> = artifacts.iter().map(|(_, h)| *h).collect();

        let messages = taproot_script_spend_sighashes(&tx, &prevouts, &leaf_hashes)
            .into_iter()
            .map(Message::from_digest)
            .collect();
        (messages, tx.compute_txid())
    }

    fn assert_positive_fees(&self) -> anyhow::Result<()> {
        let input_sum = self
            .inputs
            .iter()
            .map(|utxo| utxo.amount)
            .checked_sum()
            .context("total input amount overflows")?;
        let output_sum = self
            .outputs
            .iter()
            .map(|utxo| utxo.amount())
            .checked_sum()
            .context("total output amount overflows")?;
        if input_sum <= output_sum {
            anyhow::bail!(
                "fees must be greater than zero: input_sum={} output_sum={}",
                input_sum,
                output_sum
            );
        }
        Ok(())
    }
}

// -------------------------------------------------
//      Transaction Construction & Signing
// -------------------------------------------------

/// Signs messages using Schnorr signatures (suitable for taproot script-spend).
///
/// Each message is signed and wrapped in a `Signature` with `TapSighashType::Default`.
pub fn sign_btc_tx(messages: &[Message], kp: &BitcoinKeypair) -> Vec<BitcoinSignature> {
    messages
        .iter()
        // Fresh auxiliary randomness provides additional side-channel protection.
        .map(|m| BTC_LIB.sign_schnorr_with_aux_rand(m, kp, &rand::random()))
        .map(|s| Signature {
            signature: s,
            sighash_type: TapSighashType::Default,
        })
        .collect()
}

/// Constructs a Bitcoin transaction with the given inputs and outputs.
///
/// Uses BTC tx version 2 and disables lock time.
///
/// Nodes and the guardian rebuild withdrawals with this, so changing it needs a construction
/// version first, carried in the guardian withdrawal request.
pub fn construct_tx(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        // The latest BTC tx version
        version: Version::TWO,
        // Disable absolute lock time (i.e., can be mined immediately)
        lock_time: LockTime::ZERO,
        input: inputs,
        output: outputs,
    }
}

/// The unsigned transaction that a withdrawal's on-chain `inputs` and
/// `outputs` build. `outputs` are the withdrawal outputs followed by the
/// change outputs, in transaction order. Fails on an output address that is
/// not a 20- or 32-byte witness program.
pub fn unsigned_withdrawal_tx(
    inputs: &[crate::move_types::Utxo],
    outputs: &[crate::move_types::OutputUtxo],
) -> anyhow::Result<Transaction> {
    let tx_inputs = inputs
        .iter()
        .map(|utxo| InputUTXO::from(utxo).txin())
        .collect();
    let tx_outputs = outputs
        .iter()
        .map(|output| {
            let script_pubkey = super::script_pubkey_from_witness_program(&output.bitcoin_address)?;
            Ok(TxOut {
                value: Amount::from_sat(output.amount),
                script_pubkey,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(construct_tx(tx_inputs, tx_outputs))
}

// ---------------------------------
//    Serialize / Deserialize
// ---------------------------------

impl From<ExternalOutputUTXO> for ExternalOutputUTXOWire {
    fn from(o: ExternalOutputUTXO) -> Self {
        Self {
            address: o.address.into_unchecked(),
            amount: o.amount,
        }
    }
}

impl From<OutputUTXO> for OutputUTXOWire {
    fn from(o: OutputUTXO) -> Self {
        match o {
            OutputUTXO::External(o) => OutputUTXOWire::External(o.into()),
            OutputUTXO::Internal(o) => OutputUTXOWire::Internal(o),
        }
    }
}

impl From<TxUTXOs> for TxUTXOsWire {
    fn from(utxos: TxUTXOs) -> Self {
        Self {
            inputs: utxos.inputs,
            outputs: utxos.outputs.into_iter().map(Into::into).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utxos(inputs: &[u64], outputs: &[u64]) -> anyhow::Result<TxUTXOs> {
        TxUTXOs::new(
            inputs
                .iter()
                .enumerate()
                .map(|(vout, amount)| {
                    let mut outpoint = OutPoint::null();
                    outpoint.vout = vout as u32;
                    InputUTXO::new(outpoint, Amount::from_sat(*amount), DerivationPath::ZERO)
                })
                .collect(),
            outputs
                .iter()
                .map(|amount| {
                    OutputUTXOWire::internal(DerivationPath::ZERO, Amount::from_sat(*amount))
                })
                .collect(),
            Network::Regtest,
        )
    }

    #[test]
    fn rejects_overflowing_amounts() {
        assert!(utxos(&[u64::MAX, 2], &[1]).is_err());
        // An unchecked output sum wraps to 1, passing the positive-fee check.
        assert!(utxos(&[100], &[u64::MAX, 2]).is_err());
    }

    #[test]
    fn accepts_non_overflowing_amounts_with_positive_fees() {
        let max = u64::MAX;
        let tx = utxos(&[max - 1, 1], &[max - 1]).unwrap();
        assert_eq!(tx.gross_outflow_amount(), Amount::from_sat(1));
    }
}
