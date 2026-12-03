-- Copyright (c) Mysten Labs, Inc.
-- SPDX-License-Identifier: Apache-2.0
/-
The proof of the statement in `review/WithdrawalSpec.lean`.
Lean checks this file. It needs no human review.

Why it exists:
This file has the last steps and the result. Each other proof file has the facts for them:
`Basics.lean`, `LimiterProof.lean`, `RequestProof.lean`, and `HandlerProof.lean`.

What it holds:
- `runRequests`, `applyRequests_eq`, `run_none`, and `run_some` are about a run of calls.
  They take the facts about one call through the list of requests.
- `withdrawal_outflow_bound_proof` proves the statement `WithdrawalOutflowBound`.
  `review/WithdrawalTheorem.lean` uses it for the theorem `withdrawal_outflow_bound`.
- `AcceptedCallSigns` and its proof `accepted_call_signs` are a draft for the TODO in
  `review/WithdrawalSpec.lean`.
- The `#print axioms` line at the end gives the axiom report of the draft.
  The report lists each axiom that the draft uses. CI reads the report.
-/
import HandlerProof
open Aeneas Aeneas.Std Result
open hashi_guardian hashi_types guardian.limiter
open hashi_guardian.enclave (Enclave)
open hashi_guardian.withdraw_mode.standard_withdrawal (standard_withdrawal)

/-! ## A run of calls -/

/-- The loop of `applyRequests` as a recursive function, from any `signedOut` value. -/
noncomputable def runRequests (a b : ℕ) (g : Enclave) (signedOut : ℕ) :
    List Request → Result (Enclave × ℕ)
  | [] => ok (g, signedOut)
  | r :: rest => do
    let (result, next) ← standard_withdrawal g r.wire r.now
    match result with
    | .Ok _ =>
      runRequests a b next
        (if a ≤ r.now.val ∧ r.now.val ≤ b then signedOut + wireOutflow r.wire else signedOut) rest
    | .Err _ => runRequests a b next signedOut rest

theorem applyRequests_eq (g : Enclave) (requests : List Request) (a b : ℕ) :
    applyRequests g requests a b = runRequests a b g 0 requests := by
  unfold applyRequests
  generalize (0 : ℕ) = signedOut
  induction requests generalizing g signedOut with
  | nil => simp [runRequests]; rfl
  | cons r rest ih =>
    simp only [List.forIn_cons, runRequests, bind_assoc]
    show Std.bind _ _ = Std.bind _ _
    congr 1
    funext ⟨result, next⟩
    cases result with
    | Ok response =>
      by_cases hnow : a ≤ r.now.val ∧ r.now.val ≤ b
      · simpa [hnow] using ih next (signedOut + wireOutflow r.wire)
      · simpa [hnow] using ih next signedOut
    | Err e => simpa using ih next signedOut

theorem run_none {a b : ℕ} (requests : List Request) :
    ∀ {g final : Enclave} {signedOut : ℕ}, g.state.rate_limiter = none →
      runRequests a b g 0 requests = ok (final, signedOut) → signedOut = 0 := by
  induction requests with
  | nil =>
    intro g final signedOut _ h
    obtain ⟨_, rfl⟩ := Prod.mk.inj (ok_injective h)
    rfl
  | cons r rest ih =>
    intro g final signedOut hl h
    rw [runRequests] at h
    obtain ⟨⟨result, next⟩, h1, h2⟩ := bind_eq_ok.mp h
    obtain ⟨⟨e, rfl⟩, hnext⟩ := step_none hl h1
    exact ih hnext h2

theorem run_some {l0 : RateLimiter} {a b : ℕ} (requests : List Request) :
    ∀ {g final : Enclave} {l : RateLimiter} {spent signedOut : ℕ},
      g.state.rate_limiter = some l →
      RunInv l0 a b l spent → runRequests a b g spent requests = ok (final, signedOut) →
      ∃ l', RunInv l0 a b l' signedOut := by
  induction requests with
  | nil =>
    intro g final l spent signedOut _ hinv h
    obtain ⟨_, rfl⟩ := Prod.mk.inj (ok_injective h)
    exact ⟨l, hinv⟩
  | cons r rest ih =>
    intro g final l spent signedOut hl hinv h
    rw [runRequests] at h
    obtain ⟨⟨result, next⟩, h1, h2⟩ := bind_eq_ok.mp h
    have hstep := step_some hl hinv h1
    cases result with
    | Err e =>
      obtain ⟨l', hl', hinv'⟩ := hstep
      exact ih hl' hinv' h2
    | Ok response =>
      obtain ⟨l', hl', hinv'⟩ := hstep
      exact ih hl' hinv' h2

/-! ## The result -/

/-- The result. `WithdrawalOutflowBound` is the statement in `WithdrawalSpec.lean`. -/
theorem withdrawal_outflow_bound_proof : WithdrawalOutflowBound := by
  intro initial final requests a b signedOut hrun
  rw [applyRequests_eq] at hrun
  split
  · next hl => exact run_none requests hl hrun
  · next l hl =>
    obtain ⟨l', hinv⟩ :=
      run_some (l0 := l) requests hl ⟨rfl, Nat.zero_le _, fun _ => Or.inl rfl⟩ hrun
    exact runInv_bound hinv

/-! ## Draft: what an accepted call signs -/

/-- Draft for the TODO in `review/WithdrawalSpec.lean`: what an accepted call signs.

The signatures in the response are the output of `sign_btc_tx` for one transaction:
- `utxos` has the inputs of `wire`, and the outputs of `wire` in the same order,
  each after the address check.
- `messages` is the output of `signing_messages_and_txid` for `utxos`.
- `keypair` is the BTC key of the enclave. -/
noncomputable def AcceptedCallSigns : Prop :=
  ∀ (enclave next : Enclave) (wire : guardian.SignedStandardWithdrawalRequestWire) (now : U64)
    response,
    standard_withdrawal enclave wire now = ok (.Ok response, next) →
    ∃ network, ∃ utxos : bitcoin.utxo.TxUTXOs,
    ∃ keypair pubkey parity masterKey messages txid signatures,
      enclave.config.bitcoin_network = ok (.Ok network) ∧
      utxos.inputs = wire.data.utxos.inputs ∧
      List.Forall₂ (CheckedOutput network) wire.data.utxos.outputs.val utxos.outputs.val ∧
      init_once.InitOnce.get enclave.config.enclave_btc_keypair = ok (some keypair) ∧
      secp256k1_1.key.Keypair.x_only_public_key keypair = ok (pubkey, parity) ∧
      init_once.InitOnce.get enclave.config.hashi_btc_master_pubkey = ok (some masterKey) ∧
      bitcoin.utxo.TxUTXOs.signing_messages_and_txid utxos pubkey masterKey
        = ok (messages, txid) ∧
      bitcoin.utxo.sign_btc_tx (alloc.vec.Vec.deref messages) keypair = ok signatures ∧
      next.sign responseIntent { enclave_signatures := signatures } = ok response

theorem accepted_call_signs : AcceptedCallSigns := by
  intro g g' wire now response h
  rcases handler_cases h with ⟨⟨e, he⟩, _⟩ |
    ⟨network, utxos, _, _, _, _, r, es, hnet, hin, hout, _, _, _, _, _, hcase⟩
  · cases he
  rcases hcase with ⟨_, ⟨e, he⟩, _⟩ |
    ⟨post, signatures, record, response', log, _, hresp, _, _, _, hsign, _, _, _, hresponse⟩
  · cases he
  obtain rfl := core.result.Result.Ok.inj hresp
  obtain ⟨keypair, pubkey, parity, masterKey, messages, hkp, hpk, hmk, hmsgs, hsigs⟩ :=
    btc_sign_ok hsign
  exact ⟨network, utxos, keypair, pubkey, parity, masterKey, messages, _, signatures, hnet, hin,
    hout, hkp, hpk, hmk, hmsgs, hsigs, hresponse⟩

-- `pp.fullNames` gives each axiom its full name. CI compares the names with `Generated/`.
set_option pp.fullNames true in
#print axioms accepted_call_signs
