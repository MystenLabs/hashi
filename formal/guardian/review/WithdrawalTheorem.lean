-- Copyright (c) Mysten Labs, Inc.
-- SPDX-License-Identifier: Apache-2.0
/-
The theorem for the statement in `WithdrawalSpec.lean`. Its proof is in `no-review/`.
This line cannot be in `WithdrawalSpec.lean`, because the proof files import that file.
A person checks that the type of the theorem is `WithdrawalOutflowBound`.
-/
import WithdrawalSpec
import WithdrawalProof

theorem withdrawal_outflow_bound : WithdrawalOutflowBound :=
  withdrawal_outflow_bound_proof

set_option pp.fullNames true in
#print axioms withdrawal_outflow_bound
