-- Copyright (c) Mysten Labs, Inc.
-- SPDX-License-Identifier: Apache-2.0
/-
General lemmas about the Aeneas model of Rust.
Lean checks this file. It needs no human review.

Why it exists:
The proof files use the same small facts about Rust results, integers, loops, and vectors.
No lemma in this file names Hashi code.

Terms:
- `Result` is the Aeneas type for a Rust computation. `ok v` means "returned `v`, no panic".
- `core.result.Result` is the Rust `Result` type. Its values are `.Ok v` and `.Err e`.

What it holds:
- Results: `bind_eq_ok` splits two steps in sequence that return a value.
- Integers: `sub_eq_ok` gives the value of a plain `-` that returns.
  `checked_add_expect` gives the value of a `checked_add` with `expect` that returns.
  `sat_add_val` and `sat_sub_val` give the value of `saturating_add` and `saturating_sub`.
- The `?` operator and the standard methods: `branch_continue`, `residual_err`, and
  `early_exit` are about the two branches of `?`. `expect_ok`, `ok_or_ok`, `map_err_ok_inv`,
  and `push_ok` are about the Rust methods with those names.
- Loops over a slice: `loop_ok` is an induction rule for a Rust loop that returns.
  `iter_next` is about one `next` call on a slice iterator.
-/
import Aeneas
open Aeneas Aeneas.Std Result
open core.result.Result.Insts (CoreOpsTry.branch CoreOpsTry_traitFromResidualResult.from_residual)

/-! ## Results -/

/-- Two steps in sequence return `v`: the first step returns `a`, and the second returns `v`. -/
theorem bind_eq_ok {α β} {m : Result α} {f : α → Result β} {v : β} :
    Std.bind m f = ok v ↔ ∃ a, m = ok a ∧ f a = ok v := by
  constructor
  · intro h
    induction m using Result.cases with
    | ret a => exact ⟨a, rfl, by simpa using h⟩
    | vis i k => have := congrArg Result.match h; simp at this
    | div => have := congrArg Result.match h; simp at this
  · rintro ⟨a, rfl, h⟩
    simpa using h

/-! ## Integers -/

/-- A plain subtraction that returns gives the exact difference. -/
theorem sub_eq_ok {x y z : U64} (h : x - y = ok z) : z.val + y.val = x.val := by
  have := UScalar.sub_equiv x y
  rw [h] at this
  simp at this
  omega

/-- A checked addition that returns gives the exact sum. -/
theorem checked_add_expect {x y z : U64} {msg}
    (h : core.option.Option.expect (U64.checked_add x y) msg = ok z) :
    z.val = x.val + y.val := by
  have hs := U64.checked_add_bv_spec x y
  split at hs
  · rename_i w hw
    simp [hw, core.option.Option.expect, Result.ofOption] at h
    subst h
    omega
  · rename_i hw
    simp [hw, core.option.Option.expect, Result.ofOption] at h

/-- A number in the `u64` range keeps its value as a bit vector. -/
theorem toNat_ofNat_u64 (n : ℕ) (h : n ≤ U64.max) :
    (BitVec.ofNat UScalarTy.U64.numBits n).toNat = n := by
  simp only [BitVec.toNat_ofNat, UScalarTy.U64_numBits_eq]
  exact Nat.mod_eq_of_lt (by simp [U64.max_eq] at h; omega)

/-- `saturating_add` stops at `u64::MAX`. -/
theorem sat_add_val (x y : U64) :
    (core.num.U64.saturating_add x y).val = min U64.max (x.val + y.val) := by
  simp only [core.num.U64.saturating_add, UScalar.saturating_add, UScalar.val,
    UScalar.max_UScalarTy_U64_eq]
  exact toNat_ofNat_u64 _ (Nat.min_le_left _ _)

/-- `saturating_sub` stops at 0, as the subtraction of natural numbers does. -/
theorem sat_sub_val (x y : U64) : (core.num.U64.saturating_sub x y).val = x.val - y.val := by
  have hx : x.val ≤ U64.max := by scalar_tac
  simp only [core.num.U64.saturating_sub, UScalar.saturating_sub, UScalar.val]
  rw [toNat_ofNat_u64 _ (by simp only [UScalar.val] at hx; omega)]
  omega

/-! ## The `?` operator and the standard methods -/

/-- The `Ok` branch of the `?` operator: the value is `.Ok v`. -/
theorem branch_continue {α E : Type} {r : core.result.Result α E} {v : α}
    (h : CoreOpsTry.branch r = ok (.Continue v)) : r = .Ok v := by
  cases r <;> simp [CoreOpsTry.branch] at h
  rw [h]

/-- The `Err` branch of the `?` operator: the function returns an error. -/
theorem residual_err {α β E : Type} {r : core.result.Result α E}
    {residual : core.result.Result Never E} {result : core.result.Result β E}
    (hcf : CoreOpsTry.branch r = ok (.Break residual))
    (h : CoreOpsTry_traitFromResidualResult.from_residual β (core.convert.FromSame E) residual
      = ok result) :
    ∃ e, result = .Err e := by
  cases r with
  | Ok v => simp [CoreOpsTry.branch] at hcf
  | Err e =>
    simp [CoreOpsTry.branch] at hcf
    subst hcf
    simp [CoreOpsTry_traitFromResidualResult.from_residual] at h
    exact ⟨_, h.symm⟩

/-- The `Err` branch of the `?` operator: the function returns the error and state `g`. -/
theorem early_exit {α β E S : Type} {r : core.result.Result α E}
    {residual : core.result.Result Never E} {g g' : S} {result : core.result.Result β E}
    (hcf : CoreOpsTry.branch r = ok (.Break residual))
    (h : (do
      let r1 ← CoreOpsTry_traitFromResidualResult.from_residual β (core.convert.FromSame E) residual
      ok (r1, g)) = ok (result, g')) :
    (∃ e, r = .Err e) ∧ (∃ e, result = .Err e) ∧ g' = g := by
  cases r with
  | Ok v => simp [CoreOpsTry.branch] at hcf
  | Err e =>
    simp [CoreOpsTry.branch] at hcf
    subst hcf
    simp [CoreOpsTry_traitFromResidualResult.from_residual] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨⟨_, rfl⟩, ⟨_, rfl⟩, rfl⟩

/-- An `expect` call that returns: the value is `.Ok v`. -/
theorem expect_ok {α E : Type} {inst : core.fmt.Debug E} {r : core.result.Result α E} {msg : Str}
    {v : α} (h : core.result.Result.expect inst r msg = ok v) : r = .Ok v := by
  cases r <;> simp [core.result.Result.expect] at h
  rw [h]

/-- A `push` call that returns adds the element at the end. -/
theorem push_ok {α : Type} {v v' : alloc.vec.Vec α} {x : α}
    (h : alloc.vec.Vec.push v x = ok v') : v'.val = v.val ++ [x] := by
  simp only [alloc.vec.Vec.push] at h
  split at h
  · simp at h
    rw [← h]
    simp
  · simp at h

/-- `map_err` keeps an `Ok` value. -/
theorem map_err_ok_inv {T E F O : Type} {inst : core.ops.function.FnOnce O E F}
    {r : core.result.Result T E} {f : O} {v : T}
    (h : core.result.Result.map_err inst r f = ok (.Ok v)) : r = .Ok v := by
  cases r with
  | Ok w => simp at h; rw [h]
  | Err e =>
    replace h := bind_eq_ok.mp h; obtain ⟨m, _, h⟩ := h
    simp at h

/-- An `ok_or` call that gives `.Ok v`: the option is `some v`. -/
theorem ok_or_ok {α E : Type} {o : Option α} {e : E} {v : α}
    (h : core.option.Option.ok_or o e = ok (.Ok v)) : o = some v := by
  cases o <;> simp [core.option.Option.ok_or] at h
  rw [h]

/-! ## Loops over a slice -/

/-- Induction rule for a loop that returns. `inv` holds at each step, and `measure` goes down. -/
theorem loop_ok {α β : Type} (body : α → Result (ControlFlow α β)) (measure : α → ℕ)
    (inv : α → Prop) (post : β → Prop)
    (hbody : ∀ x r, inv x → body x = ok r →
      match r with
      | .done y => post y
      | .cont x' => inv x' ∧ measure x' < measure x) :
    ∀ x y, inv x → loop body x = ok y → post y := by
  intro x
  induction hm : measure x using Nat.strong_induction_on generalizing x with
  | _ n ih =>
    intro y hinv hl
    unfold loop at hl
    replace hl := bind_eq_ok.mp hl; obtain ⟨r, hr, hl⟩ := hl
    have hb := hbody x r hinv hr
    cases r with
    | done z =>
      obtain rfl := ok_injective hl
      exact hb
    | cont x' => exact ih (measure x') (hm ▸ hb.2) x' rfl y hb.1 hl

/-- One `next` call on a slice iterator: the end, or the element at index `i`. -/
theorem iter_next {T : Type} {it it' : core.slice.iter.Iter T} {o : Option T}
    (h : core.slice.iter.IteratorSliceIter.next it = ok (o, it')) :
    it'.slice = it.slice ∧
    ((o = none ∧ it.slice.val.length ≤ it.i) ∨
     (∃ x, o = some x ∧ it'.i = it.i + 1 ∧ it.i < it.slice.val.length ∧
       it.slice.val.take (it.i + 1) = it.slice.val.take it.i ++ [x])) := by
  unfold core.slice.iter.IteratorSliceIter.next at h
  split at h
  · rename_i hlt
    simp at h
    obtain ⟨rfl, rfl⟩ := h
    have hlt' : it.i < it.slice.val.length := by simpa using hlt
    refine ⟨rfl, Or.inr ⟨_, rfl, rfl, hlt', ?_⟩⟩
    rw [List.take_add_one, List.getElem?_eq_getElem hlt']
    rfl
  · rename_i hlt
    simp at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨rfl, Or.inl ⟨rfl, by simpa using hlt⟩⟩
