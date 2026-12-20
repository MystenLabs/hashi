# Guardian proofs

Lean proofs about the Guardian rate limiter and the withdrawal handler.
The proofs are about the Aeneas translation of the Rust code, not about a hand-written model.
For the handler, Aeneas translates a sync copy that a script makes. See "The sync copy".

This file is a short guide. `review/WithdrawalSpec.lean` has the exact statement.
Its header has the full text of each assumption and of each limit.

## The theorem

Start from any enclave. Make any list of calls to the handler `standard_withdrawal`.
Take any window `[a, b]` of Guardian clock values. Then:

- `WithdrawalOutflowBound`: the outflow of the accepted calls with a clock value in the window
  is at most `max_bucket_capacity` plus `refill_rate` × (`b - a` + 2100 seconds).
  With no limiter in the enclave, that outflow is 0.

The outflow of one call is the input amounts minus the internal output amounts.
The bound also holds for a committee that signs each request.

The theorem is `withdrawal_outflow_bound` in `review/WithdrawalTheorem.lean`.
`no-review/WithdrawalProof.lean` also has `accepted_call_signs`.
It is a draft for a second theorem, not a result.

## The assumptions

Lean checks the theorem for the Lean translation.
These assumptions connect the theorem to the Guardian binary and to real BTC.
Lean checks none of them. "Assumptions" in the spec header has the reasons for each one.

1. The sync copy has the same behaviour as the real handler.
2. A Rust function with no body in Lean has no effect other than its return value.
3. `wireOutflow` is the BTC that leaves the pool.
4. A panic stops the Guardian process.
5. Charon, Aeneas, and Lean are correct.

### The functions with no body

`no-review/Generated/FunsExternal.lean` has one Lean `axiom` for each of these functions.
An axiom there gives only a name and a type. It does not state a property.
`no-review/Generated/TypesExternal.lean` has the same for 26 Rust types.

| Group | Functions |
|---|---|
| The certificate check (1) | `verify_hashi_cert` |
| The clock (1) | `now_timestamp_ms` |
| Cryptography, Bitcoin, and signed bytes (10) | `sign_btc_tx`, `signing_messages_and_txid`, `validate_address_for_network`, `Keypair::x_only_public_key`, `CommitteeSignature::from_bytes`, `GuardianSigned::sign`, and `INTENT` and `payload_bytes` of the two signing traits |
| Hashi checks and helpers (7) | `assert_positive_fees`, `assert_non_zero_amounts`, `assert_unique_inputs`, `StandardWithdrawalRequest::wid`, `GuardianResponse::new`, one `From`, and one `Clone` |
| Error text (8) | `alloc::fmt::format`, `to_string`, `String::from`, `anyhow::__private::format_err`, three `fmt` functions, and `core::hint::must_use` |
| `Option` helpers (4) | `as_ref`, `ok_or_else`, `copied`, and `==` |

Three points about this table:

- `verify_hashi_cert` has no body by choice. `extract.sh` gives Charon the flag `--opaque` for it.
- `Enclave::sign` calls `now_timestamp_ms` for the timestamp of the response.
  The handler gets the Guardian clock of the theorem as an input, from `service.rs`.
- The three `assert_` checks in `TxUTXOs::new` have no body. The bound does not depend on them.

## What the proofs do not show

"Scope notes" and "Assumptions" in the spec header have the detail of each item.

- That the handler accepts a correct request. The theorem is an upper bound only.
- The other handlers.
- The transaction that an accepted call signs, and the on-chain input amounts.
- The record that the handler writes to S3.
- The recovery path of the committee key.
- Restarts. The bound is for one enclave session.
- Real time. The window `[a, b]` is a range of Guardian clock values.
- That a request cannot cause a panic.
- A run in which `next_seq` of the limiter comes to `u64::MAX`.

## What to review

A person must read each line of these files.

| File | What to check |
|---|---|
| `review/WithdrawalSpec.lean` | The statement, the assumptions, and two TODO items. A wrong statement makes the proof worthless. |
| `review/WithdrawalTheorem.lean` | The type of the theorem is `WithdrawalOutflowBound`. |
| `review/sync-copy.patch` | The edits that make the sync copy. Each edit keeps the behaviour of the handler. |
| `review/extract.sh` | It applies only that patch, and it gives the correct flags to Charon. In the Aeneas output, it changes only the `Source:` comments. |
| `review/check_axioms.py` | It permits only the standard Lean axioms and the axioms in `no-review/Generated/`. |
| `.github/workflows/guardian-proof.yml` | It runs the three checks in "When the Rust code changes". |
| `lakefile.toml` | The `Review` library reads `review/`, and the `NoReview` library reads `no-review/`. |

The files in `no-review/` need no review of each line:

- Lean checks each proof. A wrong proof does not build.
- CI checks that `no-review/Generated/` is the output of `extract.sh`.
- CI checks that the theorem uses no `sorry` and no hand-written axiom.

These checks stop a mistake. They do not stop an attack from a hostile proof file.
Such a file can print a false axiom report.
It can also switch off the kernel check of Lean with `set_option debug.skipKernelTC true`.
An independent kernel check, for example with `lean4checker`, is a possible later step.

One optional check: read the `axiom` lines in `no-review/Generated/FunsExternal.lean` and
`TypesExternal.lean`. Each one has a name and a type, and no property.

## Files

`review/` has the first five files of the table above.
`no-review/` has the files that Lean checks, and one tool.

| File | Content |
|---|---|
| `no-review/WithdrawalProof.lean` | The last steps and the result: the proof of the statement. |
| `no-review/HandlerProof.lean` | Facts about one call to the handler. |
| `no-review/RequestProof.lean` | Facts about the path from the wire request to the limiter amount. |
| `no-review/LimiterProof.lean` | Facts about the rate limiter. |
| `no-review/Basics.lean` | General lemmas about the Aeneas model of Rust. They name no Hashi code. |
| `no-review/LimiterSanity.lean` | An example that shows that an accepted limiter call exists. |
| `no-review/Generated/Types.lean` | Aeneas output: the Rust types with a definition in Lean. |
| `no-review/Generated/Funs.lean` | Aeneas output: the Rust functions with a body in Lean. |
| `no-review/Generated/TypesExternal.lean` | Aeneas output: one `axiom` for each Rust type with no definition in Lean. |
| `no-review/Generated/FunsExternal.lean` | Aeneas output: one `axiom` for each Rust function with no body in Lean. |
| `no-review/make_patch.py` | A tool that writes `sync-copy.patch`. The build does not use it. |

`extract.sh` writes the four files in `no-review/Generated/`. They are in git. Do not edit them.
CI fails if they are not up to date. See "When the Rust code changes".

## The sync copy

Aeneas cannot translate an `async` function, the `tracing` macros, or the `serde` traits.
`extract.sh` copies the workspace and applies `sync-copy.patch` to the copy:

- The handler becomes a sync function.
- The log lines go away.
- The S3 withdrawal log becomes a list in the enclave, `mock_withdrawal_log`.
- The signing traits `IntentMessage` and `GuardianSigningIntent` get a `payload_bytes` method
  in place of the `Serialize` supertrait. The signed bytes do not change.

`extract.sh` stops if a line of the patch does not match the Rust code.
Then run `python3 no-review/make_patch.py` and review the new patch.

## How to run

To check the proofs:

1. Install [elan](https://github.com/leanprover/elan), the Lean version manager.
2. Run the commands below from this directory.

```sh
lake exe cache get
lake build 2>&1 | tee /tmp/guardian-build.log
python3 review/check_axioms.py /tmp/guardian-build.log no-review/Generated \
  withdrawal_outflow_bound accepted_call_signs accepted_call
```

To translate the Rust code again:

1. Download the Aeneas release `nightly-2026.11.19-8f4466d` for your platform.
   It contains `aeneas`, `charon`, and `charon-driver`.
2. Install the Rust toolchain in the `rust-toolchain` file of that release.
3. Run the command below from this directory. It writes `no-review/Generated/` again.

```sh
CHARON=/path/to/charon AENEAS=/path/to/aeneas ./review/extract.sh
```

`extract.sh` gives Charon the option `--sysroot default`, the standard library files of the
Rust toolchain. The Charon default is its own copy with the body of each standard function.
The dependency `crc-fast` does not link against that copy, and the proofs do not need those bodies.

`extract.sh` changes only the `Source:` comments of the Aeneas output.
It removes the line positions.
It also removes the registry path, the version, and the hash of each dependency.
Thus a Rust edit that only moves lines does not change `no-review/Generated/`.
A new version of a dependency does not change these comments. It can change other text.
For example, `Cargo.lock` has two versions of `secp256k1`, so Aeneas names one `secp256k1_1`.

## The axioms

The build makes Lean print three axiom reports.
`review/WithdrawalTheorem.lean` gives the report of `withdrawal_outflow_bound`.
`no-review/WithdrawalProof.lean` gives the report of the draft `accepted_call_signs`.
`no-review/LimiterSanity.lean` gives the report of the example `accepted_call`.
A report lists each axiom that the theorem uses.
`review/check_axioms.py` reads the reports from the build log.
It passes if each theorem has one report, and each report has only these axioms:

- `propext`, `Classical.choice`, and `Quot.sound`, the standard Lean axioms.
- An axiom in `no-review/Generated/TypesExternal.lean`: a Rust type with no definition in Lean.
- An axiom in `no-review/Generated/FunsExternal.lean`: a Rust function with no body in Lean.

`Types.lean`, `Funs.lean`, and the proof files have no axiom.
A `sorry` in a proof is in a report as the axiom `sorryAx`.
The script names no Hashi item, so a different Aeneas project can use the same file.

## When the Rust code changes

Run `./review/extract.sh` and `lake build` again. If the change breaks a statement, the build fails.
Commit the changed files in `no-review/Generated/` together with the Rust change.

The CI job `Guardian Lean Proof` (`.github/workflows/guardian-proof.yml`) does three checks:

1. It runs `./review/extract.sh`. It fails if `no-review/Generated/` is then different from
   the files in git.
2. It runs `lake build`. It fails if Lean rejects a proof.
3. It runs `review/check_axioms.py`. It fails if a theorem does not have exactly one axiom
   report. It fails if a report has an axiom that is not a standard Lean axiom or an axiom
   in `no-review/Generated/`.
   Thus the job fails if one of the three theorems uses a `sorry`, a hand-written axiom,
   or `native_decide`.

The job runs for a change to the Guardian crate, the types crate, this folder,
`Cargo.toml`, `Cargo.lock`, or the workflow file.
A change to a file in `review/` needs a new review of that file.
