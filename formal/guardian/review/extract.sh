#!/usr/bin/env bash
# Copyright (c) Mysten Labs, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Translate the Guardian withdrawal handler and the rate limiter from Rust to Lean.
# The output is the folder `no-review/Generated/`. Do not edit those files.
# The folder is in git. Run this script after a change to the translated Rust code.
# Then commit the result. CI fails if the folder is not up to date.
#
# Steps:
# 1. Copy the workspace.
# 2. Apply `sync-copy.patch` to the copy. The patch makes the handler sync.
# 3. Run Charon and Aeneas.
# 4. Write `no-review/Generated/`.
#
# Requirements: `charon` and `aeneas` from the Aeneas release in `README.md`.
# Set `CHARON` and `AENEAS` if the tools are not on `PATH`.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
charon="${CHARON:-charon}"
aeneas="${AENEAS:-aeneas}"
# Charon uses its own Rust compiler. A separate directory keeps the usual build cache valid.
target="${CHARON_TARGET_DIR:-$repo/target/charon}"
# The work directory has a fixed path, so that Cargo can use its cache again.
work="$target/extract-work"
copy="$work/workspace"

rm -rf "$work"
mkdir -p "$copy"

# 1. Copy the workspace.
rsync -a --exclude /target --exclude /.git --exclude /node_modules --exclude .lake \
  "$repo/" "$copy/"

# 2. Make the handler sync. `--fuzz=0` stops the script if a line of the patch does not match.
patch -p1 --fuzz=0 -d "$copy" <"$here/sync-copy.patch"

# 3. Run Charon and Aeneas.
#    `--sysroot default` uses the standard library files of the Rust toolchain.
#    With the Charon default, the C library of the dependency `crc-fast` does not link.
#    `--include` gives an item outside this crate its real body. A pattern `m::_::f` is each
#    method `f` in module `m`. A pattern `m::_` is each item of module `m` that the handler uses.
#    The list is the path from the wire request to the outflow.
#    `--opaque` gives a function no body. The proof holds for each pure function in its place.
(
  cd "$copy/crates/hashi-guardian"
  CARGO_TARGET_DIR="$target" "$charon" cargo --preset=aeneas --sysroot default \
    --start-from 'crate::withdraw_mode::standard_withdrawal::standard_withdrawal' \
    --include 'hashi_types::guardian::limiter::_' \
    --include 'hashi_types::guardian::lifecycle::_' \
    --include 'hashi_types::guardian::StandardWithdrawalRequest' \
    --include 'hashi_types::guardian::_::utxos' \
    --include 'hashi_types::guardian::_::seq' \
    --include 'hashi_types::guardian::_::timestamp_secs' \
    --include 'hashi_types::guardian::{impl hashi_types::guardian::AddressValidation<_> for _}' \
    --include 'hashi_types::bitcoin::utxo::TxUTXOs' \
    --include 'hashi_types::bitcoin::utxo::ExternalOutputUTXO' \
    --include 'hashi_types::bitcoin::utxo::check_output_address' \
    --include 'hashi_types::bitcoin::utxo::check_output_addresses' \
    --include 'hashi_types::bitcoin::utxo::_::new' \
    --include 'hashi_types::bitcoin::utxo::_::gross_outflow_amount' \
    --include 'hashi_types::bitcoin::utxo::{impl core::clone::Clone for hashi_types::bitcoin::utxo::InternalOutputUTXO}' \
    --include 'hashi_types::committee::SignedMessage' \
    --include 'hashi_types::committee::_::into_parts' \
    --include 'hashi_types::committee::_::message' \
    --include 'hashi_types::committee::_::new' \
    --include 'bitcoin_units::amount::_' \
    --include 'sui_sdk_types::address::{impl core::clone::Clone for sui_sdk_types::address::Address}' \
    --opaque 'crate::withdraw_mode::verify_hashi_cert' \
    --dest-file "$work/hashi_guardian.llbc" -- -p hashi-guardian --lib
)
#    `-split-files` puts the items with no body in files of their own.
"$aeneas" -backend lean -split-files -dest "$work/lean" -no-progress-bar \
  "$work/hashi_guardian.llbc"

# 4. Write `no-review/Generated/`.
#    Delete the old folder first. A file that Aeneas does not make now must not stay.
gen="$here/../no-review/Generated"
rm -rf "$gen"
mkdir "$gen"
cp "$work/lean/Types.lean" "$work/lean/Funs.lean" "$gen/"
#    Aeneas gives the two files of items with no body a `_Template` name.
#    We do not write a body for an item: each item stays a Lean `axiom`.
cp "$work/lean/TypesExternal_Template.lean" "$gen/TypesExternal.lean"
cp "$work/lean/FunsExternal_Template.lean" "$gen/FunsExternal.lean"
#    Aeneas names the modules `HashiGuardian.<file>`. This project names them `Generated.<file>`.
sed -i.bak 's/import HashiGuardian\./import Generated./' "$gen"/*.lean
#    The two commands below change only the lines with a `Source:` comment.
#    Remove the line positions. A Rust edit that only moves lines must not change `Generated/`.
sed -E -i.bak '/Source: /s/, lines [0-9]+:[0-9]+-[0-9]+:[0-9]+//g' "$gen"/*.lean
#    Remove the version and the hash of each dependency from the paths. Keep the crate name.
#    A new version of a dependency must not change these comments.
sed -E -i.bak \
  -e "/Source: /s#/cargo/registry/src/[^/']+/([^/']+)-[0-9]+\.[0-9]+\.[0-9]+[^/']*/#\1/#g" \
  -e "/Source: /s#/cargo/git/checkouts/([^/']+)-[0-9a-f]+/[0-9a-f]+/#\1/#g" "$gen"/*.lean
rm "$gen"/*.bak
echo "Wrote no-review/Generated/"
