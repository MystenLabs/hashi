// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

mod contents;
mod pins;
mod ratchet;
mod reader;
mod summary;
#[cfg(test)]
pub(crate) mod test_support;

pub use contents::ContentsError;
pub use contents::ExecutionDigests;
pub use contents::checkpoint_transactions;
pub use pins::pinned_anchor;
pub use ratchet::CheckError;
pub use ratchet::Checked;
pub use ratchet::CheckpointVerifier;
pub use ratchet::SignedSummary;
pub use ratchet::SummarySource;
pub use summary::SummaryHeader;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationMode {
    /// Verify and count, but act on what the endpoint reports.
    Shadow,
    /// Move the clock only on verified checkpoints.
    Enforce,
}
