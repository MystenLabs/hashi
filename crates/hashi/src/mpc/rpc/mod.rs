// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

mod caller_membership;
mod gates;
mod p2p_channel;
mod proto_conversions;
pub(crate) mod response_checks;
mod service;

pub use p2p_channel::RpcP2PChannel;
pub(crate) use proto_conversions::public_output_response_limit;
pub(crate) use service::avid_batch_ceiling;
pub(crate) use service::signing_error_to_status;

#[cfg(test)]
pub(crate) fn complain_error_as_the_caller_sees_it(
    e: crate::mpc::types::MpcError,
) -> crate::communication::ChannelError {
    p2p_channel::map_complain_status(service::mpc_error_to_status(e))
}
