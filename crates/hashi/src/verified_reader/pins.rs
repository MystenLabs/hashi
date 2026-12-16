// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::config::AnchorCommittee;
use crate::constants::SUI_MAINNET_CHAIN_ID;
use crate::constants::SUI_TESTNET_CHAIN_ID;

const MAINNET: &str = include_str!("pins/mainnet.toml");
const TESTNET: &str = include_str!("pins/testnet.toml");

pub fn pinned_anchor(chain_id: &str) -> Option<anyhow::Result<AnchorCommittee>> {
    let pin = match chain_id {
        SUI_MAINNET_CHAIN_ID => MAINNET,
        SUI_TESTNET_CHAIN_ID => TESTNET,
        _ => return None,
    };
    Some(toml::from_str(pin).map_err(Into::into))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verified_reader::CheckpointVerifier;

    #[test]
    fn each_pin_is_an_anchor_the_verifier_accepts() {
        for (chain_id, epoch) in [(SUI_MAINNET_CHAIN_ID, 1275), (SUI_TESTNET_CHAIN_ID, 1244)] {
            let anchor = pinned_anchor(chain_id).unwrap().unwrap();
            assert_eq!(anchor.epoch, epoch);
            CheckpointVerifier::<sui_rpc::Client>::new(anchor.committee().unwrap(), vec![])
                .unwrap();
        }
        assert!(pinned_anchor("4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6T").is_none());
    }
}
