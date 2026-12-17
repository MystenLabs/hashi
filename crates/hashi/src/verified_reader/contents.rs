// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use sui_sdk_types::Digest;
use sui_sdk_types::hash::Hasher;

use super::reader::DecodeError;
use super::reader::Reader;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExecutionDigests {
    pub transaction: Digest,
    pub effects: Digest,
}

#[derive(Debug, thiserror::Error)]
pub enum ContentsError {
    #[error(
        "checkpoint contents hash to {actual}, not to their summary's content digest {expected}"
    )]
    Invalid { expected: Digest, actual: Digest },
    #[error(
        "checkpoint contents match their summary but don't decode at byte {}, so they are in a \
         format this build can't read",
        .0.offset()
    )]
    UnknownFormat(DecodeError),
}

pub fn checkpoint_transactions(
    contents_bcs: &[u8],
    verified_content_digest: Digest,
) -> Result<Vec<ExecutionDigests>, ContentsError> {
    let mut hasher = Hasher::new();
    hasher.update("CheckpointContents::");
    hasher.update(contents_bcs);
    let actual = hasher.finalize();
    if actual != verified_content_digest {
        return Err(ContentsError::Invalid {
            expected: verified_content_digest,
            actual,
        });
    }
    decode(contents_bcs).map_err(ContentsError::UnknownFormat)
}

fn decode(bytes: &[u8]) -> Result<Vec<ExecutionDigests>, DecodeError> {
    let mut reader = Reader::new("contents", bytes);
    let transactions = match reader.uleb128()? {
        0 => {
            let transactions = reader.sequence(execution_digests)?;
            let signatures_at = reader.offset();
            if reader.length()? != transactions.len() {
                return Err(reader.error_at(signatures_at));
            }
            for _ in 0..transactions.len() {
                reader.sequence(Reader::skip_bytes)?;
            }
            transactions
        }
        1 => reader.sequence(|reader| {
            let digests = execution_digests(reader)?;
            reader.sequence(|reader| {
                reader.skip_bytes()?;
                if reader.option_tag()? {
                    reader.u64()?;
                }
                Ok(())
            })?;
            Ok(digests)
        })?,
        _ => return Err(reader.error_at(0)),
    };
    reader.finish()?;
    Ok(transactions)
}

fn execution_digests(reader: &mut Reader<'_>) -> Result<ExecutionDigests, DecodeError> {
    Ok(ExecutionDigests {
        transaction: reader.digest()?,
        effects: reader.digest()?,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use base64ct::Base64;
    use base64ct::Encoding;
    use sui_rpc::field::FieldMask;
    use sui_rpc::field::FieldMaskUtil;
    use sui_rpc::proto::sui::rpc::v2::Checkpoint;
    use sui_rpc::proto::sui::rpc::v2::Epoch;
    use sui_rpc::proto::sui::rpc::v2::GetCheckpointRequest;
    use sui_rpc::proto::sui::rpc::v2::GetEpochRequest;
    use sui_sdk_types::Address;
    use sui_sdk_types::CheckpointContents;
    use sui_sdk_types::CheckpointSummary;
    use sui_sdk_types::CheckpointTransactionInfo;
    use sui_sdk_types::TransactionEffects;
    use sui_sdk_types::UserSignature;

    use super::*;
    use crate::constants::HASHI_MAINNET_OBJECT_ID;
    use crate::constants::SUI_MAINNET_ARCHIVE_RPC;
    use crate::constants::SUI_TESTNET_ARCHIVE_RPC;
    use crate::sui_rpc_client::new_sui_rpc_client;
    use crate::verified_reader::SummaryHeader;

    const TESTNET_HASHI_OBJECT_ID: Address =
        Address::from_static("0x342e908043db6090558ed7766df95bfc3609881b2eac7edb5343dd5bb3ddd1bb");

    const FIXTURES: [(&str, u64, u64); 16] = [
        ("mainnet", 138, 332_221_591),
        ("mainnet", 139, 337_017_610),
        ("mainnet", 140, 342_086_721),
        ("mainnet", 141, 342_451_166),
        ("mainnet", 142, 347_094_946),
        ("mainnet", 144, 352_082_659),
        ("mainnet", 145, 353_881_977),
        ("mainnet", 145, 356_611_782),
        ("testnet", 138, 391_554_296),
        ("testnet", 139, 395_321_362),
        ("testnet", 140, 401_026_518),
        ("testnet", 142, 405_395_974),
        ("testnet", 144, 411_052_723),
        ("testnet", 146, 416_433_149),
        ("testnet", 147, 418_740_232),
        ("testnet", 147, 418_766_193),
    ];

    type Signatures = Vec<(Vec<u8>, Option<u64>)>;

    #[derive(serde_derive::Serialize, serde_derive::Deserialize)]
    struct Fixture {
        summary: String,
        contents: String,
        hashi_effects: Vec<String>,
    }

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/verified_reader/golden_snapshots")
    }

    fn fixture_name(network: &str, protocol_version: u64, checkpoint: u64) -> String {
        format!("{network}-{protocol_version}-{checkpoint}.json")
    }

    fn salted(salt: &str, bytes: &[u8]) -> Digest {
        let mut hasher = Hasher::new();
        hasher.update(salt);
        hasher.update(bytes);
        hasher.finalize()
    }

    fn contents_digest(bytes: &[u8]) -> Digest {
        salted("CheckpointContents::", bytes)
    }

    fn executed(transaction: u8, effects: u8) -> ExecutionDigests {
        ExecutionDigests {
            transaction: Digest::new([transaction; 32]),
            effects: Digest::new([effects; 32]),
        }
    }

    fn ed25519(byte: u8) -> Vec<u8> {
        [&[0][..], &[byte; 64], &[byte; 32]].concat()
    }

    fn signature(byte: u8) -> UserSignature {
        UserSignature::from_bytes(&ed25519(byte)).unwrap()
    }

    fn v2_bytes(transactions: &[(ExecutionDigests, Signatures)]) -> Vec<u8> {
        let entries: Vec<_> = transactions
            .iter()
            .map(|(digests, signatures)| {
                ((digests.transaction, digests.effects), signatures.clone())
            })
            .collect();
        [vec![1], bcs::to_bytes(&entries).unwrap()].concat()
    }

    fn sdk_digests(bytes: &[u8]) -> Vec<ExecutionDigests> {
        bcs::from_bytes::<CheckpointContents>(bytes)
            .unwrap()
            .transactions()
            .iter()
            .map(|info| ExecutionDigests {
                transaction: *info.transaction(),
                effects: *info.effects(),
            })
            .collect()
    }

    #[test]
    fn both_versions_parse_to_the_digests_the_sdk_wrote() {
        let first = executed(1, 2);
        let second = executed(3, 4);
        let v1 = CheckpointContents::new_v1(vec![
            CheckpointTransactionInfo::new(
                first.transaction,
                first.effects,
                vec![signature(5), signature(6)],
            ),
            CheckpointTransactionInfo::new(second.transaction, second.effects, vec![]),
        ]);
        let v2 = CheckpointContents::new_v2(vec![
            CheckpointTransactionInfo::new_with_address_aliases_versions(
                first.transaction,
                first.effects,
                vec![(signature(5), Some(7)), (signature(6), None)],
            ),
            CheckpointTransactionInfo::new_with_address_aliases_versions(
                second.transaction,
                second.effects,
                vec![(signature(8), Some(u64::MAX))],
            ),
        ]);

        for contents in [v1, v2] {
            let bytes = bcs::to_bytes(&contents).unwrap();
            assert_eq!(
                checkpoint_transactions(&bytes, contents.digest()).unwrap(),
                [first, second]
            );
        }
    }

    #[test]
    fn a_signature_scheme_the_sdk_rejects_is_skipped() {
        let digests = executed(1, 2);
        let known = v2_bytes(&[(digests, vec![(ed25519(5), Some(9))])]);
        let mut unknown_scheme = ed25519(5);
        unknown_scheme[0] = 0x7f;
        let unknown = v2_bytes(&[(
            digests,
            vec![(unknown_scheme, None), (vec![0x42; 300], Some(1))],
        )]);

        assert_eq!(sdk_digests(&known), [digests]);
        assert!(bcs::from_bytes::<CheckpointContents>(&unknown).is_err());
        assert_eq!(
            checkpoint_transactions(&unknown, contents_digest(&unknown)).unwrap(),
            [digests]
        );
    }

    #[test]
    fn contents_are_checked_against_the_summary_before_they_are_decoded() {
        let garbage = vec![9; 40];

        assert!(matches!(
            checkpoint_transactions(&garbage, Digest::new([7; 32])),
            Err(ContentsError::Invalid { .. })
        ));
        assert!(matches!(
            checkpoint_transactions(&garbage, contents_digest(&garbage)),
            Err(ContentsError::UnknownFormat(_))
        ));
    }

    #[test]
    fn unknown_versions_and_malformed_layouts_are_an_unknown_format() {
        let valid = v2_bytes(&[(executed(1, 2), vec![(ed25519(5), None)])]);
        let mut unknown_version = valid.clone();
        unknown_version[0] = 2;
        let trailing = [valid.clone(), vec![0]].concat();
        let truncated = valid[..valid.len() - 1].to_vec();
        let unsigned_v1 = [
            vec![0],
            bcs::to_bytes(&vec![(executed(1, 2).transaction, executed(1, 2).effects)]).unwrap(),
            bcs::to_bytes(&Vec::<Vec<Vec<u8>>>::new()).unwrap(),
        ]
        .concat();
        let padded_unsigned_v1 = [unsigned_v1.clone(), vec![0]].concat();

        assert!(checkpoint_transactions(&valid, contents_digest(&valid)).is_ok());
        for bytes in [
            unknown_version,
            trailing,
            truncated,
            unsigned_v1,
            padded_unsigned_v1,
        ] {
            assert!(
                matches!(
                    checkpoint_transactions(&bytes, contents_digest(&bytes)),
                    Err(ContentsError::UnknownFormat(_))
                ),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn historical_hashi_checkpoints_still_decode() {
        let mut stored: Vec<_> = std::fs::read_dir(fixtures_dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".json"))
            .collect();
        stored.sort();
        let mut listed: Vec<_> = FIXTURES
            .iter()
            .map(|(network, protocol_version, checkpoint)| {
                fixture_name(network, *protocol_version, *checkpoint)
            })
            .collect();
        listed.sort();
        assert_eq!(stored, listed);

        for (network, protocol_version, checkpoint) in FIXTURES {
            let fixture: Fixture = serde_json::from_slice(
                &std::fs::read(fixtures_dir().join(fixture_name(
                    network,
                    protocol_version,
                    checkpoint,
                )))
                .unwrap(),
            )
            .unwrap();
            let summary_bcs = Base64::decode_vec(&fixture.summary).unwrap();
            let header = SummaryHeader::decode(&summary_bcs).unwrap();
            let summary: CheckpointSummary = bcs::from_bytes(&summary_bcs).unwrap();
            let contents_bcs = Base64::decode_vec(&fixture.contents).unwrap();
            let executed = checkpoint_transactions(&contents_bcs, header.content_digest).unwrap();

            assert_eq!(
                (
                    header.epoch,
                    header.sequence_number,
                    header.content_digest,
                    header.timestamp_ms
                ),
                (
                    summary.epoch,
                    checkpoint,
                    summary.content_digest,
                    summary.timestamp_ms
                ),
                "{network} {checkpoint}"
            );
            assert!(!fixture.hashi_effects.is_empty(), "{network} {checkpoint}");
            for effects in &fixture.hashi_effects {
                let effects_bcs = Base64::decode_vec(effects).unwrap();
                let decoded: TransactionEffects = bcs::from_bytes(&effects_bcs).unwrap();
                let digests = ExecutionDigests {
                    transaction: *decoded.transaction_digest(),
                    effects: salted("TransactionEffects::", &effects_bcs),
                };
                assert!(executed.contains(&digests), "{network} {checkpoint}");
            }
        }
    }

    #[tokio::test]
    #[ignore = "fetches each missing fixture's checkpoint from its network's archive"]
    async fn fetch_hashi_checkpoint_fixtures() {
        for (network, protocol_version, checkpoint) in FIXTURES {
            let path = fixtures_dir().join(fixture_name(network, protocol_version, checkpoint));
            if path.exists() {
                continue;
            }
            let (archive, root) = match network {
                "mainnet" => (SUI_MAINNET_ARCHIVE_RPC, HASHI_MAINNET_OBJECT_ID),
                "testnet" => (SUI_TESTNET_ARCHIVE_RPC, TESTNET_HASHI_OBJECT_ID),
                other => panic!("unknown network {other}"),
            };
            let mut client = new_sui_rpc_client(archive).unwrap();
            let fetched = client
                .ledger_client()
                .get_checkpoint(
                    GetCheckpointRequest::by_sequence_number(checkpoint).with_read_mask(
                        FieldMask::from_paths([
                            Checkpoint::path_builder().summary().bcs().finish(),
                            Checkpoint::path_builder().contents().bcs().finish(),
                            Checkpoint::path_builder()
                                .transactions()
                                .effects()
                                .bcs()
                                .finish(),
                            Checkpoint::path_builder()
                                .transactions()
                                .effects()
                                .changed_objects()
                                .object_id(),
                        ]),
                    ),
                )
                .await
                .unwrap()
                .into_inner();
            let fetched = fetched.checkpoint();
            let summary_bcs = fetched.summary().bcs().value_opt().unwrap();
            let epoch = SummaryHeader::decode(summary_bcs).unwrap().epoch;
            let running = client
                .ledger_client()
                .get_epoch(
                    GetEpochRequest::new(epoch).with_read_mask(FieldMask::from_paths([
                        Epoch::path_builder().protocol_config().protocol_version(),
                    ])),
                )
                .await
                .unwrap()
                .into_inner()
                .epoch()
                .protocol_config()
                .protocol_version();
            assert_eq!(running, protocol_version, "{network} {checkpoint}");
            let hashi_effects: Vec<_> = fetched
                .transactions()
                .iter()
                .filter(|transaction| {
                    transaction
                        .effects()
                        .changed_objects()
                        .iter()
                        .any(|changed| {
                            changed.object_id_opt().is_some_and(|id| {
                                id.parse::<Address>().is_ok_and(|parsed| parsed == root)
                            })
                        })
                })
                .map(|transaction| {
                    Base64::encode_string(transaction.effects().bcs().value_opt().unwrap())
                })
                .collect();
            assert!(!hashi_effects.is_empty(), "{network} {checkpoint}");
            let fixture = Fixture {
                summary: Base64::encode_string(summary_bcs),
                contents: Base64::encode_string(fetched.contents().bcs().value_opt().unwrap()),
                hashi_effects,
            };
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(
                &path,
                format!("{}\n", serde_json::to_string_pretty(&fixture).unwrap()),
            )
            .unwrap();
        }
    }
}
