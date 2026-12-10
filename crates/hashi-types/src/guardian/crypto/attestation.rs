// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeSet;

#[cfg(any(test, not(feature = "non-enclave-dev")))]
use crate::guardian::CryptoVerificationError;
use crate::guardian::CryptoVerificationResult;
use crate::guardian::GuardianPubKey;
use crate::guardian::GuardianResult;
use crate::guardian::errors::GuardianError::BuildNotAllowlisted;
use crate::guardian::errors::GuardianError::BuildNotCurrent;
use crate::guardian::errors::GuardianError::InvalidInputs;
#[cfg(not(any(test, feature = "non-enclave-dev")))]
use crate::guardian::time::now_timestamp_ms;

/// Git commit revision reported by the enclave build.
pub type GitRevision = String;

// Nitro Enclave PCR0 uses SHA-384 (384 bits / 8 = 48 bytes).
// https://github.com/aws/aws-nitro-enclaves-image-format#eif-measurements
pub(crate) const NITRO_PCR0_LEN: usize = 48;

/// Raw AWS Nitro attestation document bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NitroAttestation(#[serde(with = "crate::guardian::serde::base64_bytes")] Vec<u8>);

impl NitroAttestation {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Verify a LIVE attestation document (COSE signature + AWS cert chain to the
    /// Nitro root, chain validity checked at the current time), that it commits to
    /// `signing_pubkey`, and that its PCR0 matches `build_pcrs`.
    ///
    /// In non-enclave dev/test builds the enclave emits a mock document, so the
    /// attestation check is a no-op, mirroring `get_attestation` `non-enclave-dev`
    /// stub behavior. Real verification runs only in enclave builds.
    pub fn verify_live(
        &self,
        signing_pubkey: &GuardianPubKey,
        build_pcrs: &BuildPcrs,
    ) -> CryptoVerificationResult<()> {
        self.verify_at(signing_pubkey, build_pcrs, VerifyTime::Now)
    }

    /// Verify a REPLAYED attestation document read back from the S3 audit log.
    ///
    /// The Nitro leaf certificate lives only a few hours, so a replayed document
    /// can never chain-validate at the current time. Anchor the chain check at the
    /// document's own timestamp instead: it is inside the COSE-signed payload (so
    /// it cannot be altered without breaking the signature just verified), and a
    /// genuine document's chain was valid at the instant NSM produced it.
    pub fn verify_replay(
        &self,
        signing_pubkey: &GuardianPubKey,
        build_pcrs: &BuildPcrs,
    ) -> CryptoVerificationResult<()> {
        self.verify_at(signing_pubkey, build_pcrs, VerifyTime::DocumentTimestamp)
    }

    fn verify_at(
        &self,
        signing_pubkey: &GuardianPubKey,
        build_pcrs: &BuildPcrs,
        verify_time: VerifyTime,
    ) -> CryptoVerificationResult<()> {
        #[cfg(any(test, feature = "non-enclave-dev"))]
        {
            let _ = (signing_pubkey, build_pcrs, verify_time);
            // Real attestation is stubbed here — announce it loudly (once) so a
            // `non-enclave-dev` binary can't be mistaken for a real enclave.
            // Gated off `test` so unit tests stay quiet.
            #[cfg(all(feature = "non-enclave-dev", not(test)))]
            {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| {
                    tracing::warn!(
                        "Nitro attestation verification DISABLED (non-enclave-dev build)"
                    );
                });
            }
            Ok(())
        }
        #[cfg(not(any(test, feature = "non-enclave-dev")))]
        {
            use fastcrypto::nitro_attestation::parse_nitro_attestation;
            use fastcrypto::nitro_attestation::verify_nitro_attestation;

            // Bools: (is_upgraded_parsing, include_all_nonzero_pcrs,
            // always_include_required_pcrs). The last keeps PCR0 in `pcr_map` even if
            // zero, so the pin below can't be bypassed by a missing entry.
            let (signature, signed_message, doc) =
                parse_nitro_attestation(&self.0, true, true, true).map_err(|e| {
                    CryptoVerificationError::new(format!("attestation parse failed: {e}"))
                })?;
            let timestamp_ms = match verify_time {
                VerifyTime::Now => now_timestamp_ms(),
                VerifyTime::DocumentTimestamp => doc.timestamp,
            };
            // Fastcrypto uses this time to validate certificate dates; it does not
            // check document freshness, which we enforce separately for live RPCs.
            verify_nitro_attestation(&signature, &signed_message, &doc, timestamp_ms).map_err(
                |e| CryptoVerificationError::new(format!("attestation verification failed: {e}")),
            )?;
            if matches!(verify_time, VerifyTime::Now) {
                verify_live_timestamp(doc.timestamp, timestamp_ms)?;
            }

            let attested = doc
                .public_key
                .ok_or_else(|| CryptoVerificationError::new("attestation has no public_key"))?;
            if attested != signing_pubkey.to_bytes() {
                return Err(CryptoVerificationError::new(
                    "attestation public_key does not match the session signing pubkey",
                ));
            }

            // Pin PCR0 (the whole EIF image hash).
            if doc.pcr_map.get(&0).map(Vec::as_slice) != Some(build_pcrs.pcr0()) {
                return Err(CryptoVerificationError::new(
                    "attestation PCR0 does not match the expected enclave image",
                ));
            }
            Ok(())
        }
    }
}

/// Live RPCs may serve an attestation from the proxy's 5-second cache; allow for
/// that, latency and clock skew.
/// Historical S3 attestations deliberately do not use this check.
/// The document must be at most 60 seconds old or 5 seconds in the future.
///
/// Pure hardening: KPs must pin the latest approved PCR and reject known-buggy
/// builds. Replaying an accepted build's attestation exposes no private keys;
/// a still-running session can attest afresh anyway. This does not establish
/// freshness of separately signed response data.
#[cfg(any(test, not(feature = "non-enclave-dev")))]
fn verify_live_timestamp(document_ms: u64, now_ms: u64) -> CryptoVerificationResult<()> {
    const MAX_AGE_MS: u64 = 60_000;
    const MAX_FUTURE_SKEW_MS: u64 = 5_000;

    if now_ms.saturating_sub(document_ms) > MAX_AGE_MS {
        return Err(CryptoVerificationError::new(
            "live attestation is more than 60 seconds old",
        ));
    }
    if document_ms.saturating_sub(now_ms) > MAX_FUTURE_SKEW_MS {
        return Err(CryptoVerificationError::new(
            "live attestation is more than 5 seconds in the future; check clock synchronization",
        ));
    }
    Ok(())
}

/// When the attestation's cert chain validity is checked: at the current time
/// (live RPC responses) or at the document's own COSE-signed timestamp
/// (replays from the S3 audit log, where the short-lived leaf has expired).
#[derive(Clone, Copy)]
enum VerifyTime {
    Now,
    DocumentTimestamp,
}

/// One enclave build: its git revision and known-good Nitro measurement. A build is
/// identified by its revision and pinned by PCR0 - the hash of the whole enclave
/// image (EIF), which uniquely identifies the build.
///
/// We record only PCR0: in a StageX (reproducible, single-binary) build it is
/// the only measurement that carries signal - the others (kernel, bootloader, IAM
/// role) are constant or irrelevant for our pinning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildPcrs {
    git_revision: GitRevision,
    #[serde(serialize_with = "serialize_pcr0")]
    pcr0: Vec<u8>,
}

// Config files accept hex PCRs. Emit the same readable form in logged policies,
// while preserving the binary representation used by existing config digests.
fn serialize_pcr0<S: serde::Serializer>(pcr0: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        serializer.serialize_str(&hex::encode(pcr0))
    } else {
        pcr0.serialize(serializer)
    }
}

impl BuildPcrs {
    pub fn new(git_revision: &str, pcr0: Vec<u8>) -> GuardianResult<Self> {
        if pcr0.len() != NITRO_PCR0_LEN {
            return Err(InvalidInputs(format!(
                "build '{git_revision}' PCR0 must be {NITRO_PCR0_LEN} bytes, got {}",
                pcr0.len()
            )));
        }
        if pcr0.iter().all(|byte| *byte == 0) {
            return Err(InvalidInputs(format!(
                "build '{git_revision}' PCR0 must not be all zeros (Nitro debug mode)"
            )));
        }
        Ok(Self {
            git_revision: git_revision.to_string(),
            pcr0,
        })
    }

    pub fn git_revision(&self) -> &str {
        &self.git_revision
    }

    pub fn pcr0(&self) -> &[u8] {
        &self.pcr0
    }
}

/// PCR pins for enclave builds that may appear in guardian attestations.
/// Used by the guardian S3 reader.
///
/// `current_build` is the current/live build. `prev_builds` contains older
/// builds that may still appear in persisted logs during an upgrade or replay.
/// The reported deployment revision selects an entry; Nitro verification checks
/// its PCR0 and signing key before log signatures are trusted. Callers use the
/// resolved `BuildPcrs` to enforce the policy for their context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PcrAllowlist {
    current_build: BuildPcrs,
    prev_builds: Vec<BuildPcrs>,
}

impl PcrAllowlist {
    pub fn new(
        current_build: BuildPcrs,
        prev_builds: impl IntoIterator<Item = BuildPcrs>,
    ) -> GuardianResult<Self> {
        let prev_builds = prev_builds.into_iter().collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        for build in std::iter::once(&current_build).chain(prev_builds.iter()) {
            if !seen.insert(build.git_revision.clone()) {
                return Err(InvalidInputs(format!(
                    "duplicate PCR allowlist entry for build '{}'",
                    build.git_revision
                )));
            }
        }

        Ok(Self {
            current_build,
            prev_builds,
        })
    }

    pub fn current_build(&self) -> &BuildPcrs {
        &self.current_build
    }

    pub fn prev_builds(&self) -> &[BuildPcrs] {
        &self.prev_builds
    }

    /// The `BuildPcrs` whose revision is `git_revision`.
    ///
    /// A missing revision may indicate either incomplete configured build
    /// history or a build that was never approved.
    pub fn resolve(&self, git_revision: &str) -> GuardianResult<&BuildPcrs> {
        if self.current_build.git_revision == git_revision {
            return Ok(&self.current_build);
        }
        if let Some(prev_build) = self
            .prev_builds
            .iter()
            .find(|build| build.git_revision == git_revision)
        {
            return Ok(prev_build);
        }
        Err(BuildNotAllowlisted(format!(
            "guardian reports build '{git_revision}', which is not present in the PCR allowlist"
        )))
    }

    pub fn require_current_build(&self, build_pcrs: &BuildPcrs) -> GuardianResult<()> {
        if self.current_build == *build_pcrs {
            Ok(())
        } else {
            Err(BuildNotCurrent(format!(
                "guardian build '{}' does not match the required current build '{}'",
                build_pcrs.git_revision(),
                self.current_build.git_revision()
            )))
        }
    }
}

impl<'de> Deserialize<'de> for BuildPcrs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct BuildPcrsWire {
            git_revision: GitRevision,
            pcr0: String,
        }

        let wire = BuildPcrsWire::deserialize(deserializer)?;
        let pcr0 = hex::decode(wire.pcr0.trim_start_matches("0x")).map_err(|e| {
            serde::de::Error::custom(format!(
                "build '{}' pcr0 is not valid hex: {e}",
                wire.git_revision
            ))
        })?;
        BuildPcrs::new(&wire.git_revision, pcr0).map_err(serde::de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for PcrAllowlist {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct PcrAllowlistWire {
            current_build: BuildPcrs,
            #[serde(default)]
            prev_builds: Vec<BuildPcrs>,
        }

        let wire = PcrAllowlistWire::deserialize(deserializer)?;
        PcrAllowlist::new(wire.current_build, wire.prev_builds).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_attestation_timestamp_window() {
        let now_ms = 100_000;
        for document_ms in [now_ms - 60_000, now_ms, now_ms + 5_000] {
            assert!(verify_live_timestamp(document_ms, now_ms).is_ok());
        }
        assert!(verify_live_timestamp(now_ms - 60_001, now_ms).is_err());
        assert!(verify_live_timestamp(now_ms + 5_001, now_ms).is_err());
    }

    #[test]
    fn live_attestation_timestamp_handles_integer_limits() {
        assert!(verify_live_timestamp(0, 0).is_ok());
        assert!(verify_live_timestamp(u64::MAX, u64::MAX).is_ok());
        assert!(verify_live_timestamp(0, u64::MAX).is_err());
        assert!(verify_live_timestamp(u64::MAX, 0).is_err());
    }

    #[test]
    fn pcr_serialization_round_trips_json_and_preserves_binary_commitments() {
        let build = BuildPcrs::new("current", [0, 255].repeat(24)).unwrap();
        let json = serde_json::to_value(&build).unwrap();
        assert_eq!(json["pcr0"], "00ff".repeat(24));
        assert_eq!(serde_json::from_value::<BuildPcrs>(json).unwrap(), build);
        // This is the original derived struct's BCS field order and encoding.
        assert_eq!(
            bcs::to_bytes(&build).unwrap(),
            bcs::to_bytes(&(build.git_revision(), build.pcr0())).unwrap(),
        );
    }

    #[test]
    fn rejects_invalid_pcr0_through_all_construction_paths() {
        for pcr0 in [vec![], vec![1; 47], vec![1; 49], vec![0; 48]] {
            assert!(BuildPcrs::new("current", pcr0.clone()).is_err());
            assert!(
                serde_json::from_value::<BuildPcrs>(serde_json::json!({
                    "git_revision": "current",
                    "pcr0": hex::encode(&pcr0),
                }))
                .is_err()
            );
            assert!(
                BuildPcrs::try_from(crate::proto::BuildPcrs {
                    git_revision: Some("current".into()),
                    pcr0: Some(pcr0.into()),
                })
                .is_err()
            );
        }
    }

    #[test]
    fn accepts_pcr0_containing_some_zero_bytes() {
        let mut pcr0 = vec![0; 48];
        pcr0[47] = 1;
        let build = BuildPcrs::new("current", pcr0.clone()).unwrap();
        assert_eq!(build.pcr0(), pcr0);
    }

    #[test]
    fn pcr_allowlist_resolves_current_and_multiple_prev_builds() {
        let allowlist = PcrAllowlist::new(
            BuildPcrs::mock_for_testing("current", 1),
            vec![
                BuildPcrs::mock_for_testing("prev-1", 2),
                BuildPcrs::mock_for_testing("prev-2", 3),
            ],
        )
        .unwrap();

        let current_build = allowlist.resolve("current").unwrap();
        assert_eq!(current_build.pcr0(), &[1; 48]);
        let prev_build = allowlist.resolve("prev-1").unwrap();
        assert_eq!(prev_build.pcr0(), &[2; 48]);
        let prev2_build = allowlist.resolve("prev-2").unwrap();
        assert_eq!(prev2_build.pcr0(), &[3; 48]);

        assert!(matches!(
            allowlist.resolve("missing").unwrap_err(),
            BuildNotAllowlisted(message) if message.contains("build 'missing'")
        ));
    }

    #[test]
    fn pcr_allowlist_rejects_duplicate_build_revisions() {
        let err = PcrAllowlist::new(
            BuildPcrs::mock_for_testing("current", 1),
            vec![BuildPcrs::mock_for_testing("current", 2)],
        )
        .unwrap_err();

        assert!(matches!(err, InvalidInputs(msg) if msg.contains("duplicate PCR allowlist entry")));
    }

    #[test]
    fn pcr_allowlist_deserializes_hex_wire_form() {
        let allowlist: PcrAllowlist = serde_json::from_value(serde_json::json!({
            "current_build": {
                "git_revision": "current",
                "pcr0": format!("0x{}", "00ff".repeat(24))
            },
            "prev_builds": [
                {
                    "git_revision": "prev",
                    "pcr0": "01".repeat(48)
                }
            ]
        }))
        .unwrap();

        let current_build = allowlist.resolve("current").unwrap();
        assert_eq!(current_build.pcr0(), [0x00, 0xff].repeat(24));
        let prev_build = allowlist.resolve("prev").unwrap();
        assert_eq!(prev_build.pcr0(), &[0x01; 48]);
    }

    #[test]
    fn pcr_allowlist_requires_current_build() {
        let allowlist = PcrAllowlist::new(
            BuildPcrs::mock_for_testing("current", 1),
            vec![BuildPcrs::mock_for_testing("prev", 2)],
        )
        .unwrap();

        let current_build = allowlist.resolve("current").unwrap();
        allowlist.require_current_build(current_build).unwrap();

        let prev_build = allowlist.resolve("prev").unwrap();
        assert!(matches!(
            allowlist.require_current_build(prev_build).unwrap_err(),
            BuildNotCurrent(message)
                if message.contains("build 'prev'") && message.contains("build 'current'")
        ));
    }
}
