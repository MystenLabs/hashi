// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The monitor's config file: the identity of one deployment.
//!
//! Why it exists: the file holds what differs between environments or changes
//! over time, such as the guardian bucket, the accepted enclave builds, the
//! Hashi package and the RPC endpoints. The timing bounds describe the
//! protocol and are the same everywhere, so they live in `timing`, not here.
//!
//! How it works:
//! 1. `load_yaml` parses the file into a YAML tree.
//! 2. Every string value of the form `env:NAME` is replaced by the value of
//!    the environment variable `NAME`. This keeps bucket names, endpoints and
//!    credentials out of the file.
//! 3. The tree is deserialized. Unknown keys are an error, so a typo cannot
//!    be ignored.
//!
//! Assumptions:
//! - `audit.sample.yaml` is the reference for the file's shape. The
//!   deployment in sui-operations stores that shape verbatim.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use hashi_types::guardian::DeploymentConfig;
use hashi_types::guardian::S3Credentials;
use serde::Deserialize;

use crate::findings::AlertMode;
use crate::timing::Timing;

const DEFAULT_POOL_CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
const POOL_CHECK_INTERVAL_SECS_RANGE: RangeInclusive<u64> =
    60 * 60..=DEFAULT_POOL_CHECK_INTERVAL_SECS;

fn default_pool_check_interval_secs() -> u64 {
    DEFAULT_POOL_CHECK_INTERVAL_SECS
}

/// Configuration of the continuous monitor.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The timing bounds in force. Not read from the file: production uses
    /// the protocol set in `timing`, and tests set their own.
    #[serde(skip)]
    pub timing: Timing,

    pub deployment: DeploymentConfig,
    /// Omit to use AWS's default credential chain.
    pub s3_credentials: Option<S3Credentials>,
    pub sui: SuiConfig,
    pub btc: BtcConfig,
    /// The findings that alert. Omit for `strict`, where every finding but a
    /// notice alerts.
    #[serde(default)]
    pub alert_mode: AlertMode,
    /// Seconds after a successful UTXO pool check before the next is due, an
    /// hour to a day. Omit for a day. The check holds the audit task while it
    /// runs.
    #[serde(default = "default_pool_check_interval_secs")]
    pub pool_check_interval_secs: u64,
    pub acknowledgement_file: Option<PathBuf>,
    /// Configure to allow the monitor to pause the bridge.
    pub pause: Option<PauseConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseConfig {
    /// Fullnode RPC endpoint for pause state reads and transactions.
    pub transaction_rpc_url: String,
    /// Hashi shared object used for pause transactions.
    /// Omit to use the published mainnet Hashi object.
    pub object_id: Option<sui_sdk_types::Address>,
    /// The validators the monitor votes for, each with an operator key that
    /// pays from its address balance.
    pub operators: Vec<PauseOperator>,
    /// Pause Hashi when a finding that autopauses is reported.
    #[serde(default)]
    pub autopause: bool,
}

impl PauseConfig {
    pub fn object_id(&self) -> sui_sdk_types::Address {
        self.object_id
            .unwrap_or(hashi::constants::HASHI_MAINNET_OBJECT_ID)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseOperator {
    /// The validator to vote for, so another validator's delegation cannot block the key.
    pub validator_address: sui_sdk_types::Address,
    /// Its operator key file.
    pub key_path: PathBuf,
}

impl PauseOperator {
    pub fn key_address(&self) -> anyhow::Result<sui_sdk_types::Address> {
        hashi::keys::load_keypair_from_path(&self.key_path)
            .map(|key| key.verifying_key().derive_address())
            .map_err(|error| {
                let reason = error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                    .map_or_else(|| "not a key".to_owned(), |error| error.kind().to_string());
                anyhow::anyhow!(
                    "the pause key of validator {} is unreadable: {reason}",
                    self.validator_address
                )
            })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuiConfig {
    /// Sui RPC endpoint for audit reads, including historical data.
    pub rpc_url: String,

    /// Original Hashi package: the event and object types the monitor reads keep
    /// its address across upgrades. Omit to use the published mainnet package.
    pub package_id: Option<sui_sdk_types::Address>,
}

impl SuiConfig {
    pub fn package_id(&self) -> sui_sdk_types::Address {
        self.package_id
            .unwrap_or(hashi::constants::HASHI_MAINNET_PACKAGE_ID)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BtcConfig {
    /// Bitcoin JSON-RPC endpoint.
    pub rpc_url: String,

    /// Esplora API of an independent Bitcoin source, such as
    /// `https://mempool.space/api`. The deposit checks confirm the node's
    /// answers on it, because whoever controls the node's peers can withhold
    /// blocks from it.
    pub reference_api_url: String,

    /// Optional HTTP headers for the JSON-RPC provider, such as the
    /// authorization a hosted node needs.
    #[serde(default)]
    pub http_headers: BTreeMap<String, String>,
}

impl Config {
    pub fn load_yaml(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file at {}", path.display()))?;
        Self::from_yaml(&text)
            .with_context(|| format!("failed to load config yaml at {}", path.display()))
    }

    /// Parse a config file's text. See the module doc for the `env:` rule.
    pub fn from_yaml(text: &str) -> anyhow::Result<Self> {
        let mut tree: serde_yaml::Value =
            serde_yaml::from_str(text).context("failed to parse config yaml")?;
        resolve_env_references(&mut tree, "")?;
        let config: Self = serde_yaml::from_value(tree).context("failed to parse config yaml")?;
        anyhow::ensure!(
            POOL_CHECK_INTERVAL_SECS_RANGE.contains(&config.pool_check_interval_secs),
            "pool_check_interval_secs must be from {} to {}, not {}",
            POOL_CHECK_INTERVAL_SECS_RANGE.start(),
            POOL_CHECK_INTERVAL_SECS_RANGE.end(),
            config.pool_check_interval_secs
        );
        Ok(config)
    }
}

/// Replace every `env:NAME` string under `value` with the environment
/// variable `NAME`. `path` names the value in errors.
fn resolve_env_references(value: &mut serde_yaml::Value, path: &str) -> anyhow::Result<()> {
    match value {
        serde_yaml::Value::String(text) => {
            if let Some(variable) = text.strip_prefix("env:") {
                anyhow::ensure!(
                    !variable.is_empty(),
                    "{path}: environment variable name is empty"
                );
                *text = std::env::var(variable).with_context(|| {
                    format!("{path}: environment variable {variable} is not set")
                })?;
            }
        }
        serde_yaml::Value::Mapping(mapping) => {
            for (key, child) in mapping.iter_mut() {
                let key = key.as_str().unwrap_or("?");
                resolve_env_references(child, &format!("{path}.{key}"))?;
            }
        }
        serde_yaml::Value::Sequence(items) => {
            for (index, child) in items.iter_mut().enumerate() {
                resolve_env_references(child, &format!("{path}[{index}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
impl Config {
    /// A regtest config with `Timing::for_tests`, unreachable RPC endpoints,
    /// and explicit S3 credentials. Tests override the fields they exercise.
    pub fn for_tests() -> Self {
        Self {
            timing: Timing::for_tests(),
            deployment: DeploymentConfig {
                bucket_info: hashi_types::guardian::S3BucketInfo {
                    name: "bucket".to_string(),
                    region: "us-east-1".to_string(),
                },
                retention_environment: hashi_types::guardian::S3RetentionEnvironment::Testnet,
                bitcoin_network: bitcoin::Network::Regtest,
                pcr_allowlist: hashi_types::guardian::PcrAllowlist::new(
                    hashi_types::guardian::BuildPcrs::mock_for_testing("", 1),
                    vec![],
                )
                .expect("valid PCR allowlist"),
            },
            s3_credentials: Some(S3Credentials {
                access_key: "access-key".to_string(),
                secret_key: "secret-key".to_string(),
                session_token: None,
            }),
            sui: SuiConfig {
                rpc_url: "http://sui".to_string(),
                package_id: Some(sui_sdk_types::Address::new([0x11; 32])),
            },
            btc: BtcConfig {
                rpc_url: "http://btc".to_string(),
                // Nothing listens here, so every reference lookup fails.
                reference_api_url: "http://127.0.0.1:1".to_string(),
                http_headers: BTreeMap::new(),
            },
            alert_mode: AlertMode::Strict,
            pool_check_interval_secs: DEFAULT_POOL_CHECK_INTERVAL_SECS,
            acknowledgement_file: None,
            pause: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config_yaml() -> String {
        include_str!("../audit.sample.yaml")
            .replace("<PCR0_HEX_FROM_VERIFIED_BUILD>", &"11".repeat(48))
    }

    #[test]
    fn the_sample_parses_once_its_placeholder_is_filled() {
        let sample = include_str!("../audit.sample.yaml");
        assert!(Config::from_yaml(sample).is_err());

        // Cargo and nextest set CARGO_PKG_NAME for test processes.
        let config = Config::from_yaml(&sample_config_yaml()).unwrap();

        assert_eq!(config.deployment.bitcoin_network, bitcoin::Network::Signet);
        assert!(config.s3_credentials.is_none());
        assert!(config.pause.is_none());
        assert_eq!(config.btc.rpc_url, env!("CARGO_PKG_NAME"));
    }

    #[test]
    fn the_alert_mode_is_strict_unless_set() {
        let config = Config::from_yaml(&sample_config_yaml()).unwrap();
        assert_eq!(config.alert_mode, AlertMode::Strict);

        let yaml = format!("{}\nalert_mode: essential\n", sample_config_yaml());
        let config = Config::from_yaml(&yaml).unwrap();
        assert_eq!(config.alert_mode, AlertMode::Essential);
    }

    #[test]
    fn the_pool_check_interval_is_a_day_unless_set_from_an_hour_to_a_day() {
        let config = Config::from_yaml(&sample_config_yaml()).unwrap();
        assert_eq!(config.pool_check_interval_secs, 86_400);

        let with_interval = |secs: u64| {
            format!(
                "{}\npool_check_interval_secs: {secs}\n",
                sample_config_yaml()
            )
        };
        let config = Config::from_yaml(&with_interval(3_600)).unwrap();
        assert_eq!(config.pool_check_interval_secs, 3_600);

        for secs in [3_599, 86_401] {
            let error = format!("{:#}", Config::from_yaml(&with_interval(secs)).unwrap_err());
            assert!(error.contains("pool_check_interval_secs"), "{error}");
        }
    }

    #[test]
    fn an_unknown_key_is_an_error() {
        let yaml = format!("{}\ntyping: {{}}\n", sample_config_yaml());

        let error = format!("{:#}", Config::from_yaml(&yaml).unwrap_err());

        assert!(error.contains("unknown field `typing`"), "{error}");
    }

    #[test]
    fn env_references_resolve_anywhere_in_the_file() {
        let yaml = sample_config_yaml()
            .replace(
                "rpc_url: \"https://fullnode.testnet.sui.io:443\"",
                "rpc_url: \"env:CARGO_PKG_NAME\"",
            )
            .replace(
                "name: \"hashi-guardian-logs\"",
                "name: \"env:CARGO_PKG_NAME\"",
            )
            .replace(
                "  # http_headers:\n  #   Origin: \"https://example.com\"",
                "  http_headers:\n    Origin: \"env:CARGO_PKG_NAME\"",
            );

        let config = Config::from_yaml(&yaml).unwrap();

        assert_eq!(config.sui.rpc_url, env!("CARGO_PKG_NAME"));
        assert_eq!(config.deployment.bucket_info.name, env!("CARGO_PKG_NAME"));
        assert_eq!(config.btc.http_headers["Origin"], env!("CARGO_PKG_NAME"));
    }

    #[test]
    fn an_unset_environment_variable_names_its_key() {
        let yaml = sample_config_yaml().replace(
            "rpc_url: \"env:CARGO_PKG_NAME\"",
            "rpc_url: \"env:HASHI_MONITOR_TEST_UNSET_VARIABLE\"",
        );

        let error = format!("{:#}", Config::from_yaml(&yaml).unwrap_err());

        assert!(
            error.contains(".btc.rpc_url") && error.contains("HASHI_MONITOR_TEST_UNSET_VARIABLE"),
            "{error}"
        );
    }

    #[test]
    fn an_empty_environment_variable_name_is_an_error() {
        let yaml =
            sample_config_yaml().replace("rpc_url: \"env:CARGO_PKG_NAME\"", "rpc_url: \"env:\"");

        let error = format!("{:#}", Config::from_yaml(&yaml).unwrap_err());

        assert!(error.contains(".btc.rpc_url"), "{error}");
    }
}
