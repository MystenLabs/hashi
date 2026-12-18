// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use anyhow::Context;
use anyhow::Result;
use move_binary_format::CompiledModule;

pub fn build_current_source() -> Result<Vec<CompiledModule>> {
    let package_path = workspace_package_path();
    anyhow::ensure!(
        package_path.exists(),
        "Move package path does not exist: {}",
        package_path.display()
    );

    let sui_binary = std::env::var("SUI_BINARY").unwrap_or_else(|_| "sui".to_string());

    let (_config_dir, client_config_path) =
        write_throwaway_client_config().context("preparing throwaway sui client config")?;

    let params = hashi::publish::BuildParams {
        sui_binary: std::path::Path::new(&sui_binary),
        package_path: &package_path,
        client_config: Some(&client_config_path),
        environment: None,
    };

    let publish = hashi::publish::build_package(&params).with_context(|| {
        format!(
            "building packages/hashi with `{sui_binary}` failed (is the sui CLI installed and on \
             PATH / SUI_BINARY?)"
        )
    })?;

    deserialize_modules(&publish.modules).context("deserializing freshly-built modules")
}

fn write_throwaway_client_config() -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::tempdir().context("creating temp dir for sui client config")?;
    let keystore_path = dir.path().join("sui.keystore");
    std::fs::write(&keystore_path, "[]").context("writing empty keystore")?;

    let client_yaml = dir.path().join("client.yaml");
    let contents = format!(
        "---\n\
         keystore:\n\
         \x20 File: {keystore}\n\
         envs:\n\
         \x20 - alias: testnet\n\
         \x20   rpc: \"https://fullnode.testnet.sui.io:443\"\n\
         \x20   ws: ~\n\
         \x20   basic_auth: ~\n\
         \x20   chain_id: 4c78adac\n\
         \x20 - alias: mainnet\n\
         \x20   rpc: \"https://fullnode.mainnet.sui.io:443\"\n\
         \x20   ws: ~\n\
         \x20   basic_auth: ~\n\
         \x20   chain_id: 35834a8a\n\
         active_env: testnet\n\
         active_address: ~\n",
        keystore = keystore_path.display()
    );
    std::fs::write(&client_yaml, contents).context("writing client.yaml")?;

    Ok((dir, client_yaml))
}

pub fn deserialize_modules(raw: &[Vec<u8>]) -> Result<Vec<CompiledModule>> {
    raw.iter()
        .enumerate()
        .map(|(i, bytes)| {
            CompiledModule::deserialize_with_defaults(bytes)
                .map_err(|e| anyhow::anyhow!("failed to deserialize module #{i}: {e:?}"))
        })
        .collect()
}

pub fn workspace_package_path() -> PathBuf {
    // CARGO_MANIFEST_DIR = <workspace>/crates/hashi
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packages")
        .join("hashi")
}
