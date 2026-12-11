// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Context;
use clap::Parser;
use clap::Subcommand;
use hashi::Hashi;
use hashi::ServerVersion;
use hashi::config::Config;

// Define the `GIT_REVISION` and `VERSION` consts
bin_version::bin_version!();

#[derive(Parser)]
#[clap(rename_all = "kebab-case")]
#[clap(name = env!("CARGO_BIN_NAME"))]
#[clap(version = VERSION)]
#[clap(styles = hashi::cli::STYLES)]
struct Args {
    #[clap(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the Hashi validator server
    Server {
        #[clap(long)]
        config: std::path::PathBuf,
    },

    /// Proposal management commands
    Proposal {
        #[clap(flatten)]
        cli_opts: hashi::cli::CliGlobalOpts,

        #[clap(subcommand)]
        action: hashi::cli::ProposalCommands,
    },

    /// Committee information commands
    /// Validator lifecycle commands (resign / withdraw a resignation)
    Validator {
        #[clap(flatten)]
        cli_opts: hashi::cli::CliGlobalOpts,

        #[clap(subcommand)]
        action: hashi::cli::ValidatorCommands,
    },

    Committee {
        #[clap(flatten)]
        cli_opts: hashi::cli::CliGlobalOpts,

        #[clap(subcommand)]
        action: hashi::cli::CommitteeCommands,
    },

    /// CLI configuration management
    Config {
        #[clap(flatten)]
        cli_opts: hashi::cli::CliGlobalOpts,

        #[clap(subcommand)]
        action: hashi::cli::ConfigCommands,
    },

    /// Encrypted backup and restore of node config and referenced files
    Backup {
        #[clap(flatten)]
        cli_opts: hashi::cli::CliGlobalOpts,

        #[clap(subcommand)]
        action: hashi::cli::BackupCommands,
    },

    /// Build, publish, and initialise the Hashi Move package
    Publish {
        #[clap(flatten)]
        publish_opts: hashi::cli::PublishOpts,
    },

    /// Send the launch switch (hashi::finish_publish): configure the deploy
    /// and hand the UpgradeCap into on-chain custody, unlocking genesis. Run
    /// this after all expected validators have registered.
    Launch {
        #[clap(flatten)]
        launch_opts: hashi::cli::LaunchOpts,
    },

    /// Register a validator on-chain
    Register {
        #[clap(flatten)]
        register_opts: hashi::cli::RegisterOpts,
    },

    /// Deposit BTC into the Hashi bridge
    Deposit {
        #[clap(flatten)]
        cli_opts: hashi::cli::CliGlobalOpts,

        #[clap(subcommand)]
        action: hashi::cli::DepositCommands,
    },

    /// Withdraw BTC from the Hashi bridge
    Withdraw {
        #[clap(flatten)]
        cli_opts: hashi::cli::CliGlobalOpts,

        #[clap(subcommand)]
        action: hashi::cli::WithdrawCommands,
    },

    /// Check hBTC balance for a Sui address
    Balance {
        #[clap(flatten)]
        cli_opts: hashi::cli::CliGlobalOpts,

        /// Output format
        #[clap(long, value_enum, default_value_t = hashi::cli::OutputFormat::HumanTable)]
        output_format: hashi::cli::OutputFormat,

        /// Output as JSON (overrides --output-format)
        #[clap(long)]
        json: bool,

        /// Sui address to query
        address: String,
    },

    /// Print the package versions this binary supports. Needs no config,
    /// keys, or network
    SupportedVersions {
        /// Output as JSON
        #[clap(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    match args.command {
        Commands::Server { config } => run_server(config).await,
        Commands::Proposal { cli_opts, action } => {
            hashi::cli::run(cli_opts, hashi::cli::CliCommand::Proposal { action }).await
        }
        Commands::Validator { cli_opts, action } => {
            hashi::cli::run(cli_opts, hashi::cli::CliCommand::Validator { action }).await
        }
        Commands::Committee { cli_opts, action } => {
            hashi::cli::run(cli_opts, hashi::cli::CliCommand::Committee { action }).await
        }
        Commands::Config { cli_opts, action } => {
            hashi::cli::run(cli_opts, hashi::cli::CliCommand::Config { action }).await
        }
        Commands::Backup { cli_opts, action } => {
            hashi::cli::run(cli_opts, hashi::cli::CliCommand::Backup { action }).await
        }
        Commands::Publish { publish_opts } => hashi::cli::run_publish(publish_opts).await,
        Commands::Launch { launch_opts } => hashi::cli::run_launch(launch_opts).await,
        Commands::Register { register_opts } => hashi::cli::run_register(register_opts).await,
        Commands::Deposit { cli_opts, action } => {
            hashi::cli::run(cli_opts, hashi::cli::CliCommand::Deposit { action }).await
        }
        Commands::Withdraw { cli_opts, action } => {
            hashi::cli::run(cli_opts, hashi::cli::CliCommand::Withdraw { action }).await
        }
        Commands::Balance {
            cli_opts,
            output_format,
            json,
            address,
        } => {
            hashi::cli::run(
                cli_opts,
                hashi::cli::CliCommand::Balance {
                    address,
                    output_format,
                    json,
                },
            )
            .await
        }
        Commands::SupportedVersions { json } => {
            print_supported_versions(json);
            Ok(())
        }
    }
}

fn print_supported_versions(json: bool) {
    let versions = hashi::constants::SUPPORTED_PACKAGE_VERSIONS;
    if json {
        println!(
            "{}",
            serde_json::json!({ "supported_package_versions": versions })
        );
    } else {
        let versions: Vec<String> = versions.iter().map(u64::to_string).collect();
        println!("Supported package versions: {}", versions.join(", "));
    }
}

async fn run_server(config_path: std::path::PathBuf) -> anyhow::Result<()> {
    hashi_types::telemetry::TelemetryConfig::new()
        .with_file_line(true)
        .with_env()
        .init();

    tracing::info!("welcome to hashi");

    let config = Config::load(&config_path)
        .with_context(|| format!("failed to load config from {}", config_path.display()))?;

    let hashi_ids = config.hashi_ids();
    prometheus::default_registry()
        .register(hashi::metrics::uptime_metric(
            VERSION,
            GIT_REVISION,
            config.sui_chain_id(),
            config.bitcoin_chain_id(),
            &hashi_ids.package_id.to_string(),
            &hashi_ids.hashi_object_id.to_string(),
        ))
        .unwrap();
    let sui_rpc = config.sui_rpc.as_deref().unwrap();
    prometheus::default_registry()
        .register(hashi::metrics::sui_rpc_info_metric(sui_rpc))
        .unwrap();
    if hashi::constants::is_public_sui_mainnet_endpoint(config.sui_chain_id(), sui_rpc) {
        tracing::warn!(
            "sui-rpc {sui_rpc} is a shared Sui endpoint. Your node trusts what it reads from its \
             endpoint, and every member on the same endpoint trusts the same operator and stalls \
             with it. Run your own fullnode, point sui-rpc at it and restart."
        );
    }
    prometheus::default_registry()
        .register(hashi::metrics::sui_rpc_public_endpoint_metric(
            config.sui_chain_id(),
            sui_rpc,
        ))
        .unwrap();
    prometheus::default_registry()
        .register(hashi::metrics::force_run_as_leader_metric(
            &config.force_run_as_leader(),
        ))
        .unwrap();

    let _metrics_server = hashi::metrics::start_prometheus_server(
        config.metrics_http_address(),
        prometheus::default_registry().clone(),
    );

    // If configured, start pushing metrics to a sui-proxy instance. Operators
    // who haven't set `metrics_push` get only the local scrape endpoint, which
    // is the current pre-launch behavior.
    if let Some(push_cfg) = config.metrics_push.clone() {
        match hashi::metrics_push::start(
            push_cfg,
            config.tls_private_key().map_err(|e| {
                anyhow::anyhow!("metrics_push set but tls_private_key not loadable: {e}")
            })?,
        ) {
            Ok(()) => tracing::info!("hashi metrics push task started"),
            Err(e) => tracing::error!("failed to start metrics push task: {e:#}"),
        }
    }

    let server_version = ServerVersion::new(env!("CARGO_BIN_NAME"), VERSION);

    let hashi = Hashi::new(server_version, Some(config_path), config)?;
    let hashi_service = hashi.start().await?;
    hashi_service.main().await?;

    tracing::info!("hashi shutting down; goodbye");
    Ok(())
}
