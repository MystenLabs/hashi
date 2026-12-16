// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Prometheus metrics for continuous audits, served at `/metrics`.

use std::sync::Arc;

use hashi_types::guardian::time::UnixSeconds;
use prometheus::Encoder;
use prometheus::IntGauge;
use prometheus::IntGaugeVec;
use prometheus::Opts;
use prometheus::Registry;
use prometheus::TextEncoder;
use tracing::info;

use crate::findings::MonitorFinding;
use crate::rpc::sui::HashiSettings;

pub const SOURCE_SUI: &str = "sui";
pub const SOURCE_GUARDIAN: &str = "guardian";
pub const SOURCE_BTC: &str = "btc";
/// The daily check of every UTXO in the UTXO pool against Bitcoin.
pub const SOURCE_UTXO: &str = "utxo";
/// The snapshot. Its time is the last successful save.
pub const SOURCE_SNAPSHOT: &str = "snapshot";

const FLOW_WITHDRAWAL: &str = "withdrawal";
const FLOW_DEPOSIT: &str = "deposit";

const VIEW_APPLIED: &str = "applied";
const VIEW_ONCHAIN: &str = "onchain";

pub const AUTOPAUSE_SUCCEEDED: &str = "succeeded";
pub const AUTOPAUSE_FAILED: &str = "failed";

pub struct MonitorMetrics {
    registry: Registry,
    pool_utxo_count: IntGauge,
    oldest_utxo_timestamp_seconds: IntGauge,
    /// The sum of the UTXO amounts in Move's pool, in satoshis. See `UtxoPool`.
    pool_value_sats: IntGauge,
    /// Sui's hBTC supply, in satoshis. 0 until the first read.
    hbtc_supply_sats: IntGauge,
    /// The open flows, by kind: `withdrawal` or `deposit`. Set at each
    /// removal of the closed machines.
    open_flows: IntGaugeVec,
    /// Unix time of the latest finding of each kind. A kind has no series
    /// until its first finding.
    last_finding_timestamp_seconds: IntGaugeVec,
    /// Unix time each source has been checked through: the Sui and guardian
    /// cursors, and for Bitcoin, which is looked up rather than scanned, the
    /// start of the last recorded pass over every pending confirmation. For the
    /// snapshot, the time of the last successful save.
    /// 0 until first set, so a monitor that never starts reads stale.
    checked_through_timestamp_seconds: IntGaugeVec,
    /// Unix time of the latest autopause of each result.
    autopause_last_timestamp_seconds: IntGaugeVec,
    /// Hashi's confirmation threshold, by view: `applied` or `onchain`.
    confirmation_threshold: IntGaugeVec,
    /// Hashi's deposit delay in seconds, by view: `applied` or `onchain`.
    deposit_delay_seconds: IntGaugeVec,
}

impl Default for MonitorMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorMetrics {
    pub fn new() -> Self {
        let registry = Registry::new();
        let last_finding_timestamp_seconds = IntGaugeVec::new(
            Opts::new(
                "hashi_monitor_last_finding_timestamp_seconds",
                "Unix time of the latest monitor finding of each kind",
            ),
            &["kind"],
        )
        .expect("valid metric");
        let checked_through_timestamp_seconds = IntGaugeVec::new(
            Opts::new(
                "hashi_monitor_checked_through_timestamp_seconds",
                "Unix time through which each source has been checked; for btc, the start of the last pass that looked up every pending confirmation",
            ),
            &["source"],
        )
        .expect("valid metric");
        let open_flows = IntGaugeVec::new(
            Opts::new(
                "hashi_monitor_open_flows",
                "Number of withdrawal and deposit flows the monitor follows and has not closed",
            ),
            &["kind"],
        )
        .expect("valid metric");

        let pool_utxo_count = IntGauge::new(
            "hashi_monitor_pool_utxo_count",
            "Number of UTXOs in Move's pool, by the monitor's account",
        )
        .expect("valid metric");
        let oldest_utxo_timestamp_seconds = IntGauge::new(
            "hashi_monitor_oldest_utxo_timestamp_seconds",
            "Earliest block timestamp of a UTXO in Move's pool, in Unix seconds; 0 with no such UTXO",
        )
        .expect("valid metric");
        let pool_value_sats = IntGauge::new(
            "hashi_monitor_pool_value_sats",
            "Sum of the UTXO amounts in Move's pool, by the monitor's account, in satoshis",
        )
        .expect("valid metric");
        let hbtc_supply_sats = IntGauge::new(
            "hashi_monitor_hbtc_supply_sats",
            "Total supply of hBTC on Sui, in satoshis",
        )
        .expect("valid metric");
        let autopause_last_timestamp_seconds = IntGaugeVec::new(
            Opts::new(
                "hashi_monitor_autopause_last_timestamp_seconds",
                "Unix time of the latest autopause of each result: succeeded or failed",
            ),
            &["result"],
        )
        .expect("valid metric");
        let confirmation_threshold = IntGaugeVec::new(
            Opts::new(
                "hashi_monitor_confirmation_threshold",
                "Hashi's Bitcoin confirmation threshold: the one the monitor judges at (applied) and the last one read from Sui (onchain)",
            ),
            &["view"],
        )
        .expect("valid metric");
        let deposit_delay_seconds = IntGaugeVec::new(
            Opts::new(
                "hashi_monitor_deposit_delay_seconds",
                "Hashi's deposit time delay in seconds: the one the monitor judges at (applied) and the last one read from Sui (onchain)",
            ),
            &["view"],
        )
        .expect("valid metric");
        registry
            .register(Box::new(pool_value_sats.clone()))
            .expect("register");
        registry
            .register(Box::new(hbtc_supply_sats.clone()))
            .expect("register");
        registry
            .register(Box::new(pool_utxo_count.clone()))
            .expect("register");
        registry
            .register(Box::new(oldest_utxo_timestamp_seconds.clone()))
            .expect("register");

        registry
            .register(Box::new(last_finding_timestamp_seconds.clone()))
            .expect("register");
        registry
            .register(Box::new(checked_through_timestamp_seconds.clone()))
            .expect("register");
        registry
            .register(Box::new(open_flows.clone()))
            .expect("register");
        registry
            .register(Box::new(autopause_last_timestamp_seconds.clone()))
            .expect("register");
        registry
            .register(Box::new(confirmation_threshold.clone()))
            .expect("register");
        registry
            .register(Box::new(deposit_delay_seconds.clone()))
            .expect("register");

        for source in [
            SOURCE_SUI,
            SOURCE_GUARDIAN,
            SOURCE_BTC,
            SOURCE_UTXO,
            SOURCE_SNAPSHOT,
        ] {
            checked_through_timestamp_seconds
                .with_label_values(&[source])
                .set(0);
        }
        for kind in [FLOW_WITHDRAWAL, FLOW_DEPOSIT] {
            open_flows.with_label_values(&[kind]).set(0);
        }

        Self {
            registry,
            pool_utxo_count,
            oldest_utxo_timestamp_seconds,
            pool_value_sats,
            hbtc_supply_sats,
            open_flows,
            last_finding_timestamp_seconds,
            checked_through_timestamp_seconds,
            autopause_last_timestamp_seconds,
            confirmation_threshold,
            deposit_delay_seconds,
        }
    }

    pub fn set_deposit_settings(&self, applied: HashiSettings, onchain: HashiSettings) {
        for (view, settings) in [(VIEW_APPLIED, applied), (VIEW_ONCHAIN, onchain)] {
            self.confirmation_threshold
                .with_label_values(&[view])
                .set(i64::try_from(settings.confirmation_threshold).unwrap_or(i64::MAX));
            self.deposit_delay_seconds
                .with_label_values(&[view])
                .set(i64::try_from(settings.deposit_delay_secs).unwrap_or(i64::MAX));
        }
    }

    pub fn record_findings<'a>(
        &self,
        findings: impl IntoIterator<Item = &'a MonitorFinding>,
        now: UnixSeconds,
    ) {
        for finding in findings {
            self.last_finding_timestamp_seconds
                .with_label_values(&[finding.kind()])
                .set(gauge_value(now));
        }
    }

    pub fn set_hbtc_backing(&self, hbtc_supply: u64, pool_value: u64) {
        self.hbtc_supply_sats
            .set(i64::try_from(hbtc_supply).unwrap_or(i64::MAX));
        self.pool_value_sats
            .set(i64::try_from(pool_value).unwrap_or(i64::MAX));
    }

    pub fn set_checked_through(&self, source: &str, timestamp: UnixSeconds) {
        self.checked_through_timestamp_seconds
            .with_label_values(&[source])
            .set(gauge_value(timestamp));
    }

    pub fn set_utxo_pool(&self, count: usize, oldest_timestamp: Option<UnixSeconds>) {
        self.pool_utxo_count
            .set(i64::try_from(count).unwrap_or(i64::MAX));
        self.oldest_utxo_timestamp_seconds
            .set(gauge_value(oldest_timestamp.unwrap_or_default()));
    }

    pub fn set_open_flows(&self, withdrawals: usize, deposits: usize) {
        for (kind, count) in [(FLOW_WITHDRAWAL, withdrawals), (FLOW_DEPOSIT, deposits)] {
            self.open_flows
                .with_label_values(&[kind])
                .set(i64::try_from(count).unwrap_or(i64::MAX));
        }
    }

    pub fn record_autopause(&self, result: &str, now: UnixSeconds) {
        self.autopause_last_timestamp_seconds
            .with_label_values(&[result])
            .set(gauge_value(now));
    }

    pub(crate) fn render(&self) -> String {
        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut buf)
            .expect("encode metrics");
        String::from_utf8(buf).expect("metrics are utf-8")
    }

    /// Serve `GET /metrics` on an already bound listener, forever.
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) -> anyhow::Result<()> {
        let app = axum::Router::new().route(
            "/metrics",
            axum::routing::get(move || {
                let metrics = self.clone();
                async move { metrics.render() }
            }),
        );
        info!("Metrics listening on {}.", listener.local_addr()?);
        axum::serve(listener, app).await?;
        Ok(())
    }
}

fn gauge_value(timestamp: UnixSeconds) -> i64 {
    i64::try_from(timestamp).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_metrics_route_serves_the_registry() {
        use tokio::io::AsyncReadExt as _;
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let metrics = Arc::new(MonitorMetrics::new());
        metrics.set_checked_through(SOURCE_SUI, 1_700_000_000);
        tokio::spawn(metrics.serve(listener));

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();

        assert!(
            response.contains(
                r#"hashi_monitor_checked_through_timestamp_seconds{source="sui"} 1700000000"#
            ),
            "{response}"
        );
    }

    #[test]
    fn every_series_is_exported_before_the_auditor_runs() {
        let rendered = MonitorMetrics::new().render();

        for line in [
            r#"hashi_monitor_checked_through_timestamp_seconds{source="sui"} 0"#,
            r#"hashi_monitor_checked_through_timestamp_seconds{source="guardian"} 0"#,
            r#"hashi_monitor_checked_through_timestamp_seconds{source="btc"} 0"#,
            r#"hashi_monitor_checked_through_timestamp_seconds{source="snapshot"} 0"#,
            r#"hashi_monitor_open_flows{kind="withdrawal"} 0"#,
            r#"hashi_monitor_open_flows{kind="deposit"} 0"#,
        ] {
            assert!(rendered.contains(line), "missing {line} in:\n{rendered}");
        }
        // A kind has no series until its first finding.
        assert!(!rendered.contains("hashi_monitor_last_finding_timestamp_seconds{"));
    }

    #[test]
    fn a_finding_sets_the_latest_timestamp_of_its_kind() {
        let metrics = MonitorMetrics::new();
        let finding = MonitorFinding::SourceStale {
            source: SOURCE_GUARDIAN,
            checked_through: 0,
            limit_secs: 3_600,
        };

        metrics.record_findings(std::slice::from_ref(&finding), 100);
        metrics.record_findings(&[], 150);
        metrics.record_findings(&[finding], 200);
        let stale = MonitorFinding::SnapshotStale {
            last_saved: 0,
            limit_secs: 3_600,
        };
        metrics.record_findings(&[stale], 250);
        metrics.set_checked_through(SOURCE_GUARDIAN, 300);
        metrics.set_open_flows(3, 5);

        let rendered = metrics.render();
        for line in [
            r#"hashi_monitor_last_finding_timestamp_seconds{kind="SourceStale"} 200"#,
            r#"hashi_monitor_last_finding_timestamp_seconds{kind="SnapshotStale"} 250"#,
            r#"hashi_monitor_checked_through_timestamp_seconds{source="guardian"} 300"#,
            r#"hashi_monitor_open_flows{kind="withdrawal"} 3"#,
            r#"hashi_monitor_open_flows{kind="deposit"} 5"#,
        ] {
            assert!(rendered.contains(line), "missing {line} in:\n{rendered}");
        }
    }
}
