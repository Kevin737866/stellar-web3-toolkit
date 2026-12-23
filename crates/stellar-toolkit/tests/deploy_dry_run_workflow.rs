//! Integration tests for contract deployment dry-run output (issue #311).

use sha2::{Digest, Sha256};
use std::path::Path;
use stellar_toolkit::{
    dry_run_from_file, DeployAction, DeploymentDryRunOutput, DryRunOptions, DRY_RUN_SCHEMA_VERSION,
};

fn g_addr() -> &'static str {
    "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN"
}

fn g_override() -> &'static str {
    "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
}

fn c_addr() -> &'static str {
    "CCJZ5JW2IXDPGD3TQNQFQTHGD6ZQZQZQZQZQZQZQZQZQZQZQZQZQ2"
}

fn write_wasm(path: &Path, payload: &[u8]) -> (u64, String) {
    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    bytes.extend_from_slice(payload);
    std::fs::write(path, &bytes).expect("write wasm");
    (bytes.len() as u64, hex::encode(Sha256::digest(&bytes)))
}

fn write_spec(path: &Path, content: &str) {
    std::fs::write(path, content).expect("write spec");
}

#[test]
fn dry_run_workflow_plans_deploy_and_upgrade_with_env_enrichment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pool_len, pool_sha) = write_wasm(&dir.path().join("amm_pool.wasm"), b"pool-v1");
    let (router_len, router_sha) = write_wasm(&dir.path().join("amm_router.wasm"), b"router-v2");

    let config_dir = dir.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("create config dir");
    std::fs::write(
        config_dir.join("test.toml"),
        r#"
[env]
name = "test"
stellar_network = "testnet"
horizon_url = "https://horizon-testnet.stellar.org"
soroban_rpc_url = "https://soroban-testnet.stellar.org"
soroban_network_passphrase = "Test SDF Network ; September 2015"

[deploy]
default_fee = "100"
tx_timeout_seconds = 30
confirmations = 1
dry_run = true

[monitoring]
log_level = "info"
metrics_enabled = true
alert_webhook = ""

[security]
require_https = true
allow_friendbot = true
"#,
    )
    .expect("write env config");

    let spec_path = dir.path().join("testnet.toml");
    write_spec(
        &spec_path,
        &format!(
            r#"
name = "testnet"
admin_account = "{}"

[network]
environment = "test"

[submit]
fee = "1000"
timeout_seconds = 60
confirmations = 2
dry_run = true

[contracts.amm_pool]
wasm_path = "amm_pool.wasm"

[contracts.amm_router]
wasm_path = "amm_router.wasm"
contract_id = "{}"
admin_account = "{}"
"#,
            g_addr(),
            c_addr(),
            g_override()
        ),
    );

    let options = DryRunOptions::new(dir.path()).with_env_config_dir(&config_dir);
    let output = dry_run_from_file(&spec_path, &options).expect("dry run must succeed");

    assert_eq!(output.schema_version, DRY_RUN_SCHEMA_VERSION);
    assert!(output.dry_run);
    assert!(!output.submitted);
    assert_eq!(output.stellar_network.as_deref(), Some("testnet"));
    assert_eq!(
        output.soroban_rpc_url.as_deref(),
        Some("https://soroban-testnet.stellar.org")
    );
    assert_eq!(output.summary.contract_count, 2);
    assert_eq!(output.summary.deploy_count, 1);
    assert_eq!(output.summary.upgrade_count, 1);
    assert_eq!(output.summary.total_wasm_bytes, pool_len + router_len);
    assert_eq!(output.summary.estimated_total_fee_stroops, 2000);

    assert_eq!(output.contracts[0].action, DeployAction::Deploy);
    assert_eq!(output.contracts[0].wasm_sha256, pool_sha);
    assert_eq!(output.contracts[1].action, DeployAction::Upgrade);
    assert_eq!(output.contracts[1].wasm_sha256, router_sha);
    assert_eq!(output.contracts[1].admin_account, g_override());

    // Atomic JSON persistence round-trips cleanly with no temp files left behind.
    let out_dir = dir.path().join("artifacts");
    let out_file = out_dir.join("dry-run.json");
    output.write_json(&out_file).expect("atomic write");

    let persisted: DeploymentDryRunOutput =
        serde_json::from_str(&std::fs::read_to_string(&out_file).expect("read"))
            .expect("parse persisted json");
    assert_eq!(persisted, output);

    let entries: Vec<_> = std::fs::read_dir(&out_dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 1, "no leftover temporary files");
}

#[test]
fn dry_run_failure_returns_actionable_error_and_writes_no_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec_path = dir.path().join("broken.toml");
    write_spec(
        &spec_path,
        &format!(
            r#"
name = "broken"
admin_account = "{}"

[network]
environment = "test"

[submit]
fee = "0"
timeout_seconds = 0

[contracts.amm_pool]
wasm_path = "does_not_exist.wasm"
"#,
            g_addr()
        ),
    );

    let out_file = dir.path().join("should-not-exist.json");
    let result = dry_run_from_file(&spec_path, &DryRunOptions::new(dir.path()));
    let err = result.expect_err("invalid spec must fail");
    let msg = err.to_string();

    assert!(msg.contains("submit.fee"), "got: {msg}");
    assert!(msg.contains("submit.timeout_seconds"), "got: {msg}");
    assert!(msg.contains("wasm_path"), "got: {msg}");
    assert!(!out_file.exists(), "no output file should exist on failure");
}

#[test]
fn dry_run_strict_warnings_rejects_prod_first_deploy() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_wasm(&dir.path().join("pool.wasm"), b"prod");

    let spec_path = dir.path().join("prod.toml");
    write_spec(
        &spec_path,
        &format!(
            r#"
name = "prod"
admin_account = "{}"

[network]
environment = "prod"

[submit]
fee = "1000"
timeout_seconds = 60
confirmations = 2
dry_run = true

[contracts.amm_pool]
wasm_path = "pool.wasm"
"#,
            g_addr()
        ),
    );

    let non_strict =
        dry_run_from_file(&spec_path, &DryRunOptions::new(dir.path())).expect("non-strict passes");
    assert_eq!(non_strict.summary.warning_count, 1);
    assert!(non_strict.render().contains("Warnings (1):"));

    let strict_err = dry_run_from_file(
        &spec_path,
        &DryRunOptions::new(dir.path()).with_allow_warnings(false),
    )
    .expect_err("strict mode must reject warning");
    assert!(strict_err.to_string().contains("strict mode"));
}
