//! Dry-run output for contract deployment (issue #311).
//!
//! Produces a deterministic, side-effect-free deployment plan from a
//! [`crate::deploy_config::DeploymentSpec`] without submitting any transaction
//! or contacting a Soroban RPC / Horizon endpoint.
//!
//! # Externally Observable Behavior
//!
//! * Validates the deployment spec via [`DeploymentValidator`] before computing
//!   any plan output. Any validation error aborts the dry run with an
//!   actionable error message and writes no output files.
//! * Computes the exact byte size and SHA-256 digest of every referenced
//!   `.wasm` artifact so operators can verify build reproducibility before
//!   broadcasting.
//! * Resolves each contract's effective action (`deploy` for first-time deploys,
//!   `upgrade` when `contract_id` is present) and effective `admin_account`
//!   (per-contract override or top-level `admin_account`).
//! * Optionally enriches network metadata (`stellar_network`, `soroban_rpc_url`)
//!   from `config/<env>.toml` when `env_config_dir` is provided. Invalid or
//!   missing environment configs are rejected explicitly rather than silently
//!   ignored.
//! * Supports human-readable terminal rendering ([`DeploymentDryRunOutput::render`])
//!   and stable machine-readable JSON ([`DeploymentDryRunOutput::to_json`]),
//!   plus atomic JSON file persistence ([`DeploymentDryRunOutput::write_json`]).
//!
//! # Compatibility
//!
//! * Existing commands (`deploy validate-offline`, `deploy submit-presigned`)
//!   and their output formats are unchanged.
//! * JSON output includes `schema_version` (`1`), `dry_run: true`, and
//!   `submitted: false` so downstream tooling can safely distinguish dry-run
//!   plans from live submission receipts.

use crate::atomic_output::atomic_write_str;
use crate::deploy_config::{DeploymentSpec, DeploymentValidator, Finding, Severity};
use crate::env_config::EnvConfig;
use crate::error::{Result, ToolkitError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Schema version emitted in JSON dry-run output.
pub const DRY_RUN_SCHEMA_VERSION: u32 = 1;

/// Planned deployment operation for a single contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeployAction {
    /// First-time deployment (`contract_id` is absent).
    Deploy,
    /// In-place upgrade targeting an existing `contract_id`.
    Upgrade,
}

impl DeployAction {
    /// Stable lower-case label for human-readable and JSON output.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deploy => "deploy",
            Self::Upgrade => "upgrade",
        }
    }
}

/// Configuration for generating a contract deployment dry-run plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunOptions {
    /// Root directory used to resolve relative `wasm_path` values.
    pub workspace_root: PathBuf,
    /// Optional directory holding `dev.toml` / `test.toml` / `prod.toml`.
    /// When provided, the target environment config is loaded and validated to
    /// populate `stellar_network` and `soroban_rpc_url`.
    pub env_config_dir: Option<PathBuf>,
    /// When `false`, validation warnings also cause the dry run to fail.
    pub allow_warnings: bool,
}

impl DryRunOptions {
    /// Create options rooted at `workspace_root` with warnings allowed and no
    /// environment config directory.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            env_config_dir: None,
            allow_warnings: true,
        }
    }

    /// Attach an environment config directory to enrich network metadata.
    #[must_use]
    pub fn with_env_config_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.env_config_dir = Some(dir.into());
        self
    }

    /// Control whether validation warnings are tolerated (`true`) or treated as
    /// errors (`false`).
    #[must_use]
    pub fn with_allow_warnings(mut self, allow: bool) -> Self {
        self.allow_warnings = allow;
        self
    }
}

/// Dry-run plan entry for one contract in a [`DeploymentSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractDryRunPlan {
    /// Logical contract name from `[contracts.<name>]`.
    pub name: String,
    /// Whether this entry performs a first-time deploy or an upgrade.
    pub action: DeployAction,
    /// Existing contract ID (`C...`) for upgrades; `None` for first-time deploys.
    pub contract_id: Option<String>,
    /// Effective Stellar admin account (`G...`) for this contract.
    pub admin_account: String,
    /// Configured `wasm_path` value from the deployment spec.
    pub wasm_path: String,
    /// Resolved filesystem path to the `.wasm` artifact.
    pub resolved_wasm_path: String,
    /// Size of the `.wasm` artifact in bytes.
    pub wasm_size_bytes: u64,
    /// Lowercase 64-character hex SHA-256 digest of the `.wasm` artifact.
    pub wasm_sha256: String,
    /// Configured base fee in stroops for this contract's deployment transaction.
    pub fee_stroops: u64,
    /// Configured transaction validity timeout in seconds.
    pub timeout_seconds: u64,
}

/// Aggregate totals across all contracts in a dry-run plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunSummary {
    pub contract_count: usize,
    pub deploy_count: usize,
    pub upgrade_count: usize,
    pub total_wasm_bytes: u64,
    pub estimated_total_fee_stroops: u64,
    pub warning_count: usize,
}

/// Complete dry-run output for a contract deployment plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentDryRunOutput {
    pub schema_version: u32,
    pub dry_run: bool,
    pub submitted: bool,
    pub spec_name: String,
    pub environment: String,
    pub stellar_network: Option<String>,
    pub soroban_rpc_url: Option<String>,
    pub admin_account: String,
    pub fee_stroops: u64,
    pub timeout_seconds: u64,
    pub confirmations: u32,
    pub contracts: Vec<ContractDryRunPlan>,
    pub warnings: Vec<Finding>,
    pub summary: DryRunSummary,
}

impl DeploymentDryRunOutput {
    /// Serialize the dry-run output as pretty-printed JSON.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|e| {
            ToolkitError::ExecutionError(format!("failed to serialize dry-run output: {e}"))
        })
    }

    /// Atomically write the JSON dry-run output to `path`.
    ///
    /// Uses write-then-rename via [`atomic_write_str`] so an interrupted write
    /// never leaves a truncated or partially written file at `path`.
    pub fn write_json(&self, path: &Path) -> Result<()> {
        let json = self.to_json()?;
        atomic_write_str(path, &format!("{json}\n")).map_err(|e| {
            ToolkitError::ExecutionError(format!(
                "failed to write dry-run output to `{}`: {e}",
                path.display()
            ))
        })
    }

    /// Render a deterministic human-readable dry-run report for terminal output.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "DRY RUN — no transactions will be submitted");
        let _ = writeln!(out, "Spec:        {}", self.spec_name);
        let _ = writeln!(out, "Environment: {}", self.environment);
        if let Some(network) = &self.stellar_network {
            let _ = writeln!(out, "Network:     {network}");
        }
        if let Some(rpc_url) = &self.soroban_rpc_url {
            let _ = writeln!(out, "Soroban RPC: {rpc_url}");
        }
        let _ = writeln!(out, "Admin:       {}", self.admin_account);
        let _ = writeln!(
            out,
            "Submission:  fee={} stroops, timeout={}s, confirmations={}",
            self.fee_stroops, self.timeout_seconds, self.confirmations
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "Planned contracts ({}):", self.contracts.len());
        for contract in &self.contracts {
            let target = contract.contract_id.as_deref().unwrap_or("<new contract>");
            let _ = writeln!(
                out,
                "  - {} [{}] target={}",
                contract.name,
                contract.action.as_str(),
                target
            );
            let _ = writeln!(out, "      admin:   {}", contract.admin_account);
            let _ = writeln!(
                out,
                "      wasm:    {} ({} bytes)",
                contract.wasm_path, contract.wasm_size_bytes
            );
            let _ = writeln!(out, "      sha256:  {}", contract.wasm_sha256);
            let _ = writeln!(
                out,
                "      fee:     {} stroops (timeout {}s)",
                contract.fee_stroops, contract.timeout_seconds
            );
        }

        if !self.warnings.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "Warnings ({}):", self.warnings.len());
            for warning in &self.warnings {
                let _ = writeln!(out, "  warning  {:<36} {}", warning.field, warning.message);
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Summary: {} contract(s) ({} deploy, {} upgrade), {} total WASM bytes, {} estimated stroops, {} warning(s)",
            self.summary.contract_count,
            self.summary.deploy_count,
            self.summary.upgrade_count,
            self.summary.total_wasm_bytes,
            self.summary.estimated_total_fee_stroops,
            self.summary.warning_count
        );
        out
    }
}

/// Build a dry-run deployment plan from an already-parsed [`DeploymentSpec`].
///
/// Validates the spec offline, verifies every referenced `.wasm` artifact on
/// disk, computes SHA-256 digests, and returns a structured
/// [`DeploymentDryRunOutput`]. Never performs network I/O or mutates state.
pub fn build_dry_run_output(
    spec: &DeploymentSpec,
    options: &DryRunOptions,
) -> Result<DeploymentDryRunOutput> {
    if spec.name.trim().is_empty() {
        return Err(ToolkitError::ExecutionError(
            "invalid deployment spec: `name` must not be empty".to_string(),
        ));
    }

    let report = DeploymentValidator::new(&options.workspace_root).validate(spec);
    if !report.passed() {
        let details = report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .map(|f| format!("{}: {}", f.field, f.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(ToolkitError::ExecutionError(format!(
            "deployment dry-run validation failed with {} error(s): {details}",
            report.errors()
        )));
    }

    let warnings: Vec<Finding> = report
        .findings
        .into_iter()
        .filter(|f| f.severity == Severity::Warning)
        .collect();

    if !options.allow_warnings && !warnings.is_empty() {
        let details = warnings
            .iter()
            .map(|f| format!("{}: {}", f.field, f.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(ToolkitError::ExecutionError(format!(
            "deployment dry-run rejected {} warning(s) under strict mode: {details}",
            warnings.len()
        )));
    }

    let (stellar_network, soroban_rpc_url) = match &options.env_config_dir {
        Some(dir) => {
            let env_cfg = EnvConfig::load(dir, &spec.network.environment)?;
            (
                Some(env_cfg.env.stellar_network),
                Some(env_cfg.env.soroban_rpc_url),
            )
        }
        None => (None, None),
    };

    let fee_stroops = spec.submit.fee_stroops().ok_or_else(|| {
        ToolkitError::ExecutionError(format!(
            "invalid submit.fee `{}`: expected a positive integer stroop amount",
            spec.submit.fee
        ))
    })?;

    let mut contracts = Vec::with_capacity(spec.contracts.len());
    let mut deploy_count = 0usize;
    let mut upgrade_count = 0usize;
    let mut total_wasm_bytes = 0u64;
    let mut estimated_total_fee_stroops = 0u64;

    for (name, entry) in &spec.contracts {
        let resolved = resolve_wasm_path(&options.workspace_root, &entry.wasm_path);
        let bytes = std::fs::read(&resolved).map_err(|e| {
            ToolkitError::ExecutionError(format!(
                "cannot read WASM artifact `{}` for contract `{name}`: {e}",
                resolved.display()
            ))
        })?;

        if bytes.len() < 4 || bytes[..4] != [0x00, 0x61, 0x73, 0x6d] {
            return Err(ToolkitError::ExecutionError(format!(
                "WASM artifact `{}` for contract `{name}` does not have a valid WebAssembly magic header",
                resolved.display()
            )));
        }

        let wasm_size_bytes = u64::try_from(bytes.len()).map_err(|_| {
            ToolkitError::ExecutionError(format!(
                "WASM artifact `{}` size exceeds u64 range",
                resolved.display()
            ))
        })?;
        let wasm_sha256 = hex::encode(Sha256::digest(&bytes));

        let action = if entry.contract_id.is_some() {
            upgrade_count += 1;
            DeployAction::Upgrade
        } else {
            deploy_count += 1;
            DeployAction::Deploy
        };

        total_wasm_bytes = total_wasm_bytes.checked_add(wasm_size_bytes).ok_or_else(|| {
            ToolkitError::ExecutionError("total WASM byte size overflowed u64".to_string())
        })?;
        estimated_total_fee_stroops = estimated_total_fee_stroops
            .checked_add(fee_stroops)
            .ok_or_else(|| {
                ToolkitError::ExecutionError(
                    "estimated total fee in stroops overflowed u64".to_string(),
                )
            })?;

        let effective_admin = entry
            .admin_account
            .clone()
            .unwrap_or_else(|| spec.admin_account.clone());

        contracts.push(ContractDryRunPlan {
            name: name.clone(),
            action,
            contract_id: entry.contract_id.clone(),
            admin_account: effective_admin,
            wasm_path: entry.wasm_path.clone(),
            resolved_wasm_path: resolved.display().to_string(),
            wasm_size_bytes,
            wasm_sha256,
            fee_stroops,
            timeout_seconds: spec.submit.timeout_seconds,
        });
    }

    let summary = DryRunSummary {
        contract_count: contracts.len(),
        deploy_count,
        upgrade_count,
        total_wasm_bytes,
        estimated_total_fee_stroops,
        warning_count: warnings.len(),
    };

    Ok(DeploymentDryRunOutput {
        schema_version: DRY_RUN_SCHEMA_VERSION,
        dry_run: true,
        submitted: false,
        spec_name: spec.name.clone(),
        environment: spec.network.environment.clone(),
        stellar_network,
        soroban_rpc_url,
        admin_account: spec.admin_account.clone(),
        fee_stroops,
        timeout_seconds: spec.submit.timeout_seconds,
        confirmations: spec.submit.confirmations,
        contracts,
        warnings,
        summary,
    })
}

/// Load a deployment spec TOML file, verify filename/name consistency, and
/// build its dry-run output.
pub fn dry_run_from_file(
    spec_path: &Path,
    options: &DryRunOptions,
) -> Result<DeploymentDryRunOutput> {
    let spec = DeploymentSpec::load(spec_path)?;
    if let Some(stem) = spec_path.file_stem().and_then(|s| s.to_str()) {
        if stem != spec.name() {
            return Err(ToolkitError::ExecutionError(format!(
                "deployment spec `{}` declares name `{}`, which does not match filename stem `{stem}`",
                spec_path.display(),
                spec.name()
            )));
        }
    }
    build_dry_run_output(&spec, options)
}

fn resolve_wasm_path(root: &Path, wasm_path: &str) -> PathBuf {
    let p = Path::new(wasm_path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deploy_config::{ContractEntry, DeploymentNetwork, SubmitConfig};
    use std::collections::BTreeMap;

    fn valid_g_address() -> &'static str {
        "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN"
    }

    fn valid_g_override() -> &'static str {
        "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
    }

    fn valid_c_address() -> &'static str {
        "CCJZ5JW2IXDPGD3TQNQFQTHGD6ZQZQZQZQZQZQZQZQZQZQZQZQZQ2"
    }

    fn write_wasm(path: &Path, extra: &[u8]) -> String {
        let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        bytes.extend_from_slice(extra);
        std::fs::write(path, &bytes).expect("write wasm");
        hex::encode(Sha256::digest(&bytes))
    }

    fn base_spec(wasm_path: &str) -> DeploymentSpec {
        let mut contracts = BTreeMap::new();
        contracts.insert(
            "amm_pool".to_string(),
            ContractEntry {
                wasm_path: wasm_path.to_string(),
                contract_id: None,
                admin_account: None,
            },
        );
        DeploymentSpec {
            name: "testnet".to_string(),
            admin_account: valid_g_address().to_string(),
            network: DeploymentNetwork {
                environment: "test".to_string(),
            },
            submit: SubmitConfig {
                fee: "500".to_string(),
                timeout_seconds: 60,
                confirmations: 2,
                dry_run: true,
            },
            contracts,
        }
    }

    #[test]
    fn builds_dry_run_output_for_deploy_and_upgrade() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pool_sha = write_wasm(&dir.path().join("amm_pool.wasm"), b"pool");
        let router_sha = write_wasm(&dir.path().join("amm_router.wasm"), b"router-v2");

        let mut spec = base_spec("amm_pool.wasm");
        spec.contracts.insert(
            "amm_router".to_string(),
            ContractEntry {
                wasm_path: "amm_router.wasm".to_string(),
                contract_id: Some(valid_c_address().to_string()),
                admin_account: Some(valid_g_override().to_string()),
            },
        );

        let output =
            build_dry_run_output(&spec, &DryRunOptions::new(dir.path())).expect("dry run");

        assert_eq!(output.schema_version, DRY_RUN_SCHEMA_VERSION);
        assert!(output.dry_run);
        assert!(!output.submitted);
        assert_eq!(output.summary.contract_count, 2);
        assert_eq!(output.summary.deploy_count, 1);
        assert_eq!(output.summary.upgrade_count, 1);
        assert_eq!(output.summary.estimated_total_fee_stroops, 1000);
        assert_eq!(output.summary.warning_count, 0);

        assert_eq!(output.contracts[0].name, "amm_pool");
        assert_eq!(output.contracts[0].action, DeployAction::Deploy);
        assert_eq!(output.contracts[0].admin_account, valid_g_address());
        assert_eq!(output.contracts[0].wasm_sha256, pool_sha);

        assert_eq!(output.contracts[1].name, "amm_router");
        assert_eq!(output.contracts[1].action, DeployAction::Upgrade);
        assert_eq!(
            output.contracts[1].contract_id.as_deref(),
            Some(valid_c_address())
        );
        assert_eq!(output.contracts[1].admin_account, valid_g_override());
        assert_eq!(output.contracts[1].wasm_sha256, router_sha);

        let rendered = output.render();
        assert!(rendered.contains("DRY RUN — no transactions will be submitted"));
        assert!(rendered.contains("amm_pool [deploy]"));
        assert!(rendered.contains("amm_router [upgrade]"));
        assert!(rendered.contains(&pool_sha));
        assert!(rendered.contains(&router_sha));
    }

    #[test]
    fn json_round_trip_and_atomic_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_wasm(&dir.path().join("amm_pool.wasm"), b"data");

        let spec = base_spec("amm_pool.wasm");
        let output =
            build_dry_run_output(&spec, &DryRunOptions::new(dir.path())).expect("dry run");

        let json = output.to_json().expect("to_json");
        let parsed: DeploymentDryRunOutput = serde_json::from_str(&json).expect("parse json");
        assert_eq!(parsed, output);

        let out_file = dir.path().join("out").join("dry-run.json");
        output.write_json(&out_file).expect("write_json");
        let on_disk: DeploymentDryRunOutput =
            serde_json::from_str(&std::fs::read_to_string(&out_file).expect("read"))
                .expect("parse file");
        assert_eq!(on_disk, output);
    }

    #[test]
    fn rejects_empty_spec_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_wasm(&dir.path().join("amm_pool.wasm"), b"");

        let mut spec = base_spec("amm_pool.wasm");
        spec.name = "   ".to_string();

        let err = build_dry_run_output(&spec, &DryRunOptions::new(dir.path())).unwrap_err();
        assert!(err.to_string().contains("name"));
    }

    #[test]
    fn rejects_invalid_spec_with_actionable_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = base_spec("missing.wasm");

        let err = build_dry_run_output(&spec, &DryRunOptions::new(dir.path())).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("validation failed"), "got: {msg}");
        assert!(msg.contains("wasm_path"), "got: {msg}");
    }

    #[test]
    fn strict_warnings_mode_rejects_prod_first_deploy_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_wasm(&dir.path().join("amm_pool.wasm"), b"");

        let mut spec = base_spec("amm_pool.wasm");
        spec.network.environment = "prod".to_string();

        // Default allows warnings and includes them in the output.
        let allowed =
            build_dry_run_output(&spec, &DryRunOptions::new(dir.path())).expect("warnings allowed");
        assert_eq!(allowed.warnings.len(), 1);
        assert_eq!(allowed.summary.warning_count, 1);

        // Strict mode rejects warnings explicitly.
        let err = build_dry_run_output(
            &spec,
            &DryRunOptions::new(dir.path()).with_allow_warnings(false),
        )
        .unwrap_err();
        assert!(err.to_string().contains("strict mode"));
    }

    #[test]
    fn rejects_fee_overflow_on_multiple_contracts() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_wasm(&dir.path().join("a.wasm"), b"a");
        write_wasm(&dir.path().join("b.wasm"), b"b");

        let mut spec = base_spec("a.wasm");
        spec.submit.fee = u64::MAX.to_string();
        spec.contracts.insert(
            "second".to_string(),
            ContractEntry {
                wasm_path: "b.wasm".to_string(),
                contract_id: None,
                admin_account: None,
            },
        );

        let err = build_dry_run_output(&spec, &DryRunOptions::new(dir.path())).unwrap_err();
        assert!(err.to_string().contains("overflowed"));
    }

    #[test]
    fn rejects_missing_env_config_dir_explicitly() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_wasm(&dir.path().join("amm_pool.wasm"), b"");

        let spec = base_spec("amm_pool.wasm");
        let missing_env_dir = dir.path().join("no-such-config-dir");
        let err = build_dry_run_output(
            &spec,
            &DryRunOptions::new(dir.path()).with_env_config_dir(missing_env_dir),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot read") || err.to_string().contains("test.toml"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_filename_stem_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_wasm(&dir.path().join("amm_pool.wasm"), b"");
        let spec_path = dir.path().join("prod.toml");
        let content = format!(
            r#"
name = "testnet"
admin_account = "{}"

[network]
environment = "test"

[submit]
fee = "500"
timeout_seconds = 60
confirmations = 1
dry_run = true

[contracts.amm_pool]
wasm_path = "amm_pool.wasm"
"#,
            valid_g_address()
        );
        std::fs::write(&spec_path, content).expect("write spec");

        let err = dry_run_from_file(&spec_path, &DryRunOptions::new(dir.path())).unwrap_err();
        assert!(err.to_string().contains("does not match filename stem"));
    }
}
