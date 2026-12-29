use crate::audit_allowlist;
use crate::error::{Result, ToolkitError};
use crate::help_text;
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Top level `stellar-toolkit` command line interface.
///
/// `disable_help_subcommand` is required because this crate implements `help`
/// itself (`help_text::render_command_help`): clap must not add its own,
/// unwrapped, `help` subcommand on top of it.
#[derive(Parser, Debug)]
#[command(
    name = "stellar-toolkit",
    version,
    about = "Build and test Soroban AMM contracts",
    disable_help_subcommand = true
)]
pub struct App {
    #[command(subcommand)]
    pub cmd: ToolkitCommand,
}

#[derive(Subcommand, Debug)]
pub enum ToolkitCommand {
    /// Build all Soroban contract crates (wasm32v1-none release)
    Compile {
        /// Workspace root (directory containing workspace Cargo.toml)
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Run every unit test in the Cargo workspace
    Test {
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Show local paths for AMM contract artifacts after compile
    Contracts {
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
    },
    /// Wallet commands: recovery phrases, keypair derivation, funding, signing
    #[command(subcommand)]
    Wallet(WalletCommand),
    /// Monitoring: dashboard (Horizon + Soroban health, WASM verification) and anomaly sweep
    #[command(subcommand)]
    Monitoring(MonitoringCommand),
    /// Scaffold a Soroban contract project from the built-in template
    #[command(subcommand)]
    Scaffold(ScaffoldCommand),
    /// Estimate Soroban transaction fees and plan fee bumps
    #[command(subcommand)]
    Gas(GasCommand),
    /// Inspect contract state with cursor based pagination
    #[command(subcommand)]
    Inspect(InspectCommand),
    /// Look up a term in docs/GLOSSARY.md
    #[command(subcommand)]
    Glossary(GlossaryCommand),
    /// Migration tooling for contract interface changes
    #[command(subcommand)]
    Migration(MigrationCommand),
    /// Typed TypeScript client codegen for contract interfaces
    #[command(subcommand)]
    Codegen(CodegenCommand),
    /// Multi-environment deploy configuration (dev/test/prod)
    #[command(subcommand)]
    Env(EnvCommand),
    /// Key-material hygiene: find material that must not be committed
    #[command(subcommand)]
    Security(SecurityCommand),
    /// Informal verification: search for counterexamples to stated invariants
    #[command(subcommand)]
    Verify(VerifyCommand),
    /// Contributor onboarding checklist progress (issue #194)
    #[command(subcommand)]
    Onboarding(OnboardingCommand),
    /// Session key management: revoke individual session keys (issue #334)
    #[command(subcommand)]
    Session(SessionCommand),
    /// Deployment workflows, including submitting pre-signed deployment transactions
    #[command(subcommand)]
    Deploy(DeployCommand),
    /// Print the command overview wrapped to the terminal width
    Help {
        /// Wrap width in columns (defaults to $COLUMNS, otherwise 100)
        #[arg(long, default_value_t = 0)]
        width: usize,
    },
    /// Generate shell completion scripts for top-level toolkit commands
    Completions {
        /// Target shell (bash, zsh, fish, powershell)
        #[arg(value_enum)]
        shell: crate::completions::Shell,
        /// Write the completion script to a file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeployCommand {
    /// Submit a pre-signed Soroban deployment transaction envelope XDR via RPC
    SubmitPresigned {
        /// Soroban RPC endpoint URL (http:// or https://)
        #[arg(long)]
        rpc_url: String,
        /// Base64-encoded pre-signed transaction envelope XDR
        #[arg(long, conflicts_with = "envelope_file")]
        envelope_xdr: Option<String>,
        /// File containing the base64-encoded pre-signed transaction envelope XDR
        #[arg(long, conflicts_with = "envelope_xdr")]
        envelope_file: Option<PathBuf>,
        /// Optional network passphrase metadata to record in the receipt
        #[arg(long)]
        network_passphrase: Option<String>,
        /// Optional local `.wasm` artifact path to verify before submission
        #[arg(long)]
        wasm: Option<PathBuf>,
        /// Expected 64-character hex SHA-256 digest of `--wasm`
        #[arg(long)]
        expected_wasm_sha256: Option<String>,
        /// Maximum retries for `TRY_AGAIN_LATER` or transient network errors
        #[arg(long, default_value_t = crate::presigned_deploy::DEFAULT_MAX_RETRIES)]
        max_retries: u32,
        /// Per-attempt HTTP timeout in seconds
        #[arg(long, default_value_t = crate::presigned_deploy::DEFAULT_TIMEOUT_SECS)]
        timeout_secs: u64,
        /// Optional path to write the JSON submission receipt atomically on success
        #[arg(long)]
        receipt_out: Option<PathBuf>,
        /// Print the submission receipt as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Validate a deployment spec offline and report all issues
    ///
    /// Exits non-zero when any error-severity finding is present. Warnings are
    /// printed but do not affect the exit code.
    ValidateOffline {
        /// Path to the deployment spec TOML file
        spec: PathBuf,
        /// Directory to resolve relative `wasm_path` values from
        /// (defaults to the workspace root)
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Do not exit non-zero on warnings
        #[arg(long, default_value_t = false)]
        warn_only: bool,
    },
    /// Render a side-effect-free dry-run deployment plan without submitting transactions (#311)
    DryRun {
        /// Path to the deployment spec TOML file
        spec: PathBuf,
        /// Directory to resolve relative `wasm_path` values from
        /// (defaults to the workspace root)
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Optional directory containing environment configs (`dev.toml`/`test.toml`/`prod.toml`)
        #[arg(long)]
        env_dir: Option<PathBuf>,
        /// Print the dry-run plan as JSON instead of human-readable text
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Atomically write the JSON dry-run plan to a file on success
        #[arg(long)]
        out: Option<PathBuf>,
        /// Fail if any validation warning is present
        #[arg(long, default_value_t = false)]
        strict_warnings: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ScaffoldCommand {
    /// Render the contract template, lint it, then write it to disk
    New {
        /// Crate name in kebab-case (e.g. amm-pool)
        name: String,
        /// Directory that will contain the generated project
        #[arg(long, default_value = "target/scaffold")]
        out: PathBuf,
        /// `description` field of the generated Cargo.toml
        #[arg(long)]
        description: Option<String>,
        /// `authors` field of the generated Cargo.toml
        #[arg(long)]
        author: Option<String>,
        /// Skip the generated test module
        #[arg(long, default_value_t = false)]
        no_tests: bool,
        /// Lint and print the report without writing any file
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Overwrite files that already exist
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Lint an existing project directory against the template rules
    Lint {
        /// Project directory to lint
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Preview the rendered contract template without writing any files to disk
    Preview {
        /// Crate name in kebab-case (e.g. amm-pool)
        name: String,
        /// `description` field of the generated Cargo.toml
        #[arg(long)]
        description: Option<String>,
        /// `authors` field of the generated Cargo.toml
        #[arg(long)]
        author: Option<String>,
        /// Skip the generated test module
        #[arg(long, default_value_t = false)]
        no_tests: bool,
        /// Preview only a single relative template file (e.g. Cargo.toml or src/lib.rs)
        #[arg(long)]
        file: Option<String>,
        /// Print only the file list with line and byte counts (omit file contents)
        #[arg(long, default_value_t = false)]
        list_only: bool,
        /// Print the preview as machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum GasCommand {
    /// Estimate the fee for a transaction profile and print the fee breakdown
    ///
    /// By default the command prints a human-readable fee breakdown table
    /// followed by the fee bump ladder. Pass `--json` for a machine-readable
    /// JSON report suitable for scripting and CI pipelines. Pass
    /// `--breakdown-only` to suppress the bump ladder section.
    Estimate {
        /// Number of transaction operations
        #[arg(long, default_value_t = 1)]
        operations: u32,
        /// Soroban instructions executed by the transaction
        #[arg(long, default_value_t = 100_000)]
        instructions: u32,
        /// Ledger entries in the read footprint
        #[arg(long, default_value_t = 3)]
        reads: u32,
        /// Ledger entries in the write footprint
        #[arg(long, default_value_t = 1)]
        writes: u32,
        /// Ledgers to wait for inclusion (inclusion bid)
        #[arg(long, default_value_t = 1)]
        bid_ledgers: u32,
        /// Network base fee in stroops (overrides the default schedule)
        #[arg(long)]
        base_fee: Option<u32>,
        /// Percentage added to the fee on every bump (overrides the default schedule)
        #[arg(long)]
        bump_percent: Option<u32>,
        /// Maximum number of fee bumps (overrides the default schedule)
        #[arg(long)]
        max_bumps: Option<u32>,
        /// Print the fee breakdown as JSON instead of a human-readable table
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Print only the fee breakdown table; suppress the bump ladder section
        #[arg(long, default_value_t = false)]
        breakdown_only: bool,
    },
}

/// Output shape for `migration diff`.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationFormat {
    /// Human-readable report.
    Text,
    /// Machine-readable JSON.
    Json,
}

#[derive(Subcommand, Debug)]
pub enum MigrationCommand {
    /// Diff two contract interface snapshots and report what changed
    Diff {
        /// The "before" contract spec JSON
        before: PathBuf,
        /// The "after" contract spec JSON
        after: PathBuf,
        /// Output format
        #[arg(long, value_enum, default_value = "text")]
        format: MigrationFormat,
        /// Exit non-zero when a breaking change is found
        #[arg(long, default_value_t = false)]
        fail_on_breaking: bool,
    },
}

/// Output shape for `glossary lookup`.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlossaryFormat {
    /// Decorated block, meant for a terminal. The default when stdout is a TTY.
    Human,
    /// One `Term: definition` line per match, for grep and scripts.
    Plain,
    /// Machine-readable JSON.
    Json,
}

#[derive(Subcommand, Debug)]
pub enum GlossaryCommand {
    /// Show the definition of a glossary term
    Lookup {
        /// The term to look up (quote multi-word terms)
        term: String,
        /// Path to the glossary Markdown (default: auto-discover docs/GLOSSARY.md)
        #[arg(long)]
        glossary: Option<PathBuf>,
        /// Output format (default: human on a terminal, plain when piped)
        #[arg(long, value_enum)]
        format: Option<GlossaryFormat>,
    },
    /// List every glossary term with its anchor
    List {
        /// Path to the glossary Markdown (default: auto-discover docs/GLOSSARY.md)
        #[arg(long)]
        glossary: Option<PathBuf>,
        /// Output format
        #[arg(long, value_enum)]
        format: Option<GlossaryFormat>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CodegenCommand {
    /// Generate the typed TypeScript client (deduplicated imports, bigint-safe types)
    Ts {
        /// Contract interface spec in JSON (defaults to the bundled AMM pool spec)
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Output directory for the generated client
        #[arg(long, default_value = "target/ts-client")]
        output: PathBuf,
    },
    /// Run the codegen checks: duplicate imports and bigint integer mapping
    Check {
        /// Contract interface spec in JSON (defaults to the bundled AMM pool spec)
        #[arg(long)]
        spec: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum InspectCommand {
    /// Print contract state entries page by page
    State {
        /// Contract id to inspect (all contracts when omitted)
        #[arg(long)]
        contract: Option<String>,
        /// Only entries whose key starts with this prefix
        #[arg(long)]
        key_prefix: Option<String>,
        /// Include temporary entries (they are restored on ledger rollback)
        #[arg(long, default_value_t = false)]
        include_temporary: bool,
        /// Entries per page (max 200)
        #[arg(long, default_value_t = 20)]
        page_size: usize,
        /// Cursor returned by the previous page
        #[arg(long, default_value_t = 0)]
        cursor: usize,
        /// JSON state export to read instead of the built-in sample
        ///
        /// Accepts a bare array of entries as well as a document written by
        /// `--output`.
        #[arg(long)]
        input: Option<PathBuf>,
        /// Print every page instead of a single one
        #[arg(long, default_value_t = false)]
        all_pages: bool,
        /// Print the page as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Write every entry matching the filters to a single JSON document
        ///
        /// Unlike `--json`, which prints one page, this exports the complete
        /// result (entries, filters and schema version) to a file that `--input`
        /// can read back (issue #312).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum MonitoringCommand {
    /// Generate a monitoring snapshot (JSON + HTML + Prometheus metrics) for testnet contracts
    Dashboard {
        /// Workspace root
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Output directory for reports
        #[arg(long, default_value = "target/monitoring")]
        output: PathBuf,
        /// Optional checksums file (sha256sum output) to verify WASM hashes
        #[arg(long)]
        checksums: Option<PathBuf>,
        /// Print Prometheus metrics to stdout as well
        #[arg(long, default_value_t = false)]
        print_metrics: bool,
    },
    /// Check endpoint reachability and WASM hash determinism (CI-friendly, exits non-zero on mismatch)
    Check {
        /// Workspace root
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Optional checksums file
        #[arg(long)]
        checksums: Option<PathBuf>,
    },
    /// Record the build inputs and artifact hashes of a WASM build (#182)
    ProvenanceRecord {
        /// Workspace root
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Directory holding the built `.wasm` artifacts
        #[arg(long, default_value = crate::wasm_provenance::DEFAULT_WASM_DIR)]
        wasm_dir: PathBuf,
        /// Manifest to write
        #[arg(long, default_value = crate::wasm_provenance::DEFAULT_MANIFEST)]
        manifest: PathBuf,
    },
    /// Verify WASM artifacts against a recorded provenance manifest (#182)
    ProvenanceVerify {
        /// Workspace root
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Directory holding the built `.wasm` artifacts
        #[arg(long, default_value = crate::wasm_provenance::DEFAULT_WASM_DIR)]
        wasm_dir: PathBuf,
        /// Manifest to verify against
        #[arg(long, default_value = crate::wasm_provenance::DEFAULT_MANIFEST)]
        manifest: PathBuf,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Exit zero on explained drift (a build input changed) as well as a clean match
        #[arg(long, default_value_t = false)]
        allow_explained: bool,
    },
    /// Verify a saved snapshot against its sha256 manifest (exits non-zero on mismatch)
    Restore {
        /// Snapshot directory containing dashboard.json, metrics.txt, report.html, checksums.sha256
        #[arg(long, default_value = "target/monitoring")]
        snapshot: PathBuf,
    },
    /// Score the newest sample of each metric against its own baseline (#124)
    Anomalies {
        /// Sample window: JSON object of metric name to chronological samples
        #[arg(long)]
        input: PathBuf,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Multiplier applied to every rule threshold (above 1.0 is less sensitive)
        #[arg(long, default_value_t = 1.0)]
        threshold_scale: f64,
        /// Samples needed before a baseline is trusted
        #[arg(long, default_value_t = crate::anomaly::DEFAULT_MIN_SAMPLES)]
        min_samples: usize,
        /// How many of the most recent samples form the baseline
        #[arg(long, default_value_t = crate::anomaly::DEFAULT_BASELINE_WINDOW)]
        baseline_window: usize,
        /// Lowest severity that makes the command exit non-zero
        #[arg(long, value_enum, default_value = "critical")]
        fail_on: FailOn,
    },
}

/// Severity floor for `monitoring anomalies`, so a noisy deployment can set the
/// bar for failing a build without changing the rules themselves.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Critical,
    Warning,
    /// Never exit non-zero; report only.
    Never,
}

#[derive(Subcommand, Debug)]
pub enum EnvCommand {
    /// List the environments and the endpoints each one targets
    List {
        /// Directory holding the environment configs
        #[arg(long, default_value = "config")]
        dir: PathBuf,
    },
    /// Validate the environment configs (exits non-zero on any error finding)
    Validate {
        /// Directory holding the environment configs
        #[arg(long, default_value = "config")]
        dir: PathBuf,
        /// Validate only this environment (defaults to all of them)
        #[arg(long)]
        env: Option<String>,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Print one environment's resolved configuration as JSON
    Show {
        /// Environment name: dev, test or prod
        name: String,
        /// Directory holding the environment configs
        #[arg(long, default_value = "config")]
        dir: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum SecurityCommand {
    /// Scan a tree for committed secret material (exits non-zero on findings)
    Secrets {
        /// Roots to scan; defaults to the workspace root
        #[arg(long = "path")]
        paths: Vec<PathBuf>,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Check the `cargo audit` allowlist (issue #185)
    Audit {
        /// Allowlist to check; defaults to `audit-allowlist.toml` at the workspace root
        #[arg(long)]
        allowlist: Option<PathBuf>,
        /// `cargo audit --json` output; when omitted the audit is run
        #[arg(long)]
        report: Option<PathBuf>,
        /// Date to evaluate expiries against, as YYYY-MM-DD; defaults to today
        #[arg(long)]
        today: Option<String>,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Flag contract entrypoints without a visible authorization check (issue #114)
    AccessControl {
        /// Rust source roots; defaults to `contracts` in the workspace
        #[arg(long = "path")]
        paths: Vec<PathBuf>,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum OnboardingCommand {
    /// Report checklist progress from `docs/CONTRIBUTING_ONBOARDING.md`
    Progress {
        /// Checklist document; defaults to `docs/CONTRIBUTING_ONBOARDING.md`
        #[arg(long)]
        checklist: Option<PathBuf>,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Exit non-zero unless every step is ticked
        #[arg(long, default_value_t = false)]
        require_complete: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum VerifyCommand {
    /// Search for a counterexample to each built-in invariant
    Invariants {
        /// PRNG seed; defaults to the fixed suite seed so CI is deterministic
        #[arg(long)]
        seed: Option<u64>,
        /// Iterations per invariant
        #[arg(long, default_value_t = crate::invariants::DEFAULT_ITERATIONS)]
        iterations: u64,
        /// Print the report as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

/// Session key management commands (issue #334).
///
/// These commands revoke individual session keys without touching the account
/// key. The account key is a wallet-level concept (see `wallet generate` /
/// `wallet recover`); session keys are short-lived delegation keys managed by
/// [`crate::session_keys::AccountAbstractionManager`].
#[derive(Subcommand, Debug)]
pub enum SessionCommand {
    /// Revoke one session key by its session ID, verifying account ownership
    Revoke {
        /// Account address (G...) that owns the session key
        #[arg(long)]
        account: String,
        /// Session key ID to revoke
        #[arg(long)]
        session_id: String,
    },
    /// Revoke one session key by its public key, verifying account ownership
    RevokeByKey {
        /// Account address (G...) that owns the session key
        #[arg(long)]
        account: String,
        /// Public key of the session key to revoke
        #[arg(long)]
        session_public_key: String,
    },
    /// Display active session-key scopes and expiry timestamps for an account
    List {
        /// Account address (G...) whose active session keys should be displayed
        #[arg(long)]
        account: String,
        /// Emit machine-readable JSON instead of human-readable text
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

/// Soroban transaction commands (issue #324).
#[derive(Subcommand, Debug)]
pub enum TxCommand {
    /// Poll a Soroban transaction hash via `getTransaction` until SUCCESS or FAILED
    Poll {
        /// Soroban RPC endpoint URL (http or https)
        #[arg(long)]
        rpc_url: String,
        /// 64-character hex Soroban transaction hash
        #[arg(long)]
        hash: String,
        /// Maximum polling duration in seconds
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
        /// Initial polling interval in milliseconds
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Maximum polling attempts
        #[arg(long, default_value_t = 30)]
        max_attempts: usize,
        /// Maximum consecutive transient RPC errors tolerated
        #[arg(long, default_value_t = 3)]
        max_transient_errors: usize,
    },
}

#[derive(Subcommand)]
pub enum WalletCommand {
    /// Generate a 24-word recovery phrase and derive a Stellar keypair
    Generate {
        /// Print the recovery phrase and secret key
        ///
        /// This is the explicit confirmation: without it the command prints the
        /// account id only, with both secrets replaced by `<hidden>` (issue
        /// #328). Use it only when nobody can see the terminal or its scrollback.
        #[arg(long, default_value_t = false)]
        show_secret: bool,
    },
    /// Recover a Stellar keypair from an existing recovery phrase
    Recover {
        /// The BIP-39 recovery phrase (quote it for shell safety)
        phrase: String,
        /// Print the recovery phrase and secret key (explicit confirmation)
        #[arg(long, default_value_t = false)]
        show_secret: bool,
    },
    /// Check a recovery phrase for errors without deriving or printing keys
    Validate {
        /// The BIP-39 recovery phrase (quote it for shell safety).
        /// Omit to read one line from stdin, keeping it out of shell history and `ps`.
        #[arg(value_name = "PHRASE")]
        phrase: Option<String>,
    },
    /// Fund a Stellar account on testnet using the Friendbot faucet
    Fund {
        /// The account id (G...) to fund
        account: String,
    },
    /// Sign a message/transaction envelope (hex) with a secret key (S...)
    Sign {
        /// Stellar secret key (S...)
        secret: String,
        /// Message / transaction envelope as hex
        message: String,
    },
}

/// Redacting `Debug` (issue #115).
///
/// `main` logs the parsed command at info level, so a derived `Debug` here
/// writes the recovery phrase (`recover`) and the secret key (`sign`) into
/// whatever log sink the operator attached — a build log, a CI transcript, a
/// shell history capture. Only the two variants that carry key material are
/// redacted; everything else stays debuggable.
impl std::fmt::Debug for WalletCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Generate => f.write_str("Generate"),
            Self::Recover { .. } => f.write_str("Recover { phrase: \"<redacted>\" }"),
            Self::Validate { .. } => f.write_str("Validate { phrase: \"<redacted>\" }"),
            Self::Fund { account } => f.debug_struct("Fund").field("account", account).finish(),
            Self::Sign { message, .. } => f
                .debug_struct("Sign")
                .field("secret", &"<redacted>")
                .field("message", message)
                .finish(),
        }
    }
}

impl ToolkitCommand {
    pub fn run(&self) -> Result<()> {
        match self {
            Self::Compile { workspace } => run_cargo(
                workspace,
                &[
                    "build",
                    "--workspace",
                    "--exclude",
                    "stellar-toolkit",
                    "--target",
                    "wasm32v1-none",
                    "--release",
                ],
            ),
            Self::Test { workspace } => run_cargo(workspace, &["test", "--workspace"]),
            Self::Contracts { workspace } => {
                let root = normalize_workspace_root(workspace);
                let pool = root.join("target/wasm32v1-none/release/amm_pool.wasm");
                let factory = root.join("target/wasm32v1-none/release/amm_factory.wasm");
                let router = root.join("target/wasm32v1-none/release/amm_router.wasm");
                println!("amm_pool:    {}", pool.display());
                println!("amm_factory: {}", factory.display());
                println!("amm_router:  {}", router.display());
                Ok(())
            }
            Self::Wallet(wallet) => run_wallet(wallet),
            Self::Monitoring(cmd) => run_monitoring(cmd),
            Self::Scaffold(cmd) => run_scaffold(cmd),
            Self::Gas(cmd) => run_gas(cmd),
            Self::Inspect(cmd) => run_inspect(cmd),
            Self::Glossary(cmd) => run_glossary(cmd),
            Self::Migration(cmd) => run_migration(cmd),
            Self::Codegen(cmd) => run_codegen(cmd),
            Self::Env(cmd) => run_env(cmd),
            Self::Security(cmd) => run_security(cmd),
            Self::Verify(cmd) => run_verify(cmd),
            Self::Onboarding(cmd) => run_onboarding(cmd),
            Self::Session(cmd) => run_session(cmd),
            Self::Deploy(cmd) => run_deploy(cmd),
            Self::Help { width } => {
                let resolved = if *width == 0 {
                    help_text::help_width()
                } else {
                    *width
                };
                print!("{}", help_text::render_command_help(resolved));
                Ok(())
            }
            Self::Completions { shell, out } => {
                crate::completions::write_completion(*shell, out.as_deref())?;
                Ok(())
            }
        }
    }
}

impl CodegenCommand {
    fn spec_path(&self) -> Option<&PathBuf> {
        match self {
            Self::Ts { spec, .. } | Self::Check { spec } => spec.as_ref(),
        }
    }
}

fn run_codegen(cmd: &CodegenCommand) -> Result<()> {
    use crate::ts_codegen::{run_checks, ContractSpec, TsClientGenerator};
    let root = normalize_workspace_root(&PathBuf::from("."));
    let spec = match cmd.spec_path() {
        Some(path) => ContractSpec::from_json_file(&resolve_path(&root, path))
            .map_err(|e| ToolkitError::ExecutionError(format!("load spec: {e}")))?,
        None => ContractSpec::amm_pool(),
    };
    match cmd {
        CodegenCommand::Ts { output, .. } => {
            let generator = TsClientGenerator::new(spec);
            let dir = resolve_path(&root, output);
            let paths = generator
                .write_to_dir(&dir)
                .map_err(|e| ToolkitError::ExecutionError(e.to_string()))?;
            println!(
                "Generated {}Client for {} ({} functions)",
                generator.spec().name,
                generator.spec().contract_id,
                generator.spec().functions.len()
            );
            for path in &paths {
                println!("  {}", path.display());
            }
            Ok(())
        }
        CodegenCommand::Check { .. } => {
            let problems = run_checks(&spec);
            for problem in &problems {
                eprintln!("codegen check: {problem}");
            }
            if problems.is_empty() {
                println!("codegen check: PASS (imports deduplicated, 64-bit+ integers as bigint)");
                return Ok(());
            }
            Err(ToolkitError::ExecutionError(format!(
                "{} codegen check problem(s)",
                problems.len()
            )))
        }
    }
}

fn resolve_path(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn run_deploy(cmd: &DeployCommand) -> Result<()> {
    use crate::presigned_deploy::{
        submit_presigned_deployment, PresignedDeployError, PresignedDeployRequest,
        UreqRpcTransport, WasmArtifactCheck,
    };

    match cmd {
        DeployCommand::SubmitPresigned {
            rpc_url,
            envelope_xdr,
            envelope_file,
            network_passphrase,
            wasm,
            expected_wasm_sha256,
            max_retries,
            timeout_secs,
            receipt_out,
            json,
        } => {
            let envelope = match (envelope_xdr, envelope_file) {
                (Some(raw), None) => raw.clone(),
                (None, Some(path)) => std::fs::read_to_string(path).map_err(|e| {
                    ToolkitError::PresignedDeploy(PresignedDeployError::InvalidEnvelope(format!(
                        "could not read envelope file `{}`: {e}",
                        path.display()
                    )))
                })?,
                _ => {
                    return Err(ToolkitError::PresignedDeploy(
                        PresignedDeployError::InvalidEnvelope(
                            "provide exactly one of `--envelope-xdr` or `--envelope-file`"
                                .to_string(),
                        ),
                    ));
                }
            };

            let wasm_check = match (wasm, expected_wasm_sha256) {
                (Some(wasm_path), Some(expected_sha256)) => Some(WasmArtifactCheck {
                    wasm_path: wasm_path.clone(),
                    expected_sha256: expected_sha256.clone(),
                }),
                (None, None) => None,
                _ => {
                    return Err(ToolkitError::PresignedDeploy(
                        PresignedDeployError::InvalidConfig(
                            "`--wasm` and `--expected-wasm-sha256` must be provided together"
                                .to_string(),
                        ),
                    ));
                }
            };

            let request = PresignedDeployRequest {
                rpc_url: rpc_url.clone(),
                envelope_xdr: envelope,
                network_passphrase: network_passphrase.clone(),
                wasm_check,
                max_retries: *max_retries,
                timeout_secs: *timeout_secs,
                receipt_path: receipt_out.clone(),
            };

            let receipt = submit_presigned_deployment(&request, &UreqRpcTransport)?;
            if *json {
                println!("{}", receipt.to_json()?);
            } else {
                println!(
                    "Submitted pre-signed deployment transaction: hash={} status={:?} attempts={}",
                    receipt.tx_hash, receipt.status, receipt.attempts
                );
                if let Some(ledger) = receipt.latest_ledger {
                    println!("  latest_ledger: {ledger}");
                }
                if let Some(sha) = &receipt.verified_wasm_sha256 {
                    println!("  verified_wasm_sha256: {sha}");
                }
                if let Some(path) = receipt_out {
                    println!("  receipt: {}", path.display());
                }
            }
            Ok(())
        }
        DeployCommand::ValidateOffline {
            spec,
            workspace,
            json,
            warn_only,
        } => {
            use crate::deploy_config::{DeploymentSpec, DeploymentValidator};

            let spec_path = resolve_path(&cwd_root(), spec);
            let parsed = DeploymentSpec::load(&spec_path)?;
            if let Some(stem) = spec_path.file_stem().and_then(|s| s.to_str()) {
                if stem != parsed.name() {
                    return Err(ToolkitError::ExecutionError(format!(
                        "deployment spec `{}` declares name `{}`, which does not match filename stem `{stem}`",
                        spec_path.display(),
                        parsed.name()
                    )));
                }
            }

            let root = normalize_workspace_root(workspace);
            let report = DeploymentValidator::new(&root).validate(&parsed);
            if *json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.render(parsed.name()));
            }
            if !report.passed() {
                return Err(ToolkitError::ExecutionError(format!(
                    "deployment spec `{}` failed validation with {} error(s)",
                    parsed.name(),
                    report.errors()
                )));
            }
            if !*warn_only && report.warnings() > 0 {
                // Warnings are informational unless a stricter mode is requested.
            }
            Ok(())
        }
        DeployCommand::DryRun {
            spec,
            workspace,
            env_dir,
            json,
            out,
            strict_warnings,
        } => {
            use crate::deploy_dry_run::{dry_run_from_file, DryRunOptions};

            let spec_path = resolve_path(&cwd_root(), spec);
            let root = normalize_workspace_root(workspace);
            let mut options = DryRunOptions::new(root).with_allow_warnings(!*strict_warnings);
            if let Some(dir) = env_dir {
                options = options.with_env_config_dir(resolve_path(&cwd_root(), dir));
            }

            let output = dry_run_from_file(&spec_path, &options)?;
            if let Some(out_path) = out {
                let resolved_out = resolve_path(&cwd_root(), out_path);
                output.write_json(&resolved_out)?;
            }

            if *json {
                println!("{}", output.to_json()?);
            } else {
                print!("{}", output.render());
                if let Some(out_path) = out {
                    println!("  output: {}", resolve_path(&cwd_root(), out_path).display());
                }
            }
            Ok(())
        }
    }
}

fn run_wallet(wallet: &WalletCommand) -> Result<()> {
    use crate::wallet;
    match wallet {
        WalletCommand::Generate { show_secret } => {
            let w = wallet::generate_wallet()?;
            print_wallet(&w, *show_secret);
            if *show_secret {
                println!("\n⚠  Write down your recovery phrase and store it somewhere safe. ");
                println!("Anyone with it controls the account. It is shown only once.");
            }
            Ok(())
        }
        WalletCommand::Recover {
            phrase,
            show_secret,
        } => {
            let w = wallet::recover_wallet(phrase)?;
            print_wallet(&w, *show_secret);
            Ok(())
        }
        WalletCommand::Validate { phrase } => {
            let phrase = match phrase {
                Some(phrase) => phrase.clone(),
                None => {
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).map_err(|e| {
                        ToolkitError::Wallet(format!(
                            "could not read recovery phrase from stdin: {e}"
                        ))
                    })?;
                    line
                }
            };
            let validation = wallet::validate_recovery_phrase(&phrase);
            if let Some(message) = validation.error_message() {
                return Err(ToolkitError::Wallet(format!(
                    "invalid recovery phrase: {message}"
                )));
            }
            println!(
                "Recovery phrase is valid ({} words).",
                validation.word_count
            );
            Ok(())
        }
        WalletCommand::Fund { account } => wallet::fund_account(account),
        WalletCommand::Sign { secret, message } => {
            let signature = wallet::sign_message(secret, message)?;
            println!("{signature}");
            Ok(())
        }
    }
}

/// Dispatch for session key management commands (issue #334).
///
/// The in-memory [`crate::session_keys::AccountAbstractionManager`] is
/// instantiated per CLI invocation; persistent session stores are a future
/// concern. This command exists to demonstrate and test the revocation API.
fn run_session(cmd: &SessionCommand) -> Result<()> {
    use crate::session_keys::{AccountAbstractionManager, SessionError};

    // Build a manager seeded with any sessions the caller has registered.
    // In production this would load from a persistent store; here we surface
    // the API surface and validate the error paths.
    let mut manager = AccountAbstractionManager::new();

    match cmd {
        SessionCommand::Revoke {
            account,
            session_id,
        } => {
            manager
                .revoke_session_authorized(account, session_id)
                .map_err(|e| match e {
                    SessionError::SessionNotFound(_) | SessionError::SessionNotOwned(_) => {
                        ToolkitError::ExecutionError(format!(
                            "session key `{session_id}` not found for account `{account}`"
                        ))
                    }
                    SessionError::SessionRevoked(_) => ToolkitError::ExecutionError(format!(
                        "session key `{session_id}` is already revoked"
                    )),
                    other => ToolkitError::Session(other.to_string()),
                })?;
            println!("Session key `{session_id}` revoked for account `{account}`.");
            Ok(())
        }
        SessionCommand::RevokeByKey {
            account,
            session_public_key,
        } => {
            manager
                .revoke_session_by_public_key(account, session_public_key)
                .map_err(|e| match e {
                    SessionError::SessionNotFound(_) => ToolkitError::ExecutionError(format!(
                        "no active session key with public key `{session_public_key}` \
                         found for account `{account}`"
                    )),
                    SessionError::SessionRevoked(_) => ToolkitError::ExecutionError(format!(
                        "session key with public key `{session_public_key}` is already revoked"
                    )),
                    other => ToolkitError::Session(other.to_string()),
                })?;
            println!(
                "Session key with public key `{session_public_key}` revoked \
                 for account `{account}`."
            );
            Ok(())
        }
        SessionCommand::List { account, json } => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let summaries = manager
                .active_session_summaries(account, now)
                .map_err(|e| ToolkitError::Session(e.to_string()))?;
            if *json {
                let rendered = serde_json::to_string_pretty(&summaries)
                    .map_err(|e| ToolkitError::ExecutionError(e.to_string()))?;
                println!("{rendered}");
            } else {
                println!(
                    "{}",
                    crate::session_keys::format_active_session_summaries(account, &summaries)
                );
            }
            Ok(())
        }
    }
}

/// Print a wallet summary. `show_secret` is the operator's explicit confirmation
/// to reveal the recovery phrase and secret key; without it the summary is
/// masked (issue #328).
fn print_wallet(w: &crate::wallet::GeneratedWallet, show_secret: bool) {
    print!(
        "{}",
        crate::wallet::format_wallet_summary(
            w,
            &crate::theme::Theme::from_env(),
            crate::wallet::SecretVisibility::from_confirmation(show_secret)
        )
    );
}

fn run_monitoring(cmd: &MonitoringCommand) -> Result<()> {
    use crate::anomaly::severity_rank;
    use crate::monitoring_dashboard::{
        restore_snapshot, AlertSeverity, MonitorConfig, MonitoringDashboard, SNAPSHOT_CHECKSUMS,
    };
    let root = normalize_workspace_root(&PathBuf::from("."));
    match cmd {
        MonitoringCommand::Dashboard {
            workspace,
            output,
            checksums,
            print_metrics,
        } => {
            let root = normalize_workspace_root(workspace);
            let mut cfg = MonitorConfig::testnet_default();
            if let Some(cs) = checksums {
                let cs_path = if cs.is_absolute() {
                    cs.clone()
                } else {
                    root.join(cs)
                };
                if cs_path.exists() {
                    cfg.load_checksums(&cs_path).map_err(|e| {
                        ToolkitError::ExecutionError(format!("load checksums: {e}"))
                    })?;
                }
            } else {
                // auto-detect common locations
                for cand in [
                    root.join("wasm-checksums.txt"),
                    root.join("dist/wasm-checksums.txt"),
                    root.join("target/reproducible/wasm-checksums.txt"),
                ] {
                    if cand.exists() {
                        let _ = cfg.load_checksums(&cand);
                        break;
                    }
                }
            }
            let dash = MonitoringDashboard::new(cfg, root.clone());
            let out_dir = if output.is_absolute() {
                output.clone()
            } else {
                root.join(output)
            };
            let report = dash.generate_report();
            let (json_path, html_path) = dash
                .write_reports(&out_dir)
                .map_err(|e| ToolkitError::ExecutionError(e.to_string()))?;
            println!("Dashboard report written:");
            println!("  JSON: {}", json_path.display());
            println!("  HTML: {}", html_path.display());
            println!("  Metrics: {}", out_dir.join("metrics.txt").display());
            println!(
                "  Checksums: {}",
                out_dir.join(SNAPSHOT_CHECKSUMS).display()
            );
            println!(
                "Summary: {}/{} healthy, {} hash mismatches",
                report.summary.healthy, report.summary.total, report.summary.hash_mismatches
            );
            if *print_metrics {
                println!(
                    "\n--- Prometheus metrics ---\n{}",
                    dash.prometheus_metrics(&report)
                );
            }
            if report.summary.hash_mismatches > 0 {
                eprintln!("WARNING: WASM hash mismatch detected — run scripts/verify-bytecode.sh");
            }
            Ok(())
        }
        MonitoringCommand::Check {
            workspace,
            checksums,
        } => {
            let root = normalize_workspace_root(workspace);
            let mut cfg = MonitorConfig::testnet_default();
            if let Some(cs) = checksums {
                let cs_path = if cs.is_absolute() {
                    cs.clone()
                } else {
                    root.join(cs)
                };
                cfg.load_checksums(&cs_path)
                    .map_err(|e| ToolkitError::ExecutionError(format!("load checksums: {e}")))?;
            }
            let dash = MonitoringDashboard::new(cfg, root);
            let report = dash.generate_report();
            for c in &report.contracts {
                println!(
                    "{}: {:?} hash_match={:?} horizon={} soroban={}",
                    c.name, c.health, c.hash_match, c.horizon_reachable, c.soroban_reachable
                );
                for a in &c.alerts {
                    eprintln!("  ALERT [{:?}] {}: {}", a.severity, a.rule, a.message);
                }
            }
            if report.summary.hash_mismatches > 0 {
                return Err(ToolkitError::ExecutionError(format!(
                    "hash mismatch in {} contract(s)",
                    report.summary.hash_mismatches
                )));
            }
            Ok(())
        }
        MonitoringCommand::Anomalies {
            input,
            json,
            threshold_scale,
            min_samples,
            baseline_window,
            fail_on,
        } => {
            use crate::anomaly::{AnomalyDetector, DetectorConfig};
            let path = resolve_path(&root, input);
            let series = crate::anomaly::load_series(&path)
                .map_err(|e| ToolkitError::ExecutionError(e.to_string()))?;
            let config = DetectorConfig {
                min_samples: *min_samples,
                baseline_window: *baseline_window,
                ..DetectorConfig::default()
            };
            let detector = AnomalyDetector::new()
                .with_config(config)
                .with_threshold_scale(*threshold_scale);
            let report = detector.sweep(&series);

            if *json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.render());
            }

            // The exit code is the check: CI gates on it, and an operator
            // piping the report to a file still gets a usable status.
            let floor = match fail_on {
                FailOn::Critical => Some(AlertSeverity::Critical),
                FailOn::Warning => Some(AlertSeverity::Warning),
                FailOn::Never => None,
            };
            if let Some(floor) = floor {
                let offending = report
                    .fired()
                    .into_iter()
                    .filter(|verdict| {
                        verdict
                            .severity
                            .as_ref()
                            .is_some_and(|s| severity_rank(s) >= severity_rank(&floor))
                    })
                    .count();
                if offending > 0 {
                    return Err(ToolkitError::ExecutionError(format!(
                        "{offending} anomaly/anomalies at or above {floor:?} severity"
                    )));
                }
            }
            Ok(())
        }
        MonitoringCommand::ProvenanceRecord {
            workspace,
            wasm_dir,
            manifest,
        } => {
            let root = normalize_workspace_root(workspace);
            let wasm_path = resolve_path(&root, wasm_dir);
            let manifest_path = resolve_path(&root, manifest);
            let recorded = crate::wasm_provenance::ProvenanceManifest::record(&root, &wasm_path)
                .map_err(|e| {
                    ToolkitError::ExecutionError(format!(
                        "record provenance from {}: {e}",
                        wasm_path.display()
                    ))
                })?;
            recorded
                .save(&manifest_path)
                .map_err(|e| ToolkitError::ExecutionError(e.to_string()))?;
            println!(
                "Recorded {} artifact(s) to {}",
                recorded.artifacts.len(),
                manifest_path.display()
            );
            for (name, artifact) in &recorded.artifacts {
                println!(
                    "  {name}  sha256={}  {} bytes",
                    artifact.sha256, artifact.size_bytes
                );
            }
            Ok(())
        }
        MonitoringCommand::ProvenanceVerify {
            workspace,
            wasm_dir,
            manifest,
            json,
            allow_explained,
        } => {
            let root = normalize_workspace_root(workspace);
            let wasm_path = resolve_path(&root, wasm_dir);
            let manifest_path = resolve_path(&root, manifest);
            let recorded = crate::wasm_provenance::ProvenanceManifest::load(&manifest_path)
                .map_err(|e| ToolkitError::ExecutionError(e.to_string()))?;
            let report =
                crate::wasm_provenance::verify(&recorded, &root, &wasm_path).map_err(|e| {
                    ToolkitError::ExecutionError(format!("verify {}: {e}", wasm_path.display()))
                })?;

            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| ToolkitError::ExecutionError(e.to_string()))?
                );
            } else {
                for line in report.summary_lines() {
                    println!("{line}");
                }
            }

            let unexplained = report.unexplained().len();
            if unexplained > 0 {
                return Err(ToolkitError::ExecutionError(format!(
                    "{unexplained} artifact(s) changed without a recorded input change"
                )));
            }
            if !report.is_clean() && !*allow_explained {
                return Err(ToolkitError::ExecutionError(
                    "build inputs changed since the manifest was recorded; \
                     rebuild and re-record, or pass --allow-explained"
                        .to_string(),
                ));
            }
            Ok(())
        }
        MonitoringCommand::Restore { snapshot } => {
            let dir = resolve_path(&root, snapshot);
            let restore =
                restore_snapshot(&dir).map_err(|e| ToolkitError::ExecutionError(e.to_string()))?;
            println!(
                "Snapshot {}: {} verified, {} mismatched, {} missing",
                restore.snapshot_dir,
                restore.verified.len(),
                restore.mismatched.len(),
                restore.missing.len()
            );
            for file in &restore.verified {
                println!("  OK       {file}");
            }
            for file in &restore.mismatched {
                eprintln!("  MISMATCH {file}");
            }
            for file in &restore.missing {
                eprintln!("  MISSING  {file}");
            }
            if !restore.is_clean() {
                return Err(ToolkitError::ExecutionError(
                    "snapshot restore failed checksum verification".to_string(),
                ));
            }
            Ok(())
        }
    }
}

fn run_glossary(cmd: &GlossaryCommand) -> Result<()> {
    use crate::glossary::{self, Glossary, GlossaryEntry, Lookup};
    use std::io::IsTerminal;

    let (glossary_path, term, format) = match cmd {
        GlossaryCommand::Lookup {
            term,
            glossary: path,
            format,
        } => (path, Some(term.as_str()), *format),
        GlossaryCommand::List {
            glossary: path,
            format,
        } => (path, None, *format),
    };

    let path = glossary::discover(glossary_path.as_deref())?;
    let book = Glossary::from_path(&path)?;

    // Decorate only when a human is actually looking at the terminal; the
    // moment stdout is a pipe or a file, drop to plain so `grep` and `jq` work.
    let stdout = std::io::stdout();
    let format = format.unwrap_or(if stdout.is_terminal() {
        GlossaryFormat::Human
    } else {
        GlossaryFormat::Plain
    });

    if let Some(term) = term {
        let Lookup {
            entry,
            kind,
            also_matches,
        } = book.lookup(term).ok_or_else(|| {
            // A miss is a failure, not an empty success. Suggestions go to
            // stderr so stdout stays clean for the caller.
            let suggestions = book.suggestions(term, 3);
            if suggestions.is_empty() {
                eprintln!("No glossary term matches `{term}`.");
                eprintln!("Try `stellar-toolkit glossary list` for all terms.");
            } else {
                let names: Vec<&str> = suggestions.iter().map(|e| e.term.as_str()).collect();
                eprintln!("No glossary term matches `{term}`.");
                eprintln!("Did you mean: {}?", names.join(", "));
                eprintln!("Try `stellar-toolkit glossary list` for all terms.");
            }
            ToolkitError::Glossary(format!("no glossary term matches `{term}`"))
        })?;

        match format {
            GlossaryFormat::Json => {
                let payload = serde_json::json!({
                    "query": term,
                    "match": kind.label(),
                    "entry": entry,
                    "also_matches": also_matches,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload)
                        .map_err(|e| ToolkitError::Glossary(e.to_string()))?
                );
            }
            GlossaryFormat::Plain => {
                println!("{}: {}", entry.term, entry.definition);
                for other in &also_matches {
                    println!("{}: {}", other.term, other.definition);
                }
            }
            GlossaryFormat::Human => {
                println!("{}", entry.term);
                println!("{}", "=".repeat(entry.term.chars().count()));
                println!("{}", entry.definition);
                println!();
                println!("anchor: #{}", entry.anchor);
                if kind != crate::glossary::MatchKind::Exact {
                    println!("matched by: {} (for `{term}`)", kind.label());
                }
                if !also_matches.is_empty() {
                    let names: Vec<&str> = also_matches.iter().map(|e| e.term.as_str()).collect();
                    println!("see also: {}", names.join(", "));
                }
            }
        }
        Ok(())
    } else {
        let entries: Vec<&GlossaryEntry> = book.entries.iter().collect();
        match format {
            GlossaryFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&book.entries)
                        .map_err(|e| ToolkitError::Glossary(e.to_string()))?
                );
            }
            GlossaryFormat::Plain => {
                for e in entries {
                    println!("{}: {}", e.term, e.definition);
                }
            }
            GlossaryFormat::Human => {
                println!("Glossary terms ({}):", entries.len());
                for e in entries {
                    println!("  {:<40} #{}", e.term, e.anchor);
                }
            }
        }
        Ok(())
    }
}

fn run_migration(cmd: &MigrationCommand) -> Result<()> {
    use crate::migration_diff;

    match cmd {
        MigrationCommand::Diff {
            before,
            after,
            format,
            fail_on_breaking,
        } => {
            let diff = migration_diff::diff_files(before, after)?;
            match format {
                MigrationFormat::Json => println!("{}", migration_diff::render_json(&diff)?),
                MigrationFormat::Text => print!("{}", migration_diff::render_text(&diff)),
            }
            if *fail_on_breaking && diff.is_breaking() {
                return Err(ToolkitError::ExecutionError(format!(
                    "{} breaking change(s) detected between {} and {}",
                    diff.breaking_lines().len(),
                    before.display(),
                    after.display()
                )));
            }
            Ok(())
        }
    }
}

fn run_scaffold(cmd: &ScaffoldCommand) -> Result<()> {
    use crate::scaffolder::{lint_directory, validate_template_name, ScaffoldOptions, Scaffolder};
    match cmd {
        ScaffoldCommand::New {
            name,
            out,
            description,
            author,
            no_tests,
            dry_run,
            force,
        } => {
            validate_template_name(name)?;
            let mut options = ScaffoldOptions::new(name.clone()).with_tests(!no_tests);
            if let Some(description) = description {
                options = options.with_description(description.clone());
            }
            if let Some(author) = author {
                options = options.with_author(author.clone());
            }
            let scaffolder = Scaffolder::new(options);
            let (files, report) = scaffolder.render_and_lint();
            print!("{}", report.render());
            if !report.passed() {
                return Err(ToolkitError::ExecutionError(format!(
                    "template lint failed with {} error(s)",
                    report.errors()
                )));
            }
            if *dry_run {
                for file in &files {
                    println!("would write {}", file.path);
                }
                return Ok(());
            }
            let root = resolve_path(&cwd_root(), out);
            for path in scaffolder.write(&root, *force)? {
                println!("wrote {}", path.display());
            }
            println!("project scaffolded in {}", root.display());
            Ok(())
        }
        ScaffoldCommand::Lint { dir } => {
            let root = resolve_path(&cwd_root(), dir);
            let report = lint_directory(&root)?;
            print!("{}", report.render());
            if !report.passed() {
                return Err(ToolkitError::ExecutionError(format!(
                    "template lint failed with {} error(s)",
                    report.errors()
                )));
            }
            Ok(())
        }
        ScaffoldCommand::Preview {
            name,
            description,
            author,
            no_tests,
            file,
            list_only,
            json,
        } => {
            let mut options = ScaffoldOptions::new(name.clone()).with_tests(!no_tests);
            if let Some(description) = description {
                options = options.with_description(description.clone());
            }
            if let Some(author) = author {
                options = options.with_author(author.clone());
            }
            let scaffolder = Scaffolder::new(options);
            let preview = scaffolder.preview(file.as_deref())?;
            if *json {
                println!("{}", preview.to_json()?);
            } else {
                print!("{}", preview.render_text(!*list_only));
            }
            Ok(())
        }
    }
}

fn run_gas(cmd: &GasCommand) -> Result<()> {
    use crate::gas_simulator::{
        format_stroops, FeeEstimateReport, FeeSchedule, GasSimulator, TransactionProfile,
    };
    match cmd {
        GasCommand::Estimate {
            operations,
            instructions,
            reads,
            writes,
            bid_ledgers,
            base_fee,
            bump_percent,
            max_bumps,
            json,
            breakdown_only,
        } => {
            let mut schedule = FeeSchedule::testnet_default();
            if let Some(base_fee) = base_fee {
                if *base_fee == 0 {
                    return Err(ToolkitError::ExecutionError(
                        "--base-fee must be greater than zero".to_string(),
                    ));
                }
                schedule.base_fee_stroops = *base_fee;
            }
            if let Some(bump_percent) = bump_percent {
                schedule.bump_percent = *bump_percent;
            }
            if let Some(max_bumps) = max_bumps {
                schedule.max_bumps = *max_bumps;
            }
            let max_fee = schedule.max_fee_stroops;

            let simulator = GasSimulator::new(schedule);
            let profile = TransactionProfile {
                operations: *operations,
                instructions: *instructions,
                ledger_reads: *reads,
                ledger_writes: *writes,
                bid_ledgers: *bid_ledgers,
            };
            let report = FeeEstimateReport::build(&simulator, profile);

            if *json {
                println!("{}", report.to_json()?);
                return Ok(());
            }

            // ── Human-readable breakdown table ──────────────────────────────
            let estimate = &report.estimate;
            let breakdown = &estimate.breakdown;
            let pct = &report.percents;
            println!("fee estimate for {} operation(s):", profile.operations);
            println!(
                "  base fee      {:>10} stroops  ({})  {:>5.1}%",
                breakdown.base_fee,
                format_stroops(breakdown.base_fee),
                pct.base_fee_pct
            );
            println!(
                "  resource fee  {:>10} stroops  ({})  {:>5.1}%",
                breakdown.resource_fee,
                format_stroops(breakdown.resource_fee),
                pct.resource_fee_pct
            );
            println!(
                "  inclusion bid {:>10} stroops  ({}, {} ledger(s))  {:>5.1}%",
                breakdown.inclusion_bid,
                format_stroops(breakdown.inclusion_bid),
                estimate.bid_ledgers,
                pct.inclusion_bid_pct
            );
            println!(
                "  per operation {:>10} stroops  ({})  {:>5.1}%",
                breakdown.per_operation,
                format_stroops(breakdown.per_operation),
                pct.per_operation_pct
            );
            println!(
                "  total         {:>10} stroops  ({:.7} XLM)",
                estimate.total_stroops,
                estimate.total_xlm()
            );

            if *breakdown_only {
                return Ok(());
            }

            // ── Fee bump section ─────────────────────────────────────────────
            let ladder = &report.bump_ladder;
            if ladder.is_empty() {
                println!("fee bump ladder: no bump possible below the {max_fee} stroop cap");
            } else {
                println!(
                    "fee bump ladder ({} attempt(s), cap {max_fee} stroops):",
                    ladder.len()
                );
                for (attempt, step) in ladder.iter().enumerate() {
                    println!(
                        "  attempt {}: {} -> {} stroops ({}), +{}%",
                        attempt + 1,
                        step.inner_fee_stroops,
                        step.fee_source_pays(),
                        format_stroops(step.fee_source_pays()),
                        step.percent_over_signed_fee()
                    );
                }
            }
            if !simulator.is_bumpable(estimate.total_stroops) {
                println!("warning: current fee already sits on the {max_fee} stroop cap");
            }
            Ok(())
        }
    }
}

fn run_inspect(cmd: &InspectCommand) -> Result<()> {
    use crate::state_inspector::{StateInspector, StateQuery};
    match cmd {
        InspectCommand::State {
            contract,
            key_prefix,
            include_temporary,
            page_size,
            cursor,
            input,
            all_pages,
            json,
            output,
        } => {
            let inspector = match input {
                Some(input) => {
                    let path = resolve_path(&cwd_root(), input);
                    let mut from_file = StateInspector::new();
                    let added = from_file.load(&path)?;
                    println!("loaded {added} state entry/entries from {}", path.display());
                    from_file
                }
                None => StateInspector::sample(),
            };
            if inspector.is_empty() {
                return Err(ToolkitError::ExecutionError(
                    "no state entries to inspect".to_string(),
                ));
            }

            let mut query = StateQuery::new()
                .with_page_size(*page_size)
                .with_cursor(*cursor)
                .including_temporary(*include_temporary);
            if let Some(contract) = contract {
                query = query.for_contract(contract.clone());
            }
            if let Some(prefix) = key_prefix {
                query = query.with_key_prefix(prefix.clone());
            }
            println!(
                "filter matched {} of {} entries",
                inspector.total(&query),
                inspector.len()
            );

            // An export is the whole filtered result in one document, so it is
            // written before (and instead of) any page rendering (#312).
            if let Some(output) = output {
                let path = resolve_path(&cwd_root(), output);
                let export = inspector.write_export(&query, &path)?;
                println!(
                    "exported {} entr{} to {}",
                    export.total,
                    if export.total == 1 { "y" } else { "ies" },
                    path.display()
                );
                return Ok(());
            }

            if *all_pages {
                for (index, page) in inspector.pages(&query).iter().enumerate() {
                    if index > 0 {
                        println!();
                    }
                    if *json {
                        println!("{}", page.to_json());
                    } else {
                        print!("{}", page.render());
                    }
                }
                return Ok(());
            }

            let page = inspector.page(&query);
            if *json {
                println!("{}", page.to_json());
                return Ok(());
            }
            print!("{}", page.render());
            if let Some(next) = page.next_cursor {
                println!("pass --cursor {next} to continue");
            }
            Ok(())
        }
    }
}

fn run_env(cmd: &EnvCommand) -> Result<()> {
    use crate::env_config::{self, EnvConfig};
    match cmd {
        EnvCommand::List { dir } => {
            let root = resolve_path(&cwd_root(), dir);
            println!("{:<6} {:<10} {:<12} endpoint", "env", "network", "config");
            for name in env_config::ENVIRONMENTS {
                match EnvConfig::load(&root, name) {
                    Ok(config) => println!(
                        "{:<6} {:<10} {:<12} {}",
                        name,
                        config.env.stellar_network,
                        root.join(format!("{name}.toml")).display(),
                        config.env.soroban_rpc_url
                    ),
                    Err(e) => println!("{name:<6} {e}"),
                }
            }
            Ok(())
        }
        EnvCommand::Validate { dir, env, json } => {
            let root = resolve_path(&cwd_root(), dir);
            let report = env_config::validate_directory(&root, env.as_deref())?;
            if *json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.render());
            }
            if !report.passed() {
                return Err(ToolkitError::ExecutionError(format!(
                    "{} environment config error(s)",
                    report.errors()
                )));
            }
            Ok(())
        }
        EnvCommand::Show { name, dir } => {
            let root = resolve_path(&cwd_root(), dir);
            let config = EnvConfig::load(&root, name)?;
            let findings = config.validate();
            let payload = serde_json::json!({
                "name": config.env.name,
                "stellar_network": config.env.stellar_network,
                "horizon_url": config.env.horizon_url,
                "soroban_rpc_url": config.env.soroban_rpc_url,
                "soroban_network_passphrase": config.env.soroban_network_passphrase,
                "deploy": config.deploy,
                "monitoring": config.monitoring,
                "security": config.security,
                "findings": findings,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload)
                    .map_err(|e| ToolkitError::ExecutionError(e.to_string()))?
            );
            Ok(())
        }
    }
}

fn run_security(cmd: &SecurityCommand) -> Result<()> {
    use crate::key_hygiene;
    match cmd {
        SecurityCommand::Secrets { paths, json } => {
            let roots: Vec<PathBuf> = if paths.is_empty() {
                vec![normalize_workspace_root(&PathBuf::from("."))]
            } else {
                paths.iter().map(|p| resolve_path(&cwd_root(), p)).collect()
            };
            let report = key_hygiene::scan_paths(&roots);
            if *json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.render());
            }
            if !report.passed() {
                return Err(ToolkitError::ExecutionError(format!(
                    "{} finding(s) of committed secret material",
                    report.errors()
                )));
            }
            Ok(())
        }
        SecurityCommand::Audit {
            allowlist,
            report,
            today,
            json,
        } => {
            let root = normalize_workspace_root(&PathBuf::from("."));
            let allowlist_path = allowlist.as_ref().map_or_else(
                || root.join(audit_allowlist::ALLOWLIST_PATH),
                |p| resolve_path(&cwd_root(), p),
            );

            let entries = if allowlist_path.exists() {
                let text = std::fs::read_to_string(&allowlist_path).map_err(|e| {
                    ToolkitError::ExecutionError(format!(
                        "cannot read {}: {e}",
                        allowlist_path.display()
                    ))
                })?;
                audit_allowlist::parse_allowlist(&text).map_err(ToolkitError::ExecutionError)?
            } else {
                Vec::new()
            };

            let audit_json = match report {
                Some(path) => {
                    let path = resolve_path(&cwd_root(), path);
                    std::fs::read_to_string(&path).map_err(|e| {
                        ToolkitError::ExecutionError(format!("cannot read {}: {e}", path.display()))
                    })?
                }
                None => run_cargo_audit_json(&root)?,
            };
            let advisories = audit_allowlist::parse_audit_json(&audit_json)
                .map_err(ToolkitError::ExecutionError)?;

            let today = match today {
                Some(text) => audit_allowlist::Date::parse(text).ok_or_else(|| {
                    ToolkitError::ExecutionError(format!("--today {text} is not a YYYY-MM-DD date"))
                })?,
                None => audit_allowlist::Date::today(),
            };

            let checked = audit_allowlist::check(&entries, &advisories, today);
            if *json {
                println!("{}", checked.to_json());
            } else {
                print!("{}", checked.render());
            }
            if !checked.passed() {
                return Err(ToolkitError::ExecutionError(format!(
                    "{} audit allowlist error(s)",
                    checked.errors()
                )));
            }
            Ok(())
        }
        SecurityCommand::AccessControl { paths, json } => {
            let root = normalize_workspace_root(&PathBuf::from("."));
            let roots: Vec<PathBuf> = if paths.is_empty() {
                vec![root.join("contracts")]
            } else {
                paths.iter().map(|path| resolve_path(&cwd_root(), path)).collect()
            };
            let checked = crate::access_control_audit::scan_paths(&roots).map_err(|error| {
                ToolkitError::ExecutionError(format!(
                    "access-control audit could not read source: {error}"
                ))
            })?;
            if *json {
                println!("{}", checked.to_json());
            } else {
                print!("{}", checked.render());
            }
            if !checked.passed() {
                return Err(ToolkitError::ExecutionError(format!(
                    "{} contract entrypoint(s) need authorization review",
                    checked.findings.len()
                )));
            }
            Ok(())
        }
    }
}

/// Run `cargo audit --json` and return its stdout.
///
/// `cargo audit` exits non-zero when it finds something, which is the normal
/// case here: the output still carries the advisories the allowlist is checked
/// against, so a non-zero status is not treated as an error on its own.
fn run_cargo_audit_json(root: &PathBuf) -> Result<String> {
    let output = Command::new("cargo")
        .args(["audit", "--json"])
        .current_dir(root)
        .output()
        .map_err(|e| {
            ToolkitError::ExecutionError(format!(
                "cannot run `cargo audit` (install it with `cargo install cargo-audit`): {e}"
            ))
        })?;
    if output.stdout.is_empty() {
        return Err(ToolkitError::ExecutionError(format!(
            "`cargo audit` produced no JSON: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_onboarding(cmd: &OnboardingCommand) -> Result<()> {
    use crate::onboarding::Checklist;
    match cmd {
        OnboardingCommand::Progress {
            checklist,
            json,
            require_complete,
        } => {
            let path = match checklist {
                Some(path) => resolve_path(&cwd_root(), path),
                None => normalize_workspace_root(&PathBuf::from("."))
                    .join(crate::onboarding::CHECKLIST_PATH),
            };
            let markdown = std::fs::read_to_string(&path).map_err(|e| {
                ToolkitError::ExecutionError(format!("cannot read {}: {e}", path.display()))
            })?;
            let checklist = Checklist::parse(&markdown);

            if *json {
                println!("{}", checklist.to_json());
            } else {
                print!("{}", checklist.render());
            }

            if *require_complete && !checklist.complete() {
                return Err(ToolkitError::ExecutionError(format!(
                    "onboarding checklist is {}/{} complete",
                    checklist.done(),
                    checklist.total()
                )));
            }
            Ok(())
        }
    }
}

fn run_verify(cmd: &VerifyCommand) -> Result<()> {
    use crate::invariants;
    match cmd {
        VerifyCommand::Invariants {
            seed,
            iterations,
            json,
        } => {
            let seed = seed.unwrap_or(invariants::DEFAULT_SEED);
            let report = invariants::run_suite(seed, *iterations);
            if *json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.render());
            }
            if !report.passed() {
                return Err(ToolkitError::ExecutionError(format!(
                    "{} invariant(s) violated under seed {seed}",
                    report.failed()
                )));
            }
            Ok(())
        }
    }
}

fn run_tx(cmd: &TxCommand) -> Result<()> {
    use crate::soroban_rpc::{
        poll_transaction, HttpSorobanRpcClient, PollConfig, TerminalTransactionResult,
    };
    use std::time::Duration;

    match cmd {
        TxCommand::Poll {
            rpc_url,
            hash,
            timeout_secs,
            interval_ms,
            max_attempts,
            max_transient_errors,
        } => {
            let mut client = HttpSorobanRpcClient::new(rpc_url)?;
            let interval = Duration::from_millis(*interval_ms);
            let config = PollConfig {
                poll_interval: interval,
                max_interval: interval.max(Duration::from_secs(10)),
                timeout: Duration::from_secs(*timeout_secs),
                max_attempts: *max_attempts,
                max_transient_errors: *max_transient_errors,
            };
            let outcome = poll_transaction(&mut client, hash, &config)?;
            match outcome.result {
                TerminalTransactionResult::Success(receipt) => {
                    println!(
                        "SUCCESS hash={} ledger={:?} attempts={}",
                        receipt.tx_hash, receipt.ledger, outcome.attempts
                    );
                    Ok(())
                }
                TerminalTransactionResult::Failed(receipt) => {
                    Err(ToolkitError::SorobanRpc(crate::soroban_rpc::PollError::TransactionFailed {
                        tx_hash: receipt.tx_hash,
                        ledger: receipt.ledger,
                        result_xdr: receipt.result_xdr,
                    }))
                }
            }
        }
    }
}

/// Root for paths that are not tied to a workspace argument (`--input`,
/// `--dir`, `--out`): the process working directory.
fn cwd_root() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn normalize_workspace_root(workspace: &PathBuf) -> PathBuf {
    let start = if workspace.as_os_str().is_empty() || workspace == &PathBuf::from(".") {
        std::env::var("CARGO_MANIFEST_DIR").map_or_else(
            |_| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            PathBuf::from,
        )
    } else {
        workspace.clone()
    };

    let mut dir = start.as_path();
    loop {
        let manifest = dir.join("Cargo.toml");
        if manifest.exists() {
            if let Ok(s) = std::fs::read_to_string(&manifest) {
                if s.contains("contracts/amm-pool") {
                    return dir.to_path_buf();
                }
            }
        }
        match dir.parent() {
            Some(p) => dir = p,
            None => return start,
        }
    }
}

fn run_cargo(workspace: &PathBuf, args: &[&str]) -> Result<()> {
    let root = normalize_workspace_root(workspace);
    let st = Command::new("cargo")
        .args(args)
        .current_dir(&root)
        .status()
        .map_err(|e| ToolkitError::CompilationFailed(e.to_string()))?;
    if !st.success() {
        return Err(ToolkitError::CompilationFailed(format!(
            "cargo {} failed in {}",
            args.join(" "),
            root.display()
        )));
    }
    Ok(())
}
