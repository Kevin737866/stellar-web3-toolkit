# Resolution: Build Preflight, Toolchain Provenance, Artifact Manifests, and Deployed-WASM Verification

**Issues**

- [#318 - Check the WebAssembly target before starting compilation](https://github.com/Kevin737866/stellar-web3-toolkit/issues/318)
- [#319 - Report Rust and Soroban toolchain versions in build output](https://github.com/Kevin737866/stellar-web3-toolkit/issues/319)
- [#320 - Write a reproducible build manifest beside each WASM artifact](https://github.com/Kevin737866/stellar-web3-toolkit/issues/320)
- [#321 - Verify a deployed contract against a local WASM digest](https://github.com/Kevin737866/stellar-web3-toolkit/issues/321)

**Component:** `crates/stellar-toolkit`
**Assigned to:** `@simonfrvr`

These four issues describe one build-and-release chain rather than four unrelated
features:

```text
check target -> capture toolchain -> compile -> write per-artifact manifest
                                                     |
                                                     v
                                      verify local digest -> verify deployed code
```

This document defines the externally observable behavior, public interfaces,
invariants, error handling, compatibility rules, and test obligations for that
chain. It extends the existing `wasm_provenance`, `presigned_deploy`, and
`soroban_rpc` modules instead of introducing a second implementation of hashing,
manifest I/O, or RPC error handling.

## Current state

| Issue | Existing behavior | Gap |
| --- | --- | --- |
| #318 | `ToolkitCommand::Compile` invokes `cargo build --target wasm32v1-none` directly. `rust-toolchain.toml` declares the target. | The target is not probed first, so a missing target fails inside Cargo after build setup has begun. |
| #319 | `wasm_provenance::BuildInputs` records the `rust-toolchain.toml` channel, `SOURCE_DATE_EPOCH`, lockfile hash, toolchain-file hash, and git commit. | The actual `rustc`, `cargo`, and Soroban CLI versions and the selected WASM target are not reported or recorded. |
| #320 | `ProvenanceManifest` records hashes for every `*.wasm` in one directory and saves one aggregate file at `target/reproducible/wasm-provenance.json`. | A manifest is not written beside each artifact, so an artifact copied out of the build directory loses its provenance. |
| #321 | `deploy submit-presigned --wasm ... --expected-wasm-sha256 ...` checks the local file before submission via `WasmArtifactCheck`. | Nothing reads the deployed contract's executable from the network and compares it with the local artifact. |

The current `rust-toolchain.toml` pins Rust `1.98.1` and the
`wasm32v1-none` target. The reproducible-build script already sets
`SOURCE_DATE_EPOCH` and calls `monitoring provenance-record`, so improvements in
#319 and #320 flow into that script without changing its command line.

---

## Issue #318 - Check the WebAssembly target before starting compilation

### Behavior

`stellar-toolkit compile` performs a read-only preflight before it starts
Cargo:

1. Resolve the workspace root and read `rust-toolchain.toml`.
2. Extract the pinned `channel` and the declared `targets` (the required target
   for contract builds is `wasm32v1-none`).
3. Ask the installed toolchain whether that target is present.
4. Print one stable status line on success:
   `wasm target wasm32v1-none: installed (toolchain 1.98.1)`.
5. Invoke the existing Cargo command only after the target is confirmed.

Probing uses `rustup target list --installed --toolchain <channel>` when
`rustup` is available. If `rustup` is not available, the fallback is
`rustc --print target-libdir --target <target>` plus an existence check on the
returned directory. If neither probe can answer the question, the command fails
with an actionable error instead of assuming the target is installed.

The check is read-only. It does not create `target/`, install a target, modify
the toolchain, or run any part of the build.

### Interface

Add a small build-environment module, `crates/stellar-toolkit/src/build_env.rs`:

```rust
pub const DEFAULT_WASM_TARGET: &str = "wasm32v1-none";

pub struct TargetStatus {
    pub target: String,
    pub toolchain: Option<String>,
    pub installed: bool,
}

pub fn check_wasm_target(
    workspace_root: &Path,
    target: &str,
) -> Result<TargetStatus, BuildEnvironmentError>;
```

`check_wasm_target` is also called by the deployment and provenance commands
that need a compiled artifact, so the preflight has one implementation.

### Invariants and errors

- A missing target returns `BuildEnvironmentError::MissingWasmTarget` before a
  Cargo child process is spawned. The message names the target, the pinned
  toolchain, and the exact remedy:
  `rustup target add wasm32v1-none --toolchain 1.98.1`.
- Target matching is exact after trimming. `wasm32v1-none-extra` must not satisfy
  a check for `wasm32v1-none`.
- An empty or malformed `channel`, an unreadable `rust-toolchain.toml`, or a
  probe command that exits unsuccessfully produces a typed error with the file
  or command and stderr in the message.
- A probe that produces no parseable target list is an error, not an empty
  "installed" list and not a silent pass.
- If `rust-toolchain.toml` is absent, the active toolchain is probed and the
  status reports `toolchain: None`. This preserves use of the command in
  checkouts that do not pin a toolchain while still refusing to guess whether
  the target exists.
- The error exits non-zero through the existing `main` error path.

### Compatibility

The Cargo invocation and its arguments do not change. Environments that already
have the target see one additional informational line. Environments that relied
on implicit `rustup` auto-installation now get a deterministic, actionable error
first; that is the intended behavior of the check.

### Tests

- Unit tests for parsing installed-target output: exact match, surrounding
  whitespace, empty output, and a prefix-only false positive.
- Unit tests for `rust-toolchain.toml`: quoted channel, missing channel,
  malformed TOML, and absent file.
- A fake `rustup` executable in a temporary `PATH` exercises installed and
  missing branches.
- An integration test runs `compile` with a fake toolchain reporting no target
  and asserts non-zero exit, the remedy text, and that no `.wasm` file or
  `target/` directory was created.
- An integration test with the target reported present asserts that the Cargo
  command is reached.

---

## Issue #319 - Report Rust and Soroban toolchain versions in build output

### Behavior

Before compiling, the toolkit captures and prints a deterministic environment
block:

```text
build environment
  rustc:   1.98.1 (abcdef123 2026-01-01)
  cargo:   1.98.1
  soroban: 21.5.0
  target:  wasm32v1-none
  profile: release
```

`rustc` is queried with `--version --verbose` so the commit hash and host triple
are available. `cargo` is queried with `--version`. The Soroban CLI is queried
with `--version` using `SOROBAN_BIN` when set and `soroban` otherwise.

The same values are stored in the provenance manifest. A later
`provenance-verify` can therefore distinguish "the artifact changed because the
compiler changed" from unexplained drift.

### Interface

Extend `build_env.rs`:

```rust
pub struct ToolVersion {
    pub name: String,
    pub version: String,
    pub commit_hash: Option<String>,
    pub host: Option<String>,
}

pub struct BuildEnvironment {
    pub rustc: ToolVersion,
    pub cargo: ToolVersion,
    pub soroban: Option<ToolVersion>,
    pub wasm_target: String,
    pub profile: String,
}

impl BuildEnvironment {
    pub fn probe(workspace_root: &Path) -> Result<Self, BuildEnvironmentError>;
    pub fn summary_lines(&self) -> Vec<String>;
}
```

Extend `wasm_provenance::BuildInputs` with serde-defaulted fields:

```rust
pub rustc_version: Option<String>,
pub cargo_version: Option<String>,
pub soroban_version: Option<String>,
pub wasm_target: Option<String>,
```

`BuildInputs::differences` reports these as `rustc`, `cargo`, `soroban`, and
`wasm_target` when both sides have a value and the values differ.

### Invariants and errors

- `rustc` and `cargo` are required for a build. Failure to execute them or parse
  their version output returns `BuildEnvironmentError::ToolUnavailable` or
  `BuildEnvironmentError::InvalidVersionOutput`.
- The Soroban CLI is not required to compile contracts. If it is absent, the
  summary prints `soroban: unavailable (<reason>)` and the manifest stores
  `None`; the build continues. This is an explicitly reported absence, not a
  substituted version.
- Version strings are trimmed, never truncated, and never inferred from the
  toolchain channel. A pinned channel of `1.98.1` does not prove that the
  `rustc` on `PATH` is `1.98.1`.
- The summary contains no environment variables, paths, tokens, or locale-
  dependent timestamps. Field order is fixed.
- Manifest round-trips preserve the values exactly. Old manifests without the
  fields deserialize with `None` and are not treated as drift.
- A version difference is reported as input drift; it does not by itself fail
  verification unless the caller disallows explained drift, matching the
  existing `--allow-explained` behavior.

### Compatibility

All new manifest fields are optional and serde-defaulted. `PROVENANCE_SCHEMA_VERSION`
is bumped from `1` to `2`; readers continue to accept schema `1`, and the
existing rule that a newer schema is refused stays in place. The aggregate
manifest keeps its current field names and meanings.

### Tests

- Parser tests for verbose `rustc` output, plain `cargo` output, and Soroban
  output, including extra lines and invalid UTF-8 handling.
- A fake-tool `PATH` test covers rustc present, cargo missing, and Soroban
  missing.
- A manifest round-trip test covers schema-1 JSON without the new fields.
- A drift test changes only `rustc_version` and asserts that `differences`
  contains `rustc` exactly once.
- A CLI snapshot test asserts stable summary ordering and labels.

---

## Issue #320 - Write a reproducible build manifest beside each WASM artifact

### Behavior

`monitoring provenance-record` continues to write the aggregate manifest, and
also writes one sidecar beside every recorded artifact:

```text
target/wasm32v1-none/release/
  amm_pool.wasm
  amm_pool.wasm.provenance.json
  amm_router.wasm
  amm_router.wasm.provenance.json
```

The sidecar name is the complete artifact file name plus
`.provenance.json`. A sidecar is written only for a `*.wasm` file that was
successfully hashed. Non-WASM files are ignored.

The sidecar is deterministic for identical inputs. It contains no wall-clock
timestamp, absolute path, username, hostname, PID, or random value. When
`SOURCE_DATE_EPOCH` is set, its value is recorded as build metadata; it is not
converted into a locale-formatted date.

### Interface

Extend `wasm_provenance`:

```rust
pub const SIDECAR_SUFFIX: &str = ".provenance.json";

pub struct ArtifactManifest {
    pub schema_version: u32,
    pub artifact: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub target: String,
    pub profile: String,
    pub inputs: BuildInputs,
    pub inputs_sha256: String,
}

pub struct ProvenanceBundle {
    pub aggregate: ProvenanceManifest,
    pub sidecars: BTreeMap<String, ArtifactManifest>,
}

impl ProvenanceBundle {
    pub fn record(workspace_root: &Path, wasm_dir: &Path) -> io::Result<Self>;
    pub fn save_atomic(&self, wasm_dir: &Path, aggregate_path: &Path)
        -> Result<(), ManifestError>;
    pub fn verify(&self, workspace_root: &Path, wasm_dir: &Path)
        -> io::Result<ProvenanceReport>;
}
```

`inputs_sha256` is SHA-256 over a canonical representation of the build inputs:
a lexicographically ordered map of field name to value. It deliberately does
not include the aggregate manifest's `generated_at` field.

Add a `SidecarVerdict` to `ProvenanceReport`:

```rust
pub enum SidecarStatus {
    Match,
    HashMismatch,
    Missing,
    Orphaned,
}

pub struct SidecarVerdict {
    pub artifact: String,
    pub status: SidecarStatus,
    pub expected_sha256: Option<String>,
    pub observed_sha256: Option<String>,
}
```

### Atomic write and rollback

`save_atomic` uses a two-phase write:

1. Serialize every sidecar and the aggregate in memory before touching disk.
2. Create temporary files in the same directory as their destinations with
   `create_new`, write, and `sync_all`.
3. Rename any existing destination to a unique backup name.
4. Rename each temporary file into place.
5. Remove backups only after every rename succeeds.
6. On any error, restore backups, remove temporary files, and return the
   original error.

A failed write must leave every pre-existing manifest and sidecar with its
original bytes. Leftover temporary or backup files from an interrupted process
are ignored by discovery and removed by the next successful write. The
implementation refuses artifact names containing path separators or `..`, so a
sidecar can never escape the artifact directory.

### Verification behavior

`monitoring provenance-verify` checks both layers:

- The aggregate manifest is verified as it is today.
- Every recorded artifact has a sidecar whose `sha256` and `size_bytes` match
  the artifact and whose `inputs_sha256` matches the current inputs.
- A sidecar without an artifact is `Orphaned`.
- An artifact without a sidecar is `Missing` when the aggregate schema is `2`
  or newer. Schema-1 manifests remain valid without sidecars for compatibility.
- A sidecar whose artifact hash differs from the aggregate is reported as
  `HashMismatch` with both digests.

The command exits non-zero for any `HashMismatch` or `Orphaned` verdict, and for
`Missing` unless `--allow-missing-sidecars` is passed.

### CLI compatibility

`provenance-record` writes sidecars by default. `--no-sidecars` restores the
previous aggregate-only behavior. `provenance-verify` gains
`--allow-missing-sidecars`; no existing flag changes meaning. Sidecars are
ordinary files beside build output and do not affect Cargo.

### Tests

- Recording two WASM files writes exactly two sidecars plus the aggregate.
- Recording the same directory twice with the same `SOURCE_DATE_EPOCH` produces
  byte-identical sidecars.
- Changing one artifact changes only that artifact's sidecar digest.
- Tampering with a sidecar is reported as `HashMismatch`.
- Deleting a WASM file leaves an `Orphaned` sidecar verdict.
- Deleting a sidecar from a schema-2 manifest is `Missing`, and
  `--allow-missing-sidecars` changes only the exit status.
- A write failure injected after the first rename restores all previous files
  and leaves no temporary files.
- Names containing `/`, `\`, or `..` are rejected before any write.

---

## Issue #321 - Verify a deployed contract against a local WASM digest

### Behavior

Add a read-only deployment command:

```bash
stellar-toolkit deploy verify-wasm \
  --rpc-url https://soroban-testnet.stellar.org \
  --contract-id C... \
  --wasm target/wasm32v1-none/release/amm_pool.wasm \
  [--expected-sha256 <64-hex>] \
  [--json] \
  [--timeout-secs 30]
```

The command:

1. Validates the RPC URL with the existing URL rules.
2. Validates the contract ID as a Stellar contract strkey.
3. Reads the local WASM file, rejects an empty file, checks the WASM magic and
   version, computes its SHA-256, and optionally checks `--expected-sha256`.
4. If `<wasm>.provenance.json` exists, verifies the local artifact against it
   before any network call.
5. Fetches the contract instance ledger entry from Soroban RPC.
6. Extracts the instance's executable. A WASM executable contains a 32-byte
   code hash. A non-WASM executable (for example a Stellar Asset Contract) is
   reported explicitly and is not treated as a mismatch.
7. Fetches the `ContractCode` ledger entry for that hash.
8. Recomputes SHA-256 over the returned code bytes and checks all three values:
   the local digest, the instance's executable hash, and the digest of the
   returned code. All three must agree.

No transaction is signed or submitted. The command has no write side effects on
the network or on disk unless `--json` output is redirected by the caller.

### Interface

Add `crates/stellar-toolkit/src/deployed_wasm.rs`:

```rust
pub struct DeployedWasmRequest {
    pub rpc_url: String,
    pub contract_id: String,
    pub wasm_path: PathBuf,
    pub expected_sha256: Option<String>,
    pub timeout_secs: u64,
}

pub struct DeployedWasmReport {
    pub contract_id: String,
    pub local_sha256: String,
    pub executable_wasm_hash: String,
    pub deployed_wasm_sha256: String,
    pub last_modified_ledger: Option<u32>,
    pub status: DeployedWasmStatus,
}

pub enum DeployedWasmStatus {
    Match,
    Mismatch,
}

pub trait LedgerEntryTransport {
    fn get_ledger_entries(
        &self,
        keys: &[LedgerKey],
    ) -> Result<GetLedgerEntriesResponse, DeployedWasmError>;
}

pub fn verify_deployed_wasm(
    request: &DeployedWasmRequest,
    transport: &impl LedgerEntryTransport,
) -> Result<DeployedWasmReport, DeployedWasmError>;
```

The production transport uses `ureq` with the configured timeout. It sends the
documented Soroban RPC `getLedgerEntries` JSON-RPC request with base64-encoded
ledger keys and parses only documented response fields; unknown fields are
ignored for forward compatibility. `stellar-xdr` (already a workspace
dependency) builds and parses the ledger keys and entries.

The human-readable result is:

```text
contract: C...
local:    sha256 0123...
on-chain: sha256 0123...
wasm:     match (ledger 123456)
```

`--json` emits `DeployedWasmReport` as pretty JSON. A mismatch exits non-zero.

### Invariants and errors

- The local file is fully validated before the first network request.
- Digests are lowercase hexadecimal and compared case-insensitively after
  normalization. A short, non-hex, or whitespace-padded expected digest is
  rejected.
- The code bytes returned by RPC must hash to both the requested code key and
  the instance executable hash. A response where those disagree is a protocol
  error, not a `Match`.
- The code entry is limited to a documented maximum size before decoding; an
  oversized response is rejected explicitly.
- Transient transport errors, HTTP `429`, and HTTP `5xx` are retried with
  bounded exponential backoff within the timeout. HTTP `4xx`, JSON-RPC error
  objects, malformed base64/XDR, and missing entries are not retried.
- The command never writes a receipt or mutates a manifest. A failed check
  leaves local files untouched.

Typed errors include:

```rust
pub enum DeployedWasmError {
    InvalidRpcUrl(String),
    InvalidContractId(String),
    InvalidExpectedHash(String),
    InvalidWasmArtifact { path: String, reason: String },
    RpcUnavailable { url: String, reason: String },
    ContractNotFound { contract_id: String },
    MissingWasmCode { contract_id: String, hash: String },
    NonWasmExecutable { contract_id: String, kind: String },
    MalformedLedgerEntry(String),
    OnChainDigestMismatch { local: String, deployed: String },
    CodeHashMismatch { executable: String, computed: String },
    Timeout { attempts: u32, elapsed_ms: u128 },
}
```

### Compatibility

This is a new subcommand. `deploy submit-presigned` keeps its current behavior
and can keep using `WasmArtifactCheck` for the local pre-submission check. The
new command reuses the same local digest validation so there is one definition
of a valid expected hash.

### Tests

- Fixture-based unit tests for a matching contract code entry.
- A mismatch where the local file differs from the deployed code.
- A missing contract instance.
- A non-WASM executable.
- An instance that points at a code hash with no corresponding code entry.
- Malformed base64, malformed XDR, and a code entry whose bytes do not match its
  key hash.
- Invalid contract IDs, invalid expected digests, empty files, and files that do
  not start with the WASM magic.
- A transport that returns `429`, then `503`, then success, asserting bounded
  retries and one final report.
- A timeout test with a fixed attempt limit.
- A CLI test asserts human output and JSON output for match and mismatch, and
  non-zero exit for mismatch.
- A live-network test is ignored by default and runs only when
  `STELLAR_TESTNET_RPC_URL` and `STELLAR_TEST_CONTRACT_ID` are set.

---

## Cross-issue integration

The intended end-to-end flow is:

```bash
# 1. Preflight (#318) and version report (#319)
stellar-toolkit compile --workspace .

# 2. Aggregate + per-artifact manifests (#320)
stellar-toolkit monitoring provenance-record \
  --workspace . \
  --wasm-dir target/wasm32v1-none/release \
  --manifest target/reproducible/wasm-provenance.json

# 3. Verify local artifacts and their sidecars (#320)
stellar-toolkit monitoring provenance-verify \
  --workspace . \
  --wasm-dir target/wasm32v1-none/release \
  --manifest target/reproducible/wasm-provenance.json

# 4. Verify the deployed contract against the same artifact (#321)
stellar-toolkit deploy verify-wasm \
  --rpc-url "$SOROBAN_RPC_URL" \
  --contract-id "$CONTRACT_ID" \
  --wasm target/wasm32v1-none/release/amm_pool.wasm \
  --json
```

Every step fails closed. A missing target stops before compilation, a missing
tool stops before a misleading version line is printed, a manifest write either
commits completely or preserves the previous files, and a deployed-code check
either proves the three digests agree or reports exactly which one differs.

## Acceptance criteria traceability

| Issue | Acceptance area | Resolution |
| --- | --- | --- |
| #318 | Implement the behavior | Preflight target probe before Cargo; see "Issue #318". |
| #318 | Enforce invariants | Read-only check, exact target matching, no build on failure. |
| #318 | Actionable errors | `MissingWasmTarget` includes target, toolchain, and install command. |
| #318 | Focused tests | Parser, fake-toolchain, and CLI integration tests. |
| #318 | Document interface | `TargetStatus` and `check_wasm_target` contract above. |
| #319 | Implement the behavior | Capture and print `rustc`, `cargo`, `soroban`, target, and profile. |
| #319 | Enforce invariants | Real versions are recorded, never inferred; optional CLI is explicit. |
| #319 | Actionable errors | Typed tool-unavailable and invalid-output errors. |
| #319 | Focused tests | Version parsers, missing tools, schema-1 round trip, drift detection. |
| #319 | Document interface | `BuildEnvironment`, `ToolVersion`, and new `BuildInputs` fields. |
| #320 | Implement the behavior | One deterministic sidecar per WASM artifact beside it. |
| #320 | Enforce invariants | No wall clock, canonical inputs digest, atomic write with rollback. |
| #320 | Actionable errors | Typed manifest I/O, malformed, unsupported-schema, and write errors. |
| #320 | Focused tests | Determinism, tamper, orphan, missing, rollback, and path traversal. |
| #320 | Document interface | `ArtifactManifest`, `ProvenanceBundle`, and `SidecarStatus`. |
| #321 | Implement the behavior | Fetch instance and code entries, compare all three digests. |
| #321 | Enforce invariants | Local validation first, bounded retries, read-only command. |
| #321 | Actionable errors | `DeployedWasmError` distinguishes every failure stage. |
| #321 | Focused tests | Ledger fixtures, malformed responses, retries, timeout, CLI output. |
| #321 | Document interface | `DeployedWasmRequest`, report, transport trait, and JSON shape. |

## Validation commands

Once the implementation lands, the affected checks are:

```bash
cargo fmt --all -- --check
cargo test -p stellar-toolkit build_env
cargo test -p stellar-toolkit wasm_provenance
cargo test -p stellar-toolkit --test build_preflight_workflow
cargo test -p stellar-toolkit --test provenance_sidecars_workflow
cargo test -p stellar-toolkit --test deployed_wasm_verification_workflow
```

The existing reproducible-build script already exercises the aggregate
manifest. After #320 it also produces sidecars, so a double build can compare
them byte for byte in addition to comparing the WASM hashes.
