# Stellar Web3 Toolkit

A comprehensive deployment pipeline and development toolkit for Soroban smart contracts on the Stellar blockchain. Built with Rust to provide seamless WASM compilation, testing, and deployment capabilities.

## Features

- **CLI Tool**: Complete command-line interface for contract management
- **WASM Compilation**: Automated Rust-to-WASM compilation pipeline
- **Local Testing**: Soroban sandbox environment for contract testing
- **Stellar Integration**: Seamless deployment to Stellar Testnet/Mainnet
- **Transaction Signing**: Secure transaction signing and verification
- **State Verification**: Post-deployment contract state validation
- **Error Handling**: Comprehensive error management and recovery
- **Environment Config**: Support for dev/test/production environments

## Quick Start

### Installation

```bash
cargo install --path .
```

### Basic Usage

```bash
# Compile a contract
stellar-toolkit compile ./contracts/my_contract

# Run tests
stellar-toolkit test ./contracts/my_contract

# Deploy to testnet
stellar-toolkit deploy ./contracts/my_contract --network testnet

# Verify deployment
stellar-toolkit verify <contract_id>

# Wallet commands (end-user onboarding)
stellar-toolkit wallet generate                 # new keypair; secrets stay hidden
stellar-toolkit wallet generate --show-secret   # ...after explicitly confirming nobody is watching
stellar-toolkit wallet recover "<phrase>"       # restore a keypair from a phrase
stellar-toolkit wallet recover "<phrase>" --show-secret
stellar-toolkit wallet fund <G...>              # fund an account on testnet (Friendbot)
stellar-toolkit wallet sign <S...> <tx_hex>     # sign a message/transaction envelope
```

```bash
# Wrapped command overview (respects $COLUMNS)
stellar-toolkit help

# Generate shell completions for top-level commands (bash, zsh, fish, powershell)
stellar-toolkit completions bash
stellar-toolkit completions zsh --out ~/.zsh/completions/_stellar-toolkit

# Scaffold a contract project, then lint it (CI friendly)
stellar-toolkit scaffold new amm-pool --out target/scaffold/amm-pool
stellar-toolkit scaffold lint --dir contracts/amm-pool

# Estimate Soroban fees and plan fee bumps
stellar-toolkit gas estimate --instructions 250000 --bump-percent 100

# Inspect contract state page by page, or export the whole result as JSON
stellar-toolkit inspect state --contract <C...> --page-size 20
stellar-toolkit inspect state --contract <C...> --output target/state.json
stellar-toolkit inspect state --input target/state.json --json

# Validate the dev/test/prod deploy configs against their contract
stellar-toolkit env validate
stellar-toolkit env list

# Fail the build when a secret key, recovery phrase or .env was committed
stellar-toolkit security secrets

# Flag contract entrypoints that need authorization review
stellar-toolkit security access-control --path contracts

# Sample randomised inputs looking for a counterexample to an invariant
stellar-toolkit verify invariants --iterations 512
```

See the [CLI tooling runbook](docs/INFRA_RUNBOOK.md#5-cli-tooling-issues-240-242-243-244) for the full flag reference.

## Project Structure

```
stellar-web3-toolkit/
├── src/
│   ├── main.rs              # CLI entry point
│   ├── cli.rs               # Command definitions
│   ├── compiler.rs          # WASM compilation logic
│   ├── deployer.rs          # Deployment management
│   ├── tester.rs            # Testing framework
│   ├── config.rs            # Configuration management
│   ├── error.rs             # Error handling
│   └── utils.rs             # Utility functions
├── contracts/               # Example contracts
├── tests/                   # Test suites
└── examples/               # Usage examples
```

## Configuration

Create a `.env` file in your project root:

```env
STELLAR_NETWORK=testnet
STELLAR_SECRET_KEY=your_secret_key
HORIZON_URL=https://horizon-testnet.stellar.org
SOROBAN_RPC_URL=https://soroban-testnet.stellar.org
```

## Development

### Building

```bash
cargo build --release
```

### Testing

```bash
cargo test
```

### Running Examples

```bash
cargo run --example basic_deployment
```

## Wallet (End-User Onboarding)

The `wallet` command gives end users a self-contained way to interact with
toolkit contracts:

- **Recovery phrase backup** – `wallet generate` mints a cryptographically random
  24-word BIP-39 recovery phrase and derives the Stellar secret key (`S…`) and
  account id (`G…`). By default it prints only the account id: the phrase and the
  secret key are replaced by `<hidden>` until you re-run with `--show-secret`,
  which is the explicit confirmation to display them. When revealed, write the
  phrase down and keep it somewhere safe.
- **Recovery** – `wallet recover "<phrase>"` re-derives the same keypair from an
  existing phrase, and follows the same hidden-by-default rule. The phrase
  checksum is validated first, so a mistyped phrase is rejected before any key
  is derived.
- **Key derivation** – keys are derived with BIP-39 plus SLIP-0010 hardened
  Ed25519 derivation at `m/44'/148'/0'`, the standard Stellar path.
- **Gas funding** – `wallet fund <G…>` tops up a testnet account through the
  Friendbot faucet.
- **Transaction building/signing** – `wallet sign <S…> <hex>` signs a message or
  Soroban transaction envelope with the account's Ed25519 key and prints the
  signature.

## Roadmap

See [GitHub Issues](https://github.com/Kevin737866/stellar-web3-toolkit/issues) for detailed development roadmap including:

- [ ] Soroban smart contract deployment pipeline
- [ ] HTLC atomic swap implementation
- [ ] W3C DID method for Stellar
- [ ] Payment channel network
- [ ] AMM liquidity pool implementation

## Documentation & Resources

- [Security Policy](SECURITY.md) - Vulnerability reporting and security SLA
- [Quadratic-Conviction Governance](docs/GOVERNANCE_VOTING.md) - Token-backed proposals, quorum, threshold and timelock execution
- [Access-Control Audit](docs/ACCESS_CONTROL_AUDIT.md) - Static entrypoint review tool and audit workflow
- [Reentrancy Guard](docs/REENTRANCY_GUARD.md) - Shared Soroban guard usage and limitations
- [Contributor Onboarding Guide](docs/CONTRIBUTING_ONBOARDING.md) - Setup guide, workflow, and testing
- [Protocol Terms Glossary](docs/GLOSSARY.md) - Reference for Stellar & Soroban terminology
- [Mobile Wallet Dapp Example](examples/mobile-wallet-dapp/README.md) - Phone-sized dapp: wallet connect, contract calls, SEP-7 handoff and phrase recovery (Issue #128)
- [Architecture Decision Records (ADRs)](docs/adr/README.md) - Architectural design rationale
- [Marketplace Listings & Royalty Splitting](docs/MARKETPLACE_ROYALTY.md) - SEP-41 marketplace contract and royalty splitter (Issues #146, #147)
- [Collection Access Control](docs/COLLECTION_ACCESS_CONTROL.md) - Per-collection roles and permission bitmasks (Issue #148)
- [Blind-Mint NFT Drop](docs/NFT_DROP.md) - Phased NFT drop with blind minting and reveal (Issue #149)
- [Infrastructure Runbook](docs/INFRA_RUNBOOK.md) - CI, Docker reproducible builds, release & monitoring (Issues #117, #119, #120, #121)
- [CLI tooling](docs/INFRA_RUNBOOK.md#5-cli-tooling-issues-240-242-243-244) - Wrapped help, project scaffolder + template lint, gas/fee simulation, paginated state inspection (Issues #240, #242, #243, #244)
- [Reproducible Builds](docs/REPRODUCIBLE_BUILDS.md) - Deterministic WASM & Docker verification
- [WASM Hash Provenance](docs/WASM_HASH_PROVENANCE.md) - Build inputs recorded next to artifact hashes, so a changed hash is explained rather than merely reported (Issue #182)
- [Key Management & Cold Storage](docs/KEY_MANAGEMENT.md) - Key tiers, cold-storage signing, rotation runbook (Issue #115)
- [Threat Model](docs/THREAT_MODEL.md) - Attack surface, mitigations and the automated check for each (Issue #116)
- [Bridge Pause Timelock](docs/BRIDGE_PAUSE_TIMELOCK.md) - Guardian-announced pauses, timelocked resume and the incident runbook (Issue #239)
- [Informal Verification](docs/INFORMAL_VERIFICATION.md) - Property harness, invariant catalogue, how to add one (Issue #116)
- [Environment Configs](config/README.md) - dev/test/prod config contract and validation rules (Issue #118)
- [Anomaly Alerting](docs/ANOMALY_ALERTING.md) - Baseline-relative alerts for drains, bursts and replays, with the triage runbook (Issue #124)
- [Monitoring Dashboard](docs/MONITORING_DASHBOARD.md) - Testnet health, Prometheus/Grafana & alerts
- [Signal Snapshot Sync](docs/SIGNAL_SNAPSHOT_SYNC.md) - Deterministic mirror of an off-chain governance signal feed (Issue #206)
- [Cross-Chain Replay Protection](docs/CROSS_CHAIN_REPLAY.md) - Chain-bound intent digests, per-domain nonce windows and the replay runbook (Issue #238)
- [Idempotent Swap Initiation](docs/SWAP_IDEMPOTENCY.md) - Caller-chosen keys that make a retried initiation replay instead of duplicating a swap (Issue #212)
- [Swap Failure Reasons](docs/SWAP_FAILURE_REASONS.md) - The terminal reason every failed swap carries, and how it is recorded (Issue #391)
- [Idempotent Cooperative Close](docs/COOPERATIVE_CLOSE_IDEMPOTENCY.md) - Safe-to-retry channel settlement, off-chain and on-chain (Issue #351)
- [Stale Signed Channel States](docs/SIGNED_STATE_SETTLEMENT.md) - Refusing a settlement the channel has already superseded, off-chain and on-chain (Issue #352)
- [Durable Swap State Transitions](docs/SWAP_STATE_JOURNAL.md) - Journal every transition before it is applied or submitted, and recover unresolved chain actions after a restart (Issue #390)
- [Swap Timeout Boundary](docs/SWAP_TIMEOUT_BOUNDARY.md) - The off-by-one timeout ledger that separates the preimage path from the refund path, and the refund-before-timeout error (Issue #396)
- [Breach Evidence Validation](docs/BREACH_EVIDENCE_VALIDATION.md) - The invariants a breach must satisfy before the watchtower submits a justice transaction (Issue #371)
- [Watchtower Storage Health Checks](docs/WATCHTOWER_STORAGE_HEALTH.md) - Probe storage backends, alert on failure, and recover pending justice actions safely (Issue #375)
- [Watchtower Operator Key and Data Recovery](docs/WATCHTOWER_OPERATOR_RECOVERY.md) - Signed recovery bundles, key rotation and the operator restore runbook (Issue #377)
- [Horizon Record Pagination](docs/HORIZON_PAGINATION.md) - Cursor walking for Horizon collections, with loop and page-limit bounds (Issue #191)
- [Route Policy Failure Reporting](docs/ROUTE_POLICY_FAILURE_REPORTING.md) - Explain which candidate route failed a policy check and why (Issue #365)
- [Cargo Audit Allowlist](docs/CARGO_AUDIT_ALLOWLIST.md) - Triaged advisories with reasons and expiries, checked in CI (Issue #185)
- [DID Core Conformance Fixtures](docs/DID_CORE_CONFORMANCE_FIXTURES.md) - Deterministic DID document and resolver serialization fixtures (Issue #347)
- [Keeper Execution Budgets](docs/KEEPER_EXECUTION_BUDGETS.md) - Per-strategy operation, instruction, and ledger budgets for keeper runs (Issue #486)
- [Soroban Documentation](https://soroban.stellar.org/)
- [Stellar Developers](https://developers.stellar.org/)
- [Rust Documentation](https://doc.rust-lang.org/)

## Contributing

Please review our [Contributor Onboarding Guide](docs/CONTRIBUTING_ONBOARDING.md) and [Security Policy](SECURITY.md) before contributing.

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests (`cargo test --workspace`)
5. Submit a pull request

## License

MIT License - see [LICENSE](LICENSE) file for details.

## Support

For questions and support, please open an issue on GitHub or report security vulnerabilities according to our [Security Policy](SECURITY.md).
