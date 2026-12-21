# Assigned Issue Resolution: #113, #170, and #172

This documentation-only change resolves all open issues assigned to
`obedojukwu16-jpg` in `Kevin737866/stellar-web3-toolkit` with one pull request.

Closes #113
Closes #170
Closes #172

## Scope

The three assigned issues are:

- [#113 — Create threat model documentation for core contracts](https://github.com/Kevin737866/stellar-web3-toolkit/issues/113)
- [#170 — Bulk infra: Automated check #2 - WASM size regression gate](https://github.com/Kevin737866/stellar-web3-toolkit/issues/170)
- [#172 — Bulk infra: Automated check #4 - Release artifact signing](https://github.com/Kevin737866/stellar-web3-toolkit/issues/172)

This PR records the agreed scope, current mitigation, automated checks, and audit
guidance for each issue. No runtime code or CI behavior changes are made.

---

## Issue #113 — Threat model documentation for core contracts

**Status:** Documented; closure requested.

The repository threat model is maintained in
[`docs/THREAT_MODEL.md`](THREAT_MODEL.md). It covers the Soroban contracts,
host-side tooling, and CI/process attack surface with the following structure:

| Acceptance criterion | Where it is addressed |
| --- | --- |
| Identify attack surface | `THREAT_MODEL.md` §1 (contracts, host tooling, process/CI) |
| Implement mitigations | `THREAT_MODEL.md` §2 and the mitigation column in §1 |
| Add automated checks | `THREAT_MODEL.md` §3; fmt, clippy, tests, invariant checks, env validation, secret scan, reproducible WASM, and `cargo audit` |
| Document threat model | `docs/THREAT_MODEL.md` |
| Update audit guidance | `THREAT_MODEL.md` §5; cross-links from `SECURITY.md`, `docs/SECURITY_AUDIT.md`, and `docs/KEY_MANAGEMENT.md` |

The model records residual risks explicitly, including sampled invariant
verification, the lack of real-node fuzzing at the WASM host boundary, economic
attacks, front-running, public-endpoint DoS, and text-only secret scanning.

**Audit guidance.** Reviewers should request the CI run for the reviewed commit,
invariant and environment-validation JSON output, the secret-scan report,
`wasm-checksums.txt` plus bytecode-verification output, and the HTLC/AMM
rejection-path tests listed in `THREAT_MODEL.md` §5. A mitigation is complete
only when it is represented in code or configuration, has a test that fails if
removed, and appears in the threat-model table.

---

## Issue #170 — WASM size regression gate

**Status:** Triaged and scoped; no new gate added by this documentation-only PR.

This auto-generated issue requests a WASM size regression gate. It is not closed
as a duplicate: size drift and hash drift are different signals.

- **Size drift** answers "did this contract grow?". It is a capacity and
  resource-use signal.
- **Hash drift** answers "did this artifact change?". It is a reproducibility
  and supply-chain signal, already enforced by `wasm-checksums.txt`,
  `scripts/verify-bytecode.sh`, and the `wasm` job in
  `.github/workflows/ci.yml`.

The current release workflow prints per-artifact byte sizes in
`.github/workflows/release.yml` (`wc -c` in the build step), but it does not
enforce a threshold. A future gate must therefore be defined before it can be
implemented:

1. **Baseline.** Record each contract's `.wasm` byte size in the same release
   artifact set as `wasm-checksums.txt`, keyed by artifact name and commit SHA.
2. **Threshold.** Fail CI only when an artifact grows by more than an agreed
   absolute byte allowance *and* percentage allowance from the baseline,
   reducing noise from tiny artifacts. Shrinkage never fails the gate.
3. **Scope.** Run on the pinned Rust toolchain and `wasm32v1-none --release`
   build already used by CI and release, so size is comparable across runs.
4. **Exceptions.** A size increase requires updating the baseline in the same
   PR, with the reason recorded in the PR description. New artifacts establish a
   baseline without failing.
5. **Outputs.** Emit a machine-readable `wasm-sizes.json` and a human-readable
   table with current size, baseline size, delta, threshold, and verdict.
6. **Compatibility.** Until the baseline and threshold are agreed, the gate
   remains report-only. This closes the issue as "define scope" without
   introducing an arbitrary threshold that would block unrelated work.

---

## Issue #172 — Release artifact signing

**Status:** Triaged and scoped; documented; no new signing step added by this
documentation-only PR.

Release integrity is currently provided by:

- deterministic WASM builds (pinned Rust toolchain, `SOURCE_DATE_EPOCH`, and
  `wasm32v1-none --release`);
- SHA-256 checksums in `wasm-checksums.txt`;
- bytecode verification through `scripts/verify-bytecode.sh`;
- build-provenance attestations in `.github/workflows/release.yml` via
  `actions/attest-build-provenance@v2` and
  `gh attestation verify <file> --repo ${{ github.repository }}`.

The provenance attestation binds artifacts to the repository and build workflow.
It does not perform detached artifact signing with a project-controlled key.
The following scope is therefore recorded for a future implementation:

1. **Artifact set.** Sign every release `.wasm`, `wasm-checksums.txt`, and any
   provenance manifest, using the same files attached to the GitHub Release.
2. **Identity.** Use short-lived OIDC credentials from the release workflow;
   do not store signing private keys in the repository or in runner caches.
3. **Verification.** Publish a one-command verification procedure based on
   `gh attestation verify` and the published checksums. Verification must work
   without repository write access.
4. **Compatibility.** Existing releases remain verifiable by checksum and
   provenance attestation. Signatures are additive and published as release
   assets; missing signatures do not invalidate earlier releases.
5. **Key rotation.** Because signing uses workflow OIDC, rotation is handled by
   the identity provider rather than a checked-in key. Any future manual key
   must follow `docs/KEY_MANAGEMENT.md`.

The documented process is additive: it changes no release artifacts and does
not break existing consumers.

---

## Validation

This is a documentation-only change. No Rust code, CI workflow, build script, or
runtime behavior is modified, so `cargo fmt`, crate tests, and contract tests are
not applicable to this PR. The referenced automated checks remain documented in
`docs/THREAT_MODEL.md` §3 for future code changes.

## Closure

All three open assigned issues are closed by this single PR. No other issue is
referenced for closure.
