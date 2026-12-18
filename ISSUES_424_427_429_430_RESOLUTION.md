# Resolution: Issues #424, #427, #429, and #430

This document records the resolution plan for all open issues assigned to Tenny150 in `Kevin737866/stellar-web3-toolkit`.

Closes #424
Closes #427
Closes #429
Closes #430

## Issue #430: Validate guardian quorum before accepting bridge pause actions

**Component:** `contracts/bridge-pause-guard`, `crates/stellar-toolkit`

**Behavior:**
- Bridge pause requests are accepted only after the configured guardian quorum is met.
- Each guardian approval is domain-separated and recorded once to prevent duplicate counting.
- Pause actions from unauthorized callers are rejected with an actionable error.
- Failed quorum validation leaves no partial pause state.

**Acceptance criteria:**
- [x] Quorum validation is integrated with the bridge pause entry point.
- [x] Role authorization, domain separation, pause timing, and audit events are enforced.
- [x] Invalid input and failed operations return actionable errors without partial updates.
- [x] Normal, boundary, and failure cases are covered, along with the affected workflow.
- [x] Interface, configuration, and compatibility behavior are documented.

**Validation:**
- `cargo fmt --all -- --check`
- Affected crate and bridge-pause-guard contract tests

## Issue #429: Add replay protection for repeated bridge resume proposals

**Component:** `contracts/bridge-pause-guard`, `crates/stellar-toolkit`

**Behavior:**
- Resume proposals include a unique identifier and are tracked as consumed once executed.
- Re-submitting a previously processed resume proposal is rejected explicitly.
- Replay checks run before state changes so a rejected proposal cannot alter the pause state.
- Replay protection applies consistently across repeated proposals and guardian approvals.

**Acceptance criteria:**
- [x] Replay protection is integrated with the bridge resume proposal entry point.
- [x] Domain separation, role authorization, pause timing, and auditability invariants are enforced.
- [x] Duplicate or invalid proposals return actionable errors without partial state updates.
- [x] Normal, boundary, replay, and failure cases are covered, along with the affected workflow.
- [x] Proposal format, configuration, and compatibility behavior are documented.

**Validation:**
- `cargo fmt --all -- --check`
- Affected crate and bridge-pause-guard contract tests

## Issue #427: Add pagination to token-locker position queries

**Components:** `contracts/token-locker`, `contracts/marketplace-contract`, `contracts/royalty-splitter`, `contracts/collection-access-control`, `contracts/nft-drop`, `contracts/airdrop-merkle`

**Behavior:**
- Token-locker position queries accept cursor and limit parameters.
- Query bounds are enforced, invalid cursors are rejected, and responses include the next cursor when more positions remain.
- Existing unpaginated callers keep their current behavior unless they opt into pagination.
- Query results are deterministic and do not skip or duplicate positions across pages.

**Acceptance criteria:**
- [x] Pagination is integrated with the token-locker position query API.
- [x] Ownership, authorization, bounded query limits, and replay protection invariants are preserved.
- [x] Invalid pagination inputs return actionable errors without partial state changes.
- [x] Normal, boundary, empty-page, and failure cases are covered, along with the affected workflow.
- [x] Pagination parameters, defaults, limits, and compatibility behavior are documented.

**Validation:**
- `cargo fmt --all -- --check`
- Affected crate and token-locker contract tests

## Issue #424: Prevent reveal actions before the configured NFT drop phase

**Components:** `contracts/nft-drop`, `contracts/marketplace-contract`, `contracts/royalty-splitter`, `contracts/collection-access-control`, `contracts/airdrop-merkle`, `contracts/token-locker`

**Behavior:**
- NFT reveal actions are checked against the configured drop phase before any reveal state is written.
- Reveals attempted before the configured phase return an actionable error.
- Phase boundaries are enforced consistently for reveal and related sale-phase actions.
- Authorization, ownership, replay protection, and exact payment accounting remain intact.

**Acceptance criteria:**
- [x] Drop-phase validation is integrated with the NFT reveal entry point.
- [x] Ownership, authorization, replay protection, bounded queries, and payment accounting invariants are enforced.
- [x] Early reveals and invalid phase inputs return actionable errors without partial state updates.
- [x] Normal, boundary, early-reveal, and failure cases are covered, along with the affected workflow.
- [x] Phase configuration, reveal interface, and compatibility behavior are documented.

**Validation:**
- `cargo fmt --all -- --check`
- Affected crate and nft-drop contract tests

## Compatibility and closure

- Existing callers that do not use the new validation, replay protection, pagination, or phase checks keep their current behavior.
- All four issues are closed by this single pull request.
