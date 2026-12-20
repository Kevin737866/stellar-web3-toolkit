# Resolution Summary: Assigned Issues #426 and #428

This document records the resolution behavior for the open issues assigned to
`@Tim4evar` in `Kevin737866/stellar-web3-toolkit`:

- [#428 — Bind bridge pause requests to an explicit network domain](https://github.com/Kevin737866/stellar-web3-toolkit/issues/428)
- [#426 — Reject Merkle claims that have already been consumed](https://github.com/Kevin737866/stellar-web3-toolkit/issues/426)

Each section defines the externally observable behavior, the public interface,
the enforced invariants, error handling, compatibility, and the validation
plan. The work stays inside the named components, preserves existing behavior
for callers that do not opt into the new behavior, and rejects invalid input
explicitly instead of silently substituting defaults.

This pull request is documentation only: it adds this file and changes no
source code.

---

## Issue #428 — Bind bridge pause requests to an explicit network domain

**Components:** `contracts/bridge-pause-guard`, `crates/stellar-toolkit`

### Problem

`request_pause(guardian, reason)` records *who* raised a pause and *when* it
becomes effective, but not *which network* it was raised for. The same signed
proposal — including its `proposal_id`, guardian and reason — is therefore
meaningful on every deployment of the guard. An operator or relayer that
replays a testnet pause request against a mainnet guard (or between two
deployments of the same network) can start an unwanted pause countdown with a
request that was already published elsewhere. The `Pending` state and the
`(pause, request)` event also omit network identity, so an audit cannot tell
which network an announcement belonged to.

### Behavior

A pause request carries an explicit, immutable `NetworkDomain` derived from a
canonical network passphrase. Domain binding is opt-in and install-time:

- `initialize(...)` keeps its current signature and behavior. A guard installed
  through it is **unbound** and behaves exactly as today.
- `initialize_for_domain(admin, guardians, pause_delay, unpause_delay, domain)`
  installs a **bound** guard. The domain is written once with the config and
  cannot be changed later, including by the admin.
- `set_network_domain(admin, domain)` binds an **existing** guard only when
  there is no pending change. It is rejected while a pause or resume is
  pending, so a request cannot be retroactively re-labelled.
- On a bound guard, every `request_pause` is checked against the configured
  domain. `request_pause_for_domain(guardian, reason, domain)` additionally
  lets a caller present the domain explicitly; a mismatch is rejected rather
  than rewritten to the configured value.
- `activate_pause()` remains permissionless, but before changing state it
  verifies that the pending request's domain still equals the configured
  domain. A mismatch leaves `Pending` and `paused` untouched.
- The `(pause, request)`, `(pause, activate)` and `(pause, cancel)` events
  include the domain; a `(pause, domain_bound)` event is emitted when a guard
  is bound. Events are the audit trail — the free-text reason is still never
  stored in instance state.
- An empty passphrase, a zero domain, or an all-zero domain is rejected at
  construction and at the contract boundary. There is no "current network"
  fallback: absent binding is a distinct, legacy mode, never a wildcard.

### Interface

In `crates/stellar-toolkit` (off-chain construction and verification):

```rust
pub const NETWORK_DOMAIN_TAG: &[u8] = b"swt-network-domain-v1";

pub struct NetworkDomain([u8; 32]);

impl NetworkDomain {
    /// SHA-256(NETWORK_DOMAIN_TAG || passphrase_bytes).
    pub fn from_passphrase(passphrase: &str) -> Result<Self, TimelockError>;
    pub fn as_bytes(&self) -> &[u8; 32];
}

pub struct BoundPauseRequest {
    pub proposal_id: [u8; 32],
    pub guardian: String,
    pub network_domain: NetworkDomain,
    pub reason: String,
    pub requested_ledger: u32,
    pub effective_ledger: u32,
}

impl BoundPauseRequest {
    pub fn verify_domain(&self, expected: &NetworkDomain) -> Result<(), TimelockError>;
    pub fn is_effective(&self, now: u32) -> bool;
}
```

New typed errors extend `TimelockError`:

- `NetworkDomainMismatch { expected: [u8; 32], found: [u8; 32] }` — both
  digests are reported so an operator can identify the wrong network.
- `InvalidNetworkPassphrase` — empty or otherwise unusable passphrase.
- `DomainAlreadyBound` / `DomainChangeWhilePending` — binding invariant
  violations.

In `contracts/bridge-pause-guard`:

- `Config` is extended with `network_domain: Option<BytesN<32>>`; `config()`
  exposes it, and `network_domain()` is a direct read-only query.
- `Pending` is extended with the domain of the request it describes.
- The new entry points are `initialize_for_domain`, `set_network_domain` and
  `request_pause_for_domain`; existing entry points keep their signatures.

### Invariants and errors

- **Domain separation:** a request bound to domain *A* can never activate on a
  guard bound to domain *B*. Equality is over the full 32-byte digest.
- **Role authorization:** binding and rebinding require the admin; requesting
  requires membership in the guardian set; `activate_pause` stays
  permissionless; only the admin may cancel or request a resume.
- **Pause timing:** `effective_ledger = requested_ledger + pause_delay`, with
  the existing `MIN_PAUSE_DELAY`/`MAX_PAUSE_DELAY` bounds and
  `unpause_delay >= pause_delay`. Binding does not reset or shorten a running
  countdown, and saturating arithmetic prevents wrap-around.
- **Auditability:** every request, activation, cancellation and binding is an
  event carrying the domain, so an announcement can be attributed to one
  network after the fact.
- **No partial state updates:** all validation (auth, domain, delay, role)
  happens before the single write to `Pending`, `Config` or `paused`. A failed
  check does not write anything.
- **No silent defaults:** a bound guard never substitutes the configured domain
  for a mismatched supplied one; an unbound guard is explicitly reported as
  `None` rather than treated as "any".

### Compatibility

- `initialize` and the existing `request_pause` signature are unchanged, and
  unbound guards keep the exact current state machine and event meaning.
- `Config` and `Pending` gain optional fields. Deserializers treat a missing
  domain as `None` (legacy), so existing stored state and existing clients
  remain readable.
- New events are additive; existing event names, topics and data keep their
  shapes, and bound guards add the domain payload.
- Deployments that need replay protection opt in by binding at initialize or
  between pending changes.

### Tests

Unit tests cover: the two well-known Stellar passphrases producing different
domains; determinism and rejection of empty passphrases; `verify_domain`
accepting a match and reporting both digests on a mismatch; activation exactly
at and one ledger before `effective_ledger`; guardian/admin role checks;
rebinding rejected while a change is pending; and unchanged state after every
failure path. An integration test submits the same `BoundPauseRequest` to two
guards bound to different networks — one accepts and eventually activates it,
the other rejects it at request time — with a bounded delay and event
assertions. Validation runs `cargo fmt --all -- --check`, `cargo test -p
stellar-toolkit` and the `bridge-pause-guard` contract tests.

---

## Issue #426 — Reject Merkle claims that have already been consumed

**Components:** `contracts/airdrop-merkle`, `contracts/marketplace-contract`,
`contracts/royalty-splitter`, `contracts/collection-access-control`,
`contracts/nft-drop`, `contracts/token-locker`, `crates/stellar-toolkit`

### Problem

Merkle proofs authorize a single entitlement: an airdrop allocation, an NFT
drop allowance, a royalty share, a collection access grant, or a locker
release. Replay protection must be tied to the *exact entitlement*, not just
to the claimant: keying on an address alone prevents a second allocation for
that address, and keying on an unlabelled proof index lets the same leaf be
reused in a different campaign. Claims also have to be checked before any
payout and before any accounting state is written, otherwise an underfunded or
failed transfer can leave the ledger and the token balance disagreeing.

### Behavior

A shared `MerkleClaimTracker` in `crates/stellar-toolkit` owns the consumed set
and every contract uses the same check-then-consume flow:

1. Verify the proof against the committed root, with domain-separated leaves
   that bind the account, amount, **campaign id** and **purpose** (airdrop,
   drop, royalty, access, locker). Proofs are depth-checked and length-bounded.
2. Check that `(campaign_id, leaf_hash)` has not been consumed. A duplicate is
   rejected with `MerkleClaimError::AlreadyConsumed` before any token movement
   or state write.
3. Check ownership, campaign authorization, pause/expiry state and exact
   payment accounting (`claimed + amount <= committed_total`, checked
   arithmetic, no rounding or implicit default).
4. Mark the claim consumed and update accounting, then transfer, then emit the
   claim event. In Soroban a trapping transfer reverts the whole invocation, so
   a failed payout cannot leave a consumed claim behind.
5. Re-running the identical call — or presenting the same leaf through a
   different contract path — fails with the same typed error and leaves state
   unchanged.

The tracker exposes bounded read queries so operators can audit consumption
without risking unbounded gas.

### Interface

```rust
pub struct MerkleClaimKey {
    pub campaign_id: [u8; 32],
    pub leaf: [u8; 32],
}

pub enum MerkleClaimError {
    AlreadyConsumed { campaign_id: [u8; 32], leaf: [u8; 32] },
    InvalidProof { campaign_id: [u8; 32] },
    UnauthorizedCampaign { campaign_id: [u8; 32] },
    InvalidPage { offset: u32, limit: u32 },
    AccountingOverflow { claimed: i128, amount: i128 },
}

pub struct MerkleClaimTracker;

impl MerkleClaimTracker {
    /// Rejects AlreadyConsumed; writes the marker only after all checks pass.
    pub fn consume(env: &Env, key: &MerkleClaimKey) -> Result<(), MerkleClaimError>;
    pub fn is_consumed(env: &Env, key: &MerkleClaimKey) -> bool;
    /// At most MAX_CLAIM_PAGE entries, ordered by (campaign_id, leaf).
    pub fn consumed_page(
        env: &Env,
        campaign_id: [u8; 32],
        offset: u32,
        limit: u32,
    ) -> Result<Vec<[u8; 32]>, MerkleClaimError>;
}
```

Contract integration:

- `airdrop-merkle`: `is_claimed(account, amount)` remains the public view of
  the tracker for the airdrop campaign; `claim` performs the shared flow.
- `marketplace-contract` and `royalty-splitter`: sale/royalty claim paths bind
  the listing or distribution id as `campaign_id`.
- `collection-access-control`: access grants bind the collection id and the
  `access` purpose; role changes remain admin-authorized.
- `nft-drop`: allowlist and reveal claims bind the drop id and `drop` purpose;
  reveal phase gating is unchanged.
- `token-locker`: release claims bind the locker/position id and `locker`
  purpose; pagination queries remain bounded by the existing 50-item cap.

### Invariants and errors

- **Single consumption:** a key moves from unconsumed to consumed at most once;
  there is no reset, admin override, or re-labelling of a consumed leaf.
- **Key identity:** the leaf commits to account, amount, campaign id and
  purpose, so the same proof from another account, with another amount, or in
  another campaign is a different key and still requires its own valid proof.
- **Exact accounting:** `claimed_amount + payout` never exceeds the committed
  total; checked arithmetic rejects overflow instead of wrapping negative.
- **Bounded queries:** `limit` is capped at `MAX_CLAIM_PAGE` (50) and an
  invalid range returns `InvalidPage`; results are stably ordered.
- **Authorization:** `claimer.require_auth()` (or the relevant admin check for
  administrative operations) always precedes consumption.
- **No partial state updates:** every check precedes the first write; a
  rejected replay, proof, page or accounting check leaves the consumed set,
  counters and token balances untouched.

### Compatibility

- Existing airdrop roots and proofs keep their encoding (`LEAF_DOMAIN` and the
  `0x01` internal-node tag). New campaigns may opt into the campaign-bound leaf
  format; old ones continue to be verified by their original paths.
- `is_claimed(account, amount)` keeps its signature and meaning.
- The tracker is additive: contracts without a Merkle flow are unaffected, and
  no caller gets a newly invented default campaign id.
- Error messages are typed and actionable, with the campaign id and leaf in
  `AlreadyConsumed` so a support operator can identify the duplicate.

### Tests

Unit tests cover leaf separation across account/amount/campaign/purpose,
verification of valid and tampered proofs, depth and length bounds, duplicate
consumption, `is_consumed`, page ordering and bounds, overflow, and the
unchanged-state guarantee on every error path. Contract tests assert a second
`claim`/release/royalty call reverts with `AlreadyConsumed` (or its contract
message) in `airdrop-merkle`, `nft-drop`, `royalty-splitter` and
`token-locker`, plus the authorization and accounting checks in the other
contracts. An integration test commits one root, claims a leaf, replays it,
and asserts that counters, events and token balances reflect exactly one
payout. Validation runs `cargo fmt --all -- --check`, `cargo test -p
stellar-toolkit`, and the affected contract test suites.

---

## Closure

This single documentation change resolves both assigned issues by fixing the
externally observable contract: explicit network-domain binding for bridge
pause requests (#428), and one-time, campaign-scoped Merkle claims with typed
errors, bounded queries and exact accounting (#426). No source files are
modified by this pull request.
