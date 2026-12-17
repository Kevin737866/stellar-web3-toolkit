# Oracle Status, Price Deviation, and Bridge Guardian Operations

This document specifies the observable behavior and operational procedures for:

- **#441** — Exposing oracle source health and last-update time in status output
- **#440** — Bounding accepted price deviation before updating oracle state
- **#437** — Bridge guardian rotation and lost-key recovery
- **#436** — Reporting the active proposal ID in bridge pause status queries

It complements the existing oracle and bridge documentation:

- [`BRIDGE_ORACLE_QUORUM.md`](./BRIDGE_ORACLE_QUORUM.md) — batch confirmation evaluation
- [`BRIDGE_ORACLE_RESILIENCE.md`](./BRIDGE_ORACLE_RESILIENCE.md) — quorum liveness analysis
- [`BRIDGE_PAUSE_TIMELOCK.md`](./BRIDGE_PAUSE_TIMELOCK.md) — pause/unpause timelock state machine

---

## 1. Oracle source health and last-update time in status output (#441)

The oracle status output reports, for every configured source, whether it is
usable and how old its latest observation is. Operators use it to distinguish
"quorum is met" from "quorum is met using data that is about to go stale".

### Per-source status fields

| Field | Type | Meaning |
| --- | --- | --- |
| `source_id` | string | Stable identifier of the oracle source |
| `healthy` | bool | Source's latest self-report; unhealthy sources are excluded from aggregation |
| `status` | enum | `healthy`, `stale`, `unhealthy`, or `missing` |
| `price` | integer or null | Latest accepted price, scaled by `decimals`; `null` when no usable observation exists |
| `decimals` | u32 or null | Decimals of `price`; must equal `QuorumConfig.expected_decimals` |
| `last_updated` | u64 or null | Unix timestamp (seconds) of the source's latest observation |
| `age_secs` | u64 or null | `now.saturating_sub(last_updated)`; `null` when never updated |
| `fresh` | bool | `last_updated` exists and `age_secs <= max_age_secs` |

Status precedence for each source:

1. **`missing`** — the configured source has never reported an observation.
2. **`unhealthy`** — the source reported `healthy = false` or a non-positive price.
3. **`stale`** — `age_secs > QuorumConfig.max_age_secs` (the boundary
   `age_secs == max_age_secs` is still fresh).
4. **`healthy`** — fresh, healthy, positive price, and decimals match the
   configuration.

A source whose `decimals` differs from `expected_decimals` is reported as
`unhealthy` with an explicit reason; aggregation fails it with
`OracleError::DecimalsMismatch` rather than silently rescaling.

### Aggregate status fields

| Field | Meaning |
| --- | --- |
| `generated_at` | Timestamp at which the status report was produced |
| `max_age_secs` | Freshness window applied to the report |
| `min_quorum` | Minimum number of valid sources required |
| `healthy_sources` / `fresh_sources` | Counts of sources that are healthy / usable |
| `quorum_met` | `true` when at least `min_quorum` sources are usable (healthy, fresh, valid) |
| `last_update` | Most recent `last_updated` across usable sources, or `null` when none |
| `oldest_update` | Oldest `last_updated` among the sources counted toward quorum |
| `sources` | Array of per-source status entries described above |

### Example status output

```json
{
  "generated_at": 1000,
  "max_age_secs": 60,
  "min_quorum": 3,
  "healthy_sources": 2,
  "fresh_sources": 2,
  "quorum_met": false,
  "last_update": 998,
  "oldest_update": 995,
  "sources": [
    {
      "source_id": "src_a",
      "healthy": true,
      "status": "healthy",
      "price": 100000000,
      "decimals": 7,
      "last_updated": 995,
      "age_secs": 5,
      "fresh": true
    },
    {
      "source_id": "src_b",
      "healthy": true,
      "status": "stale",
      "price": 101000000,
      "decimals": 7,
      "last_updated": 900,
      "age_secs": 100,
      "fresh": false
    },
    {
      "source_id": "src_c",
      "healthy": false,
      "status": "unhealthy",
      "price": 102000000,
      "decimals": 7,
      "last_updated": 999,
      "age_secs": 1,
      "fresh": true
    },
    {
      "source_id": "src_d",
      "healthy": false,
      "status": "missing",
      "price": null,
      "decimals": null,
      "last_updated": null,
      "age_secs": null,
      "fresh": false
    }
  ]
}
```

### Guarantees

- `last_updated` is the observation's own timestamp, never the time the status
  query ran; `age_secs` and `fresh` are derived from it.
- Unhealthy, stale, missing, and decimals-mismatched entries are shown in the
  status report (so operators can see *why* quorum is or is not met) but never
  counted toward `quorum_met`.
- An invalid configuration (`min_quorum == 0`) is an explicit error, not a
  status report with zeroed fields.

---

## 2. Bounding accepted price deviation before updating oracle state (#440)

Aggregation validates the entire candidate batch before any oracle state is
updated. A batch that violates the deviation bound is rejected as a unit; no
partial update is applied.

### Deviation rule

Given the set of usable observations (healthy, positive price, matching
decimals, fresh):

1. Sort the usable prices and take the **median** (upper-middle element for an
   even count: index `len / 2`).
2. Compute the allowed absolute deviation from the median in the price's units:

   ```text
   max_allowed = (median * max_deviation_bps) / 10_000
   ```

   using saturating multiplication so extreme prices cannot wrap.
3. Every usable price must satisfy:

   ```text
   |price - median| <= max_allowed
   ```

   The bound is **inclusive**: a price exactly at `max_allowed` is accepted;
   anything strictly greater returns `OracleError::ExcessiveDeviation`.

### Validation order and error behavior

| Condition | Result |
| --- | --- |
| `min_quorum == 0` | `Err(OracleError::InvalidQuorumConfig)` |
| Any observation has `decimals != expected_decimals` | `Err(OracleError::DecimalsMismatch)` |
| Fewer than `min_quorum` usable observations | `Err(OracleError::InsufficientQuorum { required, valid })` |
| Any usable price exceeds the deviation bound | `Err(OracleError::ExcessiveDeviation)` |
| Otherwise | `Ok(median)` |

Unhealthy sources, non-positive prices, and observations older than
`max_age_secs` are filtered out before the quorum and deviation checks; they do
not trigger an error by themselves. A source with the wrong decimals is a
configuration violation and fails the whole aggregation rather than being
silently skipped.

### Boundary example

Configuration: `min_quorum = 3`, `expected_decimals = 7`,
`max_deviation_bps = 500` (5%), `max_age_secs = 60`, `now = 1000`.

| Observations (prices) | Median | `max_allowed` | Max deviation | Result |
| --- | --- | --- | --- | --- |
| 100 000 000 / 101 000 000 / 102 000 000 | 101 000 000 | 5 050 000 | 1 000 000 | `Ok(101 000 000)` |
| 100 000 000 / 101 000 000 / 106 060 000 | 101 000 000 | 5 050 000 | 5 060 000 | `Err(ExcessiveDeviation)` |
| 100 000 000 / 101 000 000 (only 2 usable) | — | — | — | `Err(InsufficientQuorum { required: 3, valid: 2 })` |

The reference behavior is exercised by `aggregate_with_quorum` in
`crates/stellar-toolkit/src/oracle/quorum_tests.rs`.

---

## 3. Bridge guardian rotation and lost-key recovery (#437)

The bridge pause guard (`contracts/bridge-pause-guard`) separates the **admin**
from the **guardian set**:

| Role | Capability | Limit / invariant |
| --- | --- | --- |
| Admin | Manage guardians, request/cancel unpause | Fixed at `initialize`; exactly one admin |
| Guardian | Request a pause (`request_pause`) | 1…`MAX_GUARDIANS` (10), unique addresses |

Anyone can activate a pending pause or unpause once its effective ledger is
reached, so a pause cannot fail to land just because the guardians stop
transacting.

### Guardian rotation procedure

1. **Generate the replacement key** on a secure host and record its address.
2. **Admin adds the new guardian** with `add_guardian(admin, new_guardian)`.
   This requires admin auth, rejects duplicates, and enforces the
   `MAX_GUARDIANS` cap.
3. **Verify membership** with `is_guardian(new_guardian)` and `guardians()`.
   The `(guardian, add)` event confirms the change.
4. **Admin removes the old guardian** with `remove_guardian(admin, old_guardian)`.
   The contract refuses to remove the last remaining guardian.
5. **Confirm the final set** with `guardians()`. The `(guardian, remove)` event
   records the removal.

Add before removing so the bridge always retains at least one pause authority.
Rotating during an open pending pause does not alter the pending change: the
timelock and admin-only cancellation rules in
[`BRIDGE_PAUSE_TIMELOCK.md`](./BRIDGE_PAUSE_TIMELOCK.md) continue to apply.

### Lost-key recovery

| Lost key | Recovery path |
| --- | --- |
| Guardian key | Admin runs the rotation procedure above: add a replacement guardian, then remove the lost guardian. No contract state migration is required. |
| Admin key | `bridge-pause-guard` stores the admin in `Config` and exposes no admin-transfer entry point. Recovery requires deploying a successor contract (or an explicit contract upgrade path) and updating the bridge to point at it. The guardian set and pending-state rules must be re-established on the successor. |

If the lost guardian key was used to request a pending pause, the admin can
still `cancel_pending(admin)` before the pause lands, or let it activate and
later `request_unpause(admin)` after `unpause_delay`. Guardian rotation never
removes the admin's control over resuming the bridge.

### Auditing

| Event | Meaning |
| --- | --- |
| `(guardian, add)` → `guardian` | Admin added a guardian |
| `(guardian, remove)` → `guardian` | Admin removed a guardian |

Every accepted rotation emits exactly one event; rejected calls (non-admin
caller, duplicate guardian, full set, last-guardian removal) abort and emit
none.

---

## 4. Bridge pause status queries report the active proposal ID (#436)

### Active proposal identity

Each requested change (pause or unpause) is assigned a monotonically increasing
`proposal_id: u64` when it is first stored in pending state:

- The ID is allocated on the first successful `request_pause` or
  `request_unpause` for that pending change.
- Repeated requests while a change is already pending are idempotent: they
  return the original `effective_ledger` and keep the same `proposal_id`.
- The active proposal ID is present only while a change is pending. Once the
  change is activated or cancelled, the pending slot clears and the status
  reports `active_proposal_id = null`.

### Status query output

The status surface combines the existing read-only queries
(`is_paused`, `pending_change`, `pause_delay`, `unpause_delay`, `admin`,
`guardians`) into one response:

| Field | Type | Meaning |
| --- | --- | --- |
| `paused` | bool | Current pause state (`is_paused()`) |
| `pause_delay` | u32 | Configured pause delay in ledgers |
| `unpause_delay` | u32 | Configured unpause delay in ledgers |
| `admin` | address | Current admin |
| `guardians` | address[] | Current guardian set |
| `active_proposal_id` | u64 or null | ID of the pending change, if any |
| `pending` | object or null | Pending change details, or `null` when open |

`pending` has the shape of the on-chain `Pending` struct plus the proposal ID:

```json
{
  "active_proposal_id": 7,
  "pending": {
    "proposal_id": 7,
    "change": "pause",
    "requested_by": "G...",
    "requested_ledger": 1000,
    "effective_ledger": 1010
  }
}
```

For an unpaused bridge with no pending change:

```json
{
  "active_proposal_id": null,
  "pending": null
}
```

### Invariants

- `active_proposal_id != null` if and only if `pending != null`; both are
  derived from the same pending slot so they cannot disagree.
- `pending.proposal_id` always equals `active_proposal_id`.
- `pending.effective_ledger` equals `requested_ledger + delay` for the change's
  direction and is strictly greater than `requested_ledger`.
- A status query is read-only and performs no state changes; it never allocates
  a proposal ID.

---

## Acceptance-Criteria Mapping

| Issue | Delivered behavior |
| --- | --- |
| #441 | Per-source `status`, `healthy`, `last_updated`, `age_secs`, `fresh`, and aggregate `last_update`/`oldest_update`/`quorum_met` fields in status output |
| #440 | Median-based `max_deviation_bps` bound enforced before any state update; inclusive boundary; explicit `ExcessiveDeviation` error with no partial updates |
| #437 | Admin-only guardian add/remove rotation procedure, last-guardian invariant, lost guardian/admin recovery paths, and audit events |
| #436 | Deterministic `active_proposal_id` exposed in bridge status output and kept in sync with `pending_change()` |

## Validation

```bash
cargo fmt --all -- --check
cargo test -p stellar-toolkit oracle_resilience
cargo test -p stellar-toolkit bridge_oracle
cargo test -p bridge-pause-guard
```

Existing coverage for the related primitives lives in
`crates/stellar-toolkit/src/oracle/quorum_tests.rs`,
`crates/stellar-toolkit/src/oracle_resilience.rs`, and
`contracts/bridge-pause-guard/src/lib.rs`.
