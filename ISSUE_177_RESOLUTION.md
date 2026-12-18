# Issue #177 Resolution

**Issue:** Bulk infra: Automated check #9 - Horizon retry backoff
**Status:** Closed as duplicate / no actionable scope

## Decision

This issue is one of the auto-generated bulk checks from the 100-issue batch
(`generate_150_issues.py`). It defines no concrete request, reproduction, or
expected behaviour beyond its title, and its own acceptance criteria explicitly
allow it to be resolved by "Implement or close as duplicate" and note that it is
"Safe to close if duplicate". Accordingly it is closed rather than left open as
an actionable work item.

## Existing coverage

Retry/backoff behaviour is already implemented and tested in the repository, so
there is no missing infrastructure for a Horizon retry policy to be added to:

- `crates/watchtower/src/lib.rs` — `StorageRetryPolicy` (capped exponential
  backoff, validated bounds, transient-only retries).
- `crates/watchtower/src/storage.rs` — `RetryPolicy::backoff_for_attempt` and
  `retry_transient`, including idempotency-key handling for ambiguous failures.
- `crates/watchtower/src/alert.rs` — `AlertDeliveryConfig` with
  `initial_backoff_secs` / `max_backoff_secs` and `backoff_for_attempt`.
- `crates/stellar-toolkit/src/horizon.rs` — Horizon pagination and cursor
  handling, with typed Horizon errors in `crates/stellar-toolkit/src/error.rs`.

Any future, specific Horizon resilience request should be filed as a focused
issue with a defined scope (endpoints, retry classification, and tests).

## Related

Sibling bulk checks from the same batch were resolved the same way (see
`ISSUE_178_RESOLUTION.md` and `ISSUE_190_RESOLUTION.md`).

Closes #177
