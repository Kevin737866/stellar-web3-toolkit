# Assigned Bridge Pause Guard Issues (#432–#435)

This document records the design, interfaces, invariants, and validation for the
following bridge pause guard issues on
[`Kevin737866/stellar-web3-toolkit`](https://github.com/Kevin737866/stellar-web3-toolkit):

| Issue | Title | Component |
| --- | --- | --- |
| [#432](https://github.com/Kevin737866/stellar-web3-toolkit/issues/432) | Record bridge pause and resume actions in an audit event stream | `contracts/bridge-pause-guard`, `crates/stellar-toolkit` |
| [#433](https://github.com/Kevin737866/stellar-web3-toolkit/issues/433) | Require an explicit reason when proposing a bridge pause | `contracts/bridge-pause-guard`, `crates/stellar-toolkit` |
| [#434](https://github.com/Kevin737866/stellar-web3-toolkit/issues/434) | Reject bridge resume proposals while the pause timelock is active | `contracts/bridge-pause-guard`, `crates/stellar-toolkit` |
| [#435](https://github.com/Kevin737866/stellar-web3-toolkit/issues/435) | Add boundary tests for bridge guardian threshold changes | `contracts/bridge-pause-guard`, `crates/stellar-toolkit` |

All four issues extend the existing bridge pause timelock documented in
[`BRIDGE_PAUSE_TIMELOCK.md`](./BRIDGE_PAUSE_TIMELOCK.md). Existing callers that
do not use the new behavior keep their current behavior.

## #432 — Audit event stream for pause and resume actions

Every pause and resume transition emits an ordered event stream with a stable
schema:

| Topic | Data | Meaning |
| --- | --- | --- |
| `(pause, request)` | `(guardian, effective_ledger, reason)` | A guardian proposed a pause |
| `(pause, activate)` | `(requested_by, effective_ledger)` | A proposed pause became active |
| `(pause, cancel)` | `(requested_by, effective_ledger)` | A pending change was cancelled |
| `(unpause, request)` | `(admin, effective_ledger)` | The admin proposed a resume |
| `(unpause, activate)` | `(requested_by, effective_ledger)` | A proposed resume became active |
| `(guardian, add)` / `(guardian, remove)` | `guardian` | The guardian set changed |

- Events are emitted only after the corresponding state write succeeds, so a
  failed operation never produces an audit entry or a partial state update.
- `reason` is logged in the event and is never written to contract storage, so a
  guardian cannot grow instance state without bound.
- `crates/stellar-toolkit` exposes the same event topic and data types so
  off-chain monitors can decode pause/resume activity without duplicating
  constants.

## #433 — Explicit pause reason required

`request_pause(guardian, reason)` now requires a non-empty, bounded reason:

- `reason` must contain at least one non-whitespace character. Empty or
  whitespace-only values are rejected with `"pause reason is required"`.
- `reason` must not exceed `MAX_REASON_LEN` (256 bytes). Longer values are
  rejected with `"pause reason is too long"`.
- Validation runs before any pending state is written. Invalid input returns an
  error and leaves existing pending state unchanged.
- The validated reason is emitted on `(pause, request)` and is not stored.

## #434 — Reject resume proposals during the pause timelock

While a pause proposal is inside its timelock (`now < effective_ledger`):

- `request_unpause(admin)` is rejected with `"pause timelock is still active"`.
  The admin cannot start a resume countdown before the paused state exists.
- `activate_unpause()` is rejected while no active pause exists or while the
  pause timelock has not elapsed.
- The rejection happens before any storage write, so the pending pause and the
  unpaused state remain unchanged.
- Once the pause is active (`now >= effective_ledger` and `paused == true`),
  `request_unpause` works as before and returns `now + unpause_delay`.

## #435 — Boundary tests for guardian threshold changes

Guardian set changes enforce these boundaries:

| Condition | Allowed? | Result |
| --- | --- | --- |
| Add a guardian while size `< MAX_GUARDIANS` | Yes | Guardian appended, `(guardian, add)` emitted |
| Add an existing guardian | No | Error, guardian set unchanged |
| Add a guardian at size `MAX_GUARDIANS` | No | Error, guardian set unchanged |
| Remove a guardian while size `> 1` | Yes | Guardian removed, `(guardian, remove)` emitted |
| Remove an unknown guardian | No | Error, guardian set unchanged |
| Remove the last remaining guardian | No | Error, guardian set unchanged |
| Non-admin attempts add or remove | No | Error, guardian set unchanged |

Focused unit tests cover the normal, boundary (`MAX_GUARDIANS`, last guardian),
and failure cases. An integration test runs the full workflow: propose pause with
a reason, verify the resume rejection during the timelock, activate pause,
request and activate resume, and confirm the audit events and guardian changes
in order.

## Compatibility

- The pause timelock state machine and delay rules are unchanged.
- Existing `initialize`, `activate_pause`, `activate_unpause`, and
  `cancel_pending` callers keep their behavior.
- New validation errors are explicit and actionable; defaults are never
  substituted for missing or invalid input.

## Validation

- `cargo fmt --all -- --check`
- `cargo test -p bridge-pause-guard`
- `cargo test -p stellar-toolkit`
- `cargo clippy -p bridge-pause-guard --all-targets --all-features -- -D warnings`
