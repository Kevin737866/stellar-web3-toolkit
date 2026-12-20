# Soroban Governance and Treasury Contract

**Contract crate:** `contracts/governance` (`governance.wasm`)
**Issues:** #100, #102, #103, #104

The contract escrows a configured SEP-41 governance token, accepts quadratic
token-holder ballots, and executes approved transfers from its treasury after a
ledger-based timelock. The governance token and treasury token can be the same;
when they are, the contract protects all escrowed governance tokens from
treasury execution.

## Voting and proposal lifecycle

```text
                  finalize after end_ledger
ACTIVE ──────────────────────────────────────▶ QUEUED ── after eta ──▶ EXECUTED
  │                                              │
  ├─ quorum or approval threshold missed ─────▶ DEFEATED
  ├─ proposer cancels ────────────────────────▶ CANCELED
  └─ vetoer vetoes ───────────────────────────▶ VETOED

QUEUED may also become CANCELED (proposer) or VETOED (vetoer) before execution.
```

Voting is open on `[start_ledger, end_ledger)`. Anyone may finalize after
`end_ledger`; the voting window itself is measured in ledgers. The queued
proposal's `eta` is the ledger at which its one approved treasury transfer can
execute. Every terminal state rejects further voting or execution.

## Power, quorum, and thresholds

1. A holder calls `deposit` to escrow governance tokens. Its voting power is the
   amount in its escrow account.
2. Proposal creation requires the proposer's escrow to meet
   `proposal_threshold` and records `total_escrowed` as snapshot power.
3. Deposits and withdrawals are disabled until every open voting window has
   ended. The lock lasts through the latest proposal end ledger, even if a
   proposal is canceled early. This makes the proposal's total and each holder's
   voting power stable without requiring a historical token-balance oracle.
   Proposals can overlap and share the same stable escrow snapshot. Once all
   windows have ended, escrow can be updated even if nobody has yet finalized
   the expired proposals.
4. A ballot for `n` votes costs `n²` units of escrowed power. A holder can cast
   once per proposal. A holder may name one delegate; the delegate votes for
   that holder, and the holder identity remains the unit of duplicate-vote
   prevention.
5. Quorum requires participating quadratic cost (including Abstain) to be at
   least `ceil(snapshot_power * quorum_bps / 10_000)`.
6. Approval requires For votes to be at least
   `ceil((For + Against) * approval_threshold_bps / 10_000)`. Abstain does not
   enter the approval denominator. Both quorum and approval must pass.

`quorum_bps` and `approval_threshold_bps` are in `[1, 10_000]`. The proposal
threshold is positive, as are the voting period and timelock. Voting period plus
timelock is capped at 100,000 ledgers so pending proposal records stay within
the configured persistent-storage lifetime.

## Contract interface

| Method | Authority | Purpose |
| --- | --- | --- |
| `initialize(...)` | admin, once | Set tokens, thresholds, proposal power, voting period, and timelock |
| `deposit(voter, amount)` / `withdraw(voter, amount)` | voter | Escrow / release voting power; changes are locked through the latest open voting window |
| `set_delegate(voter, Some(proxy))` / `set_delegate(voter, None)` | voter | Set or clear the voter's ballot proxy |
| `propose(proposer, recipient, amount)` | proposer | Create an Active treasury transfer proposal |
| `cast_vote(voter, id, choice, votes)` | voter | Cast one quadratic ballot |
| `cast_vote_as_delegate(proxy, voter, id, choice, votes)` | proxy | Cast for a holder who delegated to the proxy |
| `finalize(id)` | anyone | At the end of voting, move proposal to Queued or Defeated |
| `execute(id)` | anyone | Execute the approved treasury transfer once `eta` is reached |
| `cancel(id, proposer)` | proposer | Cancel an Active or Queued proposal |
| `veto(id, vetoer)` | configured vetoer | Veto an Active or Queued proposal |
| `config()`, `proposal(id)`, `voting_power(voter)` | anyone | Read contract configuration, proposal state, or escrow power |

The vetoer is a separate, immutable role configured at initialization. Proposal
actions are intentionally limited to one fixed treasury-token transfer; the
contract does not execute arbitrary contract calls.

## Invariants and events

- Every vote is authenticated either by the voter or its configured delegate.
- A voter identity can be counted only once per proposal, regardless of delegate
  changes.
- Treasury execution checks the token balance against escrow liabilities when
  governance and treasury use the same token.
- Deposits, withdrawals, proposal creation, voting, finalization, cancellation,
  veto, and execution emit events for indexing.
- Proposal and ballot records use persistent storage and have their TTL extended
  while accessed.

Focused contract tests cover quadratic cost, duplicate votes, delegated ballots,
quorum and approval outcomes, voting-power locking, cancellation, veto,
timelock execution, and treasury protection for escrowed tokens.
