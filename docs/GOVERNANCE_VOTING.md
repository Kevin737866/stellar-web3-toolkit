# Quadratic-conviction governance

The `contracts/governance` Soroban contract implements token-backed voting and
timelocked proposal calls. It combines quadratic weighting of token amount and
remaining lock time:

```text
weight = floor(sqrt(amount * min(remaining_ledgers, MAX_VOTING_PERIOD)
                    * WEIGHT_SCALE^2 / MAX_VOTING_PERIOD))
```

All calculations use integers. A vote locks the selected amount in the
governance contract until the voting period ends; its weight is fixed when cast.
Each address may vote once per proposal. Votes cannot be changed. The contract
tracks locked token amounts separately from weighted vote totals.

## Proposal lifecycle

1. **Scheduled:** an authenticated proposer supplies bounded text, an execution
   target/method/argument payload and a voting interval. The contract snapshots
   the configured token's total supply.
2. **Voting:** during `[start_ledger, end_ledger)`, authenticated token holders
   lock tokens and vote `For`, `Against` or `Abstain`. Duplicate votes and votes
   outside the interval are rejected.
3. **Awaiting finalization:** anyone may finalize at or after `end_ledger`.
   Quorum is the
   configured basis-point share of the snapshotted token supply, measured by
   tokens locked for all choices. The approval threshold is measured against
   `For + Against` conviction weight; abstentions count toward quorum but not
   the approval ratio.
4. **Queued:** a proposal that meets both checks can execute only after
   `timelock_ledgers` from finalization. A failed target call rolls back the
   state transition, so the call can be retried.
5. **Executed / Defeated:** an approved action is invoked once after its delay;
   a failed quorum or threshold permanently defeats the proposal.

Voters can withdraw their locked tokens as soon as voting ends, independently
of whether the proposal is queued or executed. The contract checks after an
execution call that its governance-token balance still covers all outstanding
vote locks. This allows approved proposals to spend treasury balances without
spending escrowed voting tokens.

## Configuration and trust

`initialize` is one-time and requires an authenticated admin. It fixes the
voting token, quorum, threshold and timelock for the deployment. The token must
implement the standard Soroban token interface and must not rebase or otherwise
change balances unexpectedly. The token supply is snapshotted per proposal;
there is no historical per-account balance snapshot or delegation.

An approved proposal invokes the supplied target and method using the
governance contract as caller. Review every proposal payload as executable code:
the contract intentionally does not whitelist targets or methods. The reserve
check protects vote escrow, not treasury assets.

Proposal periods and timelocks are bounded to 120,960 ledgers. Storage TTLs are
extended on proposal and voter-record access; proposal creation, voting,
finalization and the timelock therefore fit within the 300,000-ledger extension
horizon. Voters should withdraw while their vote record remains live.

## Security checks

The governance contract uses the shared `reentrancy-guard` crate around
state-changing entrypoints that call the token or a proposal target. The guard
rejects nested calls and Soroban invocation rollback reverts its storage write
if the guarded operation traps.

Run the focused Rust checks when validating a change:

```bash
cargo test -p governance
cargo test -p reentrancy-guard
```
