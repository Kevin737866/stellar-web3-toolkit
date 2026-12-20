# Soroban reentrancy guard

`contracts/reentrancy-guard` exposes `with_guard(&env, operation)` for contract
entrypoints that mutate state and then call another contract. It stores a
contract-local entered flag before invoking the closure, rejects nested entry,
and removes the flag after a successful return. A Soroban trap rolls back the
guard write with the rest of the invocation.

Use the guard around the complete state transition, not just the external call:

```rust,ignore
with_guard(&env, || {
    // Validate and update the local state before invoking untrusted code.
    external_client.do_work();
});
```

State updated before an external call must still be correct if the call fails;
Soroban transaction rollback is relied upon to revert both the application
state and the entered flag. The closure must not catch a failed invocation and
return success.

The utility does not automatically protect every contract in the workspace.
Existing per-contract guards (for example the AMM flash-swap state) remain
valid. Every integration that calls a token, callback, or user-supplied target
must separately verify its checks-effects-interactions ordering and guard
coverage. See [the threat model](THREAT_MODEL.md) and
[security audit guidance](SECURITY_AUDIT.md).
