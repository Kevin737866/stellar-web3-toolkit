# Access-control audit tooling

Run the source audit from the workspace root:

```bash
stellar-toolkit security access-control
stellar-toolkit security access-control --path contracts/marketplace-contract
stellar-toolkit security access-control --path contracts --json
```

The command scans `#[contractimpl]` blocks and reports public entrypoints that
do not visibly call `require_auth` or a conventionally named
`require_*`/`authorize_*` helper. Common view names (`get_*`, `has_*`, `is_*`,
`balance`, `owner`, and similar) are not treated as mutations. A report with
findings exits non-zero so it can be used as an automated review gate.

This is deliberately a heuristic, not a Rust type-level proof. It can miss
authorization performed through an unusually named helper and can flag methods
whose access control is enforced by another trusted caller. Review every
finding against the call graph, and do not suppress a finding merely to make
the command pass. Contract tests must also prove unauthorized calls are
rejected.

When auditing a change:

1. Run this command against the changed contract crate.
2. Trace each state-changing public entrypoint to its caller-authentication
   check, including helpers and cross-contract calls.
3. Verify that every authority is least-privilege and that ownership/admin
   transitions cannot strand the contract.
4. Add a negative authorization test for each new privileged path.
