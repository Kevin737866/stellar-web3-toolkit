# Resolution Summary: Assigned Issues #383, #384, #425, and #439

This document records the resolution plan and externally observable behavior for
the open issues assigned to the repository maintainer:

- [#383 — Add payment success-rate metrics by route length](https://github.com/Kevin737866/stellar-web3-toolkit/issues/383)
- [#384 — Model channel liquidity depletion in network simulations](https://github.com/Kevin737866/stellar-web3-toolkit/issues/384)
- [#425 — Make NFT drop allocation deterministic for a fixed seed](https://github.com/Kevin737866/stellar-web3-toolkit/issues/425)
- [#439 — Define deterministic tie handling for median price aggregation](https://github.com/Kevin737866/stellar-web3-toolkit/issues/439)

Each section describes the required behavior, the public interface, the enforced
invariants, error handling, compatibility, and the tests that validate the
change. All work stays inside the named components, preserves existing behavior
for callers that do not opt into the new behavior, and rejects invalid input
instead of silently substituting defaults.

---

## Issue #383 — Payment success-rate metrics by route length

**Component:** `crates/channel-simulator`

### Problem

`SimulationStats` reports a single aggregate `success_rate`. That value cannot
distinguish a network that fails every payment uniformly from one that routes
direct payments but fails most multi-hop payments. The second pattern is common
in payment-channel networks and is hidden by the aggregate.

### Behavior

Add a per-route-length breakdown to simulation statistics:

- A successful payment is grouped by the number of hops in the route returned
  by the router (`1` means a direct channel).
- A failed payment that has a topological path is grouped by the shortest hop
  distance between source and destination, ignoring capacity and fees.
- A failed payment with no path at all is counted in `unroutable` and outside
  every length bucket.

The breakdown is a `BTreeMap<usize, RouteLengthBucket>` so iteration and
serialized output are ordered by route length and identical for identical
inputs.

### Interface

```rust
pub struct RouteLengthBucket {
    pub route_length: usize,
    pub attempted: usize,
    pub successful: usize,
    pub failed: usize,
    pub value_routed: i128,
}

pub struct PaymentSuccessMetrics {
    pub by_route_length: BTreeMap<usize, RouteLengthBucket>,
    pub unroutable: usize,
}
```

Required methods:

- `RouteLengthBucket::success_rate()` returns a percentage in `[0, 100]`, or
  `0.0` for an empty bucket.
- `PaymentSuccessMetrics::record(length, success, amount)` records one outcome
  and rejects `Some(0)`, zero route lengths, and non-positive amounts.
- `bucket(length)` and `success_rate_for(length)` return the bucket or rate when
  that length was attempted.
- `route_lengths()`, `min_route_length()`, `max_route_length()`,
  `total_attempted()`, `total_successful()`, and `overall_success_rate()` expose
  aggregate views.
- `best_route_length()` returns the length with the highest success rate, with
  ties broken toward the shorter route.
- `hop_distance(graph, source, destination)` returns the shortest hop distance
  or `None` when unreachable.

### Invariants and errors

- `sum(bucket.attempted) + unroutable == total_payments`.
- `sum(bucket.successful) == successful_payments`.
- `sum(bucket.value_routed) == total_value_routed`.
- `bucket.attempted == bucket.successful + bucket.failed`.
- `value_routed` uses saturating addition so a very large amount cannot wrap
  the metric negative.
- Zero route length returns a dedicated invalid-route-length error.
- A zero or negative amount returns the simulator's invalid-configuration
  error. The metric is left unchanged when either check fails.

### Compatibility

- `SimulationStats::success_by_route_length` is `#[serde(default)]`, so
  previously serialized statistics deserialize with an empty breakdown.
- Existing fields keep their names, types, and meanings.

### Tests

Focused unit tests cover empty buckets, direct and multi-hop payments, tie
breaking in `best_route_length`, unreachable destinations, invalid route
lengths, non-positive amounts, and saturating totals. An integration test runs
a seeded simulation and asserts the decomposition identities above.

---

## Issue #384 — Model channel liquidity depletion in network simulations

**Component:** `crates/channel-simulator`

### Problem

The simulator checked channel capacity but did not spend it. A channel could
settle an unlimited number of payments, so reported success depended only on
topology and fees. Real channels are finite and directional.

### Behavior

Add a liquidity model selected through `SimulatorConfig::liquidity_model`:

| Value | Effect |
| --- | --- |
| `LiquidityModel::Static` (default) | Balances are generated once and do not change. Existing behavior is preserved. |
| `LiquidityModel::Depleting` | Each routed payment moves value across every channel it uses. |

With `Depleting`, a payment is applied to the graph before it is counted as
successful. If applying the route fails, the payment is counted as failed and
the error is reported; it is never recorded as settled. Value moves
directionally: a payment from A to B lowers the A→B side and raises the B→A
side.

### Interface

- `LiquidityModel` with variants `Static` and `Depleting`; `Default` is
  `Static`, and `name()` returns a stable label for logs.
- `apply_route_liquidity(&mut NetworkGraph, &Route) -> Result<LiquidityUpdate, SimulatorError>`
  applies one routed payment atomically.
- `LiquidityUpdate { hops_applied, channels_emptied, value_moved }` describes
  one update.
- `available_liquidity(graph, channel_id, from) -> Option<i128>` returns the
  capacity leaving `from`.
- `depleted_channels(graph) -> usize` counts channels with no capacity left in
  at least one direction.
- `SimulationStats::depleted_channels` reports the final count.
- `Simulator::depleted_channels()` reports the live count.

### Invariants and errors

- **Conservation:** for every channel,
  `capacity_a_to_b + capacity_b_to_a` is unchanged before and after any number
  of payments.
- **No negative capacity:** a hop that needs more than the sending side holds
  is rejected; capacities never go below zero.
- **Atomicity:** the whole route is validated against a scratch copy of the
  affected balances before any balance is changed. A failure at a later hop
  leaves earlier hops unapplied.
- **Reproducibility:** the same seed produces the same balances, settlement
  count, and depleted-channel count. Node and channel ordering is sorted before
  random selection so `HashMap` iteration order cannot change a run.
- `InsufficientLiquidity { channel_id, needed, available }` reports the failing
  channel and both amounts.
- `InvalidRouteHop { hop, from, to }` reports a missing channel or a channel
  that does not connect the named endpoints.
- A non-positive forwarding amount and an empty route return explicit
  configuration or simulation errors.

### Compatibility

`SimulatorConfig::liquidity_model` defaults to `Static`, so existing callers
and existing simulation output are unchanged unless they opt in.

### Tests

Unit tests cover conservation, directional movement, depletion, insufficient
liquidity, malformed hops, empty routes, non-positive amounts, and atomicity.
An integration test runs the same seed twice and asserts identical balances and
statistics; another test asserts that `Depleting` changes settlement behavior
compared with `Static` for at least one topology.

---

## Issue #425 — Make NFT drop allocation deterministic for a fixed seed

**Components:** `contracts/nft-drop`, `contracts/marketplace-contract`,
`contracts/royalty-splitter`, `contracts/collection-access-control`,
`contracts/airdrop-merkle`, `contracts/token-locker`

### Problem

NFT drop allocation assigned token identifiers or randomized allocations without
a stable, seed-based rule. The same configuration and seed could produce a
different allocation, so drops, tests, and off-chain previews could not be
reproduced or verified.

### Behavior

For a fixed seed and fixed configuration, the drop allocation is fully
deterministic across runs, contract instances, and off-chain previews:

- Each drop stores an explicit `seed` in its configuration. A fixed seed and the
  same configuration always produce the same allocation order.
- Allocation uses a documented deterministic pseudo-random function over the
  seed, the drop identifier, and the allocation index. No host randomness or
  environment-dependent ordering is used.
- Minting assigns the next token identifier and its allocation from the same
  deterministic sequence. Repeated mint calls for the same seed and index cannot
  produce different results.
- Airdrop allocations in `airdrop-merkle` produce the same leaves and root for
  the same ordered allocation input and seed.
- Marketplace, royalty-splitter, collection-access-control, and token-locker
  flows that consume drop allocation results preserve the same ordering and
  ownership records.

### Interface

- Drop configuration accepts a `seed: u64` (or equivalent fixed seed value) and
  exposes a read accessor for the configured seed.
- A deterministic allocation helper maps `(seed, drop_id, index)` to the
  allocation result; it is a pure function with no mutable environment input.
- Existing configuration entry points keep their previous defaults for callers
  that do not set a seed, while explicit seed values are validated and stored.
- Mint and reveal entry points read allocation state through the deterministic
  helper.

### Invariants and errors

- **Reproducibility:** the same seed, configuration, and call sequence produce
  identical token identifiers, allocation order, and reveal mappings.
- **No partial updates:** a failed mint or allocation check leaves supply,
  balances, ownership, and allowlist state unchanged.
- **Authorization:** only configured administrators can change the seed or drop
  configuration; minting still requires the configured payment or allowlist
  authorization.
- **Replay protection:** an allocation index cannot be consumed twice.
- **Exact accounting:** payment amounts and royalty splits remain exact and are
  not affected by allocation ordering.
- Invalid seed changes after minting starts, out-of-range allocation indexes,
  and unauthorized configuration calls return explicit contract errors instead
  of silently falling back to a default seed.

### Compatibility

Existing drops without an explicit seed keep their current configuration path
and behavior. The deterministic rule applies whenever a seed is configured, and
the seed is stored in persistent contract storage so later calls use the same
value.

### Tests

Focused unit tests cover the deterministic allocation helper (same seed gives
the same result, different seeds give distinct sequences, fixed indexes are
stable), invalid seed changes, double consumption, and unauthorized callers.
Contract integration tests cover the full drop workflow: configure with a
seed, mint in order, reveal, and verify reproducible token identifiers and
ownership. Additional tests cover the affected marketplace, royalty-splitter,
collection-access-control, airdrop-merkle, and token-locker paths.

---

## Issue #439 — Define deterministic tie handling for median price aggregation

**Component:** `crates/stellar-toolkit` oracle modules

### Problem

Median aggregation had no defined behavior when the valid price set contains a
tie or an even number of observations. Different implementations could select a
different value for the same inputs, which made oracle results and validation
non-deterministic.

### Behavior

Define one externally observable tie rule for all oracle median aggregation:

1. Collect only valid, fresh prices that satisfy quorum and deviation checks.
   Invalid or stale sources are excluded explicitly.
2. Sort the remaining prices in ascending numeric order, preserving source
   identity alongside each value.
3. For an odd number of valid prices, the median is the middle value.
4. For an even number of valid prices, use the lower of the two middle values
   (the element at index `n / 2 - 1` after sorting). This is the canonical
   median tie rule for this module.
5. When multiple sources report the same middle value, the median value is that
   value; source ordering does not change the result.
6. When the lower and upper middle values differ, no averaging is performed.
   The lower middle value is returned, so integer prices are never rounded or
   truncated by division.

### Interface

- Oracle aggregation exposes a single documented median function or method used
  by the validation path.
- The function returns the median price and the count of valid prices used, or
  an explicit error when no valid price exists.
- Configuration for quorum, freshness, and bounded deviation keeps its existing
  meaning; the median tie rule applies after those filters.

### Invariants and errors

- **Determinism:** the same set of valid prices always produces the same median,
  independent of input order, map iteration order, or duplicate values.
- **No fabricated prices:** an empty valid set returns an explicit
  insufficient-valid-prices error; no zero or default price is substituted.
- **Bounded deviation:** deviation checks use the canonical median so the
  accepted set and the median cannot disagree.
- **Integer safety:** the median comparison uses saturating arithmetic where
  amounts may be large, and never divides or averages integer prices.
- **No partial state:** aggregation is read-only or atomic; a failed validation
  leaves no partial oracle state.

### Compatibility

The tie rule only defines inputs that were previously unspecified. For odd-sized
valid sets without ties, results are unchanged. Callers that already sort and
read the middle element for even sets should verify they use the same lower
middle index; this rule is now the documented contract.

### Tests

Unit tests cover:

- an odd number of prices with a unique middle value;
- an even number of prices with distinct middle values, asserting the lower
  middle value is chosen;
- duplicate middle values and reversed input ordering, asserting the same
  result;
- invalid, stale, and out-of-deviation sources being excluded before the
  median;
- an empty valid set returning an explicit error;
- large integer values near the numeric bound.

An integration test runs the oracle validation workflow with a fixed set of
sources and asserts the median and accepted set are stable across input order.

---

## Validation Checklist

- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo test -p channel-simulator` passes for #383 and #384.
- [ ] `cargo test -p stellar-toolkit` passes for #439.
- [ ] Relevant contract tests pass for #425:
  `nft-drop`, `marketplace-contract`, `royalty-splitter`,
  `collection-access-control`, `airdrop-merkle`, and `token-locker`.
- [ ] No existing public API fields or defaults are changed in a breaking way.
- [ ] Invalid inputs return actionable errors and do not leave partial state.
