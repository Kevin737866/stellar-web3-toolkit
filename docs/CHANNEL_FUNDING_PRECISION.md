# Channel Funding Precision

**Issue:** [#348](https://github.com/Kevin737866/stellar-web3-toolkit/issues/348) — *Reject channel funding amounts that exceed supported precision*

## Rule

Stellar encodes asset amounts as signed 64-bit integers in **stroops**, with
7 decimal places (1 unit = `10_000_000` stroops). The toolkit represents channel
amounts as `i128` for arithmetic headroom, but an amount above
`i64::MAX` stroops (`9_223_372_036_854_775_807`) cannot be represented on
chain.

The maximum supported channel amount is therefore:

```rust
pub const MAX_CHANNEL_AMOUNT: i128 = i64::MAX as i128;
```

Any funding amount or resulting channel capacity above this limit is rejected
with an explicit error. It is never truncated, wrapped, or silently clamped.

## Off-chain library (`crates/payment-channel`)

| Operation | Rule |
| --- | --- |
| `ChannelManager::create_channel` / `create_channel_with_reserve` | Each initial balance, the reserve, and their sum must be `<= MAX_CHANNEL_AMOUNT`. Otherwise `AmountExceedsPrecision { amount, max }`. No channel is stored on failure. |
| `ChannelManager::set_channel_reserve` | The reserve must be `<= MAX_CHANNEL_AMOUNT`. |
| `ChannelManager::rebalance` | The new balances and total must be `<= MAX_CHANNEL_AMOUNT`. State is checked before mutation, so a rejected rebalance is a no-op. |
| `ChannelManager::execute_payment` / `execute_payment_at` | The payment amount must be `<= MAX_CHANNEL_AMOUNT`. |
| `SignedChannelState::total` | Balances that sum above `MAX_CHANNEL_AMOUNT` are rejected with `AmountExceedsPrecision`. |

Existing errors are preserved:

* negative balances and reserves still return `InvalidState`;
* payments that do not conserve the channel total or breach the reserve keep
  their existing error variants;
* callers that never exceed the limit see no behavior change.

```rust
let error = manager
    .create_channel("alice".into(), "bob".into(), MAX_CHANNEL_AMOUNT + 1, 0, 100, 0)
    .await
    .unwrap_err();
assert!(matches!(
    error,
    PaymentChannelError::AmountExceedsPrecision { .. }
));
```

## On-chain contract (`contracts/payment-channel-contract`)

The contract exposes the same constant as `MAX_CHANNEL_AMOUNT` and rejects
out-of-range values with the existing
`PaymentChannelError::AmountExceedsMaximum` (error code `29`).

| Entry point | Rule |
| --- | --- |
| `initialize` / `initialize_with_reserve` | Each initial balance, the reserve, and their sum must be `<= MAX_CHANNEL_AMOUNT`. No storage is written on failure. |
| `set_channel_reserve` | The reserve must be `<= MAX_CHANNEL_AMOUNT`. |
| `update_state` | Each new balance must be `<= MAX_CHANNEL_AMOUNT` (the total is already conserved). |
| `create_htlc` | The HTLC amount must be `<= MAX_CHANNEL_AMOUNT`. |
| `top_up` | The top-up amount, resulting participant balance, and resulting total must be `<= MAX_CHANNEL_AMOUNT`. All checks run before any balance changes. |

Boundary behavior: `MAX_CHANNEL_AMOUNT` is accepted; `MAX_CHANNEL_AMOUNT + 1`
is rejected. If both sides fit individually but their sum exceeds the limit,
the channel is rejected too.

## Compatibility

* `MAX_CHANNEL_AMOUNT` is additive. It does not change any function signature,
  storage layout, or event shape.
* Valid channels created and operated within the 64-bit stroop range behave
  exactly as before.
* No new error discriminant was added to the contract. The library adds one new
  `PaymentChannelError::AmountExceedsPrecision` variant; exhaustive matches on
  that enum need to handle it.

## Tests

* `crates/payment-channel/src/lib.rs` — boundary creation at
  `MAX_CHANNEL_AMOUNT`, rejection of oversized initial balances and totals,
  rejected rebalance leaving state unchanged, oversized payment rejection, and
  a funding workflow test.
* `crates/payment-channel/src/signed.rs` — signed settlement total at and above
  the precision boundary.
* `contracts/payment-channel-contract/src/lib.rs` — unit tests for
  `initialize`, `initialize_with_reserve`, `top_up`, `create_htlc`,
  `update_state`, and `set_channel_reserve`.
* `contracts/payment-channel-contract/tests/funding_precision.rs` —
  integration workflow from boundary funding through payment, rejected top-up
  and HTLC, and settlement.
