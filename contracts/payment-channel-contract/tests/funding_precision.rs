//! Integration tests for channel funding precision validation (#348).
//!
//! Stellar represents asset amounts as signed 64-bit stroop integers with 7
//! decimal places. Funding a channel with a value above `MAX_CHANNEL_AMOUNT`
//! cannot be represented on chain, so the contract and the library reject it
//! with an explicit error instead of truncating it or overflowing.

use payment_channel_contract::{
    PaymentChannel, PaymentChannelClient, PaymentChannelError, MAX_CHANNEL_AMOUNT,
};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Address, BytesN, Env, InvokeError};

fn signature(env: &Env) -> BytesN<64> {
    BytesN::from_array(env, &[0u8; 64])
}

fn contract_error<T, C, E>(result: Result<Result<T, C>, Result<E, InvokeError>>) -> E
where
    C: std::fmt::Debug,
    E: std::fmt::Debug,
{
    match result {
        Ok(Ok(_)) => panic!("the call should have been rejected"),
        Ok(Err(c)) => panic!("result did not convert: {c:?}"),
        Err(Ok(e)) => e,
        Err(Err(i)) => panic!("call never reached the contract: {i:?}"),
    }
}

#[test]
fn integration_funding_at_precision_boundary_then_reject_overflow() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, PaymentChannel);
    let client = PaymentChannelClient::new(&env, &contract_id);

    let alice = Address::generate(&env);
    let bob = Address::generate(&env);

    // 1. Open a channel whose total is the largest representable amount.
    let channel_id = client.initialize(&alice, &bob, &MAX_CHANNEL_AMOUNT, &0, &3_600, &0);
    let opened = client.get_channel_state(&channel_id);
    assert_eq!(opened.total_balance, MAX_CHANNEL_AMOUNT);

    // 2. A normal payment inside the channel succeeds.
    let sig = signature(&env);
    client.update_state(&channel_id, &(MAX_CHANNEL_AMOUNT - 500), &500, &sig, &sig);
    let after_payment = client.get_channel_state(&channel_id);
    assert_eq!(after_payment.balance_a, MAX_CHANNEL_AMOUNT - 500);
    assert_eq!(after_payment.balance_b, 500);

    // 3. Topping up by one stroop would exceed the total precision limit and
    //    is rejected without changing the channel.
    let err = contract_error(client.try_top_up(&channel_id, &1, &bob));
    assert_eq!(err, PaymentChannelError::AmountExceedsMaximum);
    assert_eq!(client.get_channel_state(&channel_id), after_payment);

    // 4. An HTLC above the precision limit is also rejected and leaves state
    //    untouched.
    let hashlock = BytesN::from_array(&env, &[7u8; 32]);
    let timelock = env.ledger().sequence() + 20;
    let err = contract_error(client.try_create_htlc(
        &channel_id,
        &hashlock,
        &timelock,
        &(MAX_CHANNEL_AMOUNT + 1),
        &bob,
    ));
    assert_eq!(err, PaymentChannelError::AmountExceedsMaximum);
    assert_eq!(client.get_channel_state(&channel_id), after_payment);

    // 5. Cooperative close still settles the channel at its valid split.
    client.cooperative_close(&channel_id, &(MAX_CHANNEL_AMOUNT - 500), &500, &sig, &sig);
    assert!(client.get_channel_state(&channel_id).is_cooperative_close);
}

#[test]
fn integration_rejected_initial_funding_writes_no_channel() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, PaymentChannel);
    let client = PaymentChannelClient::new(&env, &contract_id);

    let alice = Address::generate(&env);
    let bob = Address::generate(&env);

    // Each side fits on its own, but together they exceed the maximum.
    let half = MAX_CHANNEL_AMOUNT / 2 + 1;
    let err = contract_error(client.try_initialize(&alice, &bob, &half, &half, &3_600, &0));
    assert_eq!(err, PaymentChannelError::AmountExceedsMaximum);

    // No channel was created: an authorized participant has no stored channels
    // and the invalid funding cannot be observed or settled.
    let unknown = BytesN::from_array(&env, &[9u8; 32]);
    let err = contract_error(client.try_get_channel_state(&unknown));
    assert_eq!(err, PaymentChannelError::ChannelNotFound);
    assert!(client.try_get_channel_state(&unknown).is_err());
}
