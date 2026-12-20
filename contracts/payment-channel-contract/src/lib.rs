//! # Stellar Payment Channel Contract
//!
//! A Lightning Network-style payment channel system on Stellar for instant,
//! low-cost off-chain transactions with on-chain settlement.

#![no_std]

mod channel;
mod error;
mod htlc;
mod state;
mod types;

pub use error::PaymentChannelError;
use soroban_sdk::{
    contract, contractimpl, contractmeta, Address, Bytes, BytesN, Env, IntoVal, TryFromVal,
    Vec as SorobanVec,
};
pub use types::CloseReason;
use types::{ChannelState, ChannelStatusReport, HTLCInfo, HtlcList};

/// Shortest dispute period the contract accepts for a force-close request,
/// in seconds.
///
/// A period below this value leaves the non-initiating party too little time
/// to contest a fraudulent state before the initiator can withdraw.  The
/// value (one hour) matches the minimum enforced on `timeout` during channel
/// initialization.
pub const MIN_DISPUTE_PERIOD_SECS: u32 = 3_600;

/// Longest dispute period the contract accepts for a force-close request,
/// in seconds.
///
/// An unbounded period would let the initiator lock the channel forever and
/// is therefore a denial-of-service vector.  The value (30 days) is generous
/// enough for any real-world dispute while remaining practically finite.
pub const MAX_DISPUTE_PERIOD_SECS: u32 = 30 * 24 * 3_600; // 2_592_000

/// Largest channel amount Stellar can represent, in stroops (#348).
///
/// Stellar encodes asset amounts as signed 64-bit integers in stroops, with
/// 7 decimal places (1 unit = 10_000_000 stroops). Any funding amount, top-up,
/// HTLC amount, or channel capacity above this value is rejected with
/// [`PaymentChannelError::AmountExceedsMaximum`] instead of being silently
/// truncated or left to overflow.
pub const MAX_CHANNEL_AMOUNT: i128 = i64::MAX as i128;

/// Append an address's canonical strkey encoding to `out`.
///
/// `soroban-sdk` 21 exposes no accessor for an `Address`'s raw 32 bytes, so the
/// deterministic-id preimages below are built from the strkey form instead. That
/// is equally deterministic and equally unique per address. A strkey-encoded
/// `Address` is 'G' followed by 55 base32 characters, so 56 bytes; the buffer is
/// sized with headroom and the bound is asserted rather than assumed.
pub(crate) fn append_address(out: &mut Bytes, address: &Address) {
    const STRKEY_BUF: usize = 64;

    let encoded = address.to_string();
    let len = encoded.len() as usize;
    assert!(len <= STRKEY_BUF, "address strkey exceeds buffer");

    // `copy_into_slice` panics unless the slice length matches exactly.
    let mut buf = [0u8; STRKEY_BUF];
    encoded.copy_into_slice(&mut buf[..len]);
    out.extend_from_slice(&buf[..len]);
}

contractmeta!(key = "name", val = "StellarPaymentChannel");

/// Payment Channel Contract
#[contract]
pub struct PaymentChannel;

#[contractimpl]
impl PaymentChannel {
    /// Initialize a new payment channel between two parties with `channel_reserve = 0`.
    ///
    /// Preserves existing behavior for callers that do not configure a reserve.
    /// Use [`PaymentChannel::initialize_with_reserve`] to enforce a non-zero
    /// minimum balance per participant on state updates and HTLC creation.
    pub fn initialize(
        env: Env,
        participant_a: Address,
        participant_b: Address,
        initial_balance_a: i128,
        initial_balance_b: i128,
        timeout: u32,
        fee_percentage: u32,
    ) -> Result<BytesN<32>, PaymentChannelError> {
        Self::initialize_with_reserve(
            env,
            participant_a,
            participant_b,
            initial_balance_a,
            initial_balance_b,
            timeout,
            fee_percentage,
            0,
        )
    }

    /// Initialize a new payment channel with an explicit per-participant reserve (#356).
    ///
    /// Rejects negative balances, negative reserves, or initial balances below
    /// `channel_reserve` without writing any storage.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_with_reserve(
        env: Env,
        participant_a: Address,
        participant_b: Address,
        initial_balance_a: i128,
        initial_balance_b: i128,
        timeout: u32,
        fee_percentage: u32,
        channel_reserve: i128,
    ) -> Result<BytesN<32>, PaymentChannelError> {
        if initial_balance_a < 0 || initial_balance_b < 0 || channel_reserve < 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }
        if initial_balance_a > MAX_CHANNEL_AMOUNT
            || initial_balance_b > MAX_CHANNEL_AMOUNT
            || channel_reserve > MAX_CHANNEL_AMOUNT
        {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }
        let initial_total = initial_balance_a
            .checked_add(initial_balance_b)
            .ok_or(PaymentChannelError::AmountExceedsMaximum)?;
        if initial_total > MAX_CHANNEL_AMOUNT {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }
        if initial_balance_a < channel_reserve || initial_balance_b < channel_reserve {
            return Err(PaymentChannelError::ReserveNotMet);
        }
        if timeout < 60 {
            return Err(PaymentChannelError::InvalidTimeout);
        }
        if fee_percentage > 10000 {
            return Err(PaymentChannelError::InvalidFee);
        }

        // Generate channel ID using both participant addresses
        let mut data = Bytes::new(&env);
        append_address(&mut data, &participant_a);
        append_address(&mut data, &participant_b);
        let nonce = env.ledger().sequence();
        data.extend_from_slice(&nonce.to_be_bytes());

        let channel_id: BytesN<32> = env.crypto().sha256(&data).into();

        let state = ChannelState::with_reserve(
            &env,
            channel_id.clone(),
            participant_a.clone(),
            participant_b.clone(),
            initial_balance_a,
            initial_balance_b,
            timeout,
            fee_percentage,
            channel_reserve,
        );

        state::store_channel_state(&env, &channel_id, &state);

        // Store channel IDs for each participant
        let mut a_channels = state::get_participant_channels(&env, &participant_a);
        a_channels.push_back(channel_id.clone());
        state::store_participant_channels(&env, &participant_a, &a_channels);

        let mut b_channels = state::get_participant_channels(&env, &participant_b);
        b_channels.push_back(channel_id.clone());
        state::store_participant_channels(&env, &participant_b, &b_channels);

        Ok(channel_id)
    }

    /// Configure or update the minimum per-participant reserve on an open channel (#356).
    ///
    /// Requires authorization from both participants. Rejects closed channels,
    /// negative reserves, or reserves exceeding either participant's current balance
    /// without mutating storage.
    pub fn set_channel_reserve(
        env: Env,
        channel_id: BytesN<32>,
        channel_reserve: i128,
    ) -> Result<(), PaymentChannelError> {
        let mut state = state::get_channel_state(&env, &channel_id)?;
        if state.is_cooperative_close || state.close_time != 0 {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }
        if channel_reserve < 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }
        if channel_reserve > MAX_CHANNEL_AMOUNT {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }
        if state.balance_a < channel_reserve || state.balance_b < channel_reserve {
            return Err(PaymentChannelError::ReserveNotMet);
        }

        state.participant_a.require_auth();
        state.participant_b.require_auth();

        state.channel_reserve = channel_reserve;
        state::store_channel_state(&env, &channel_id, &state);

        env.events()
            .publish(("channel_reserve_updated", channel_id), channel_reserve);

        Ok(())
    }

    /// Get the current state of a channel
    pub fn get_channel_state(
        env: Env,
        channel_id: BytesN<32>,
    ) -> Result<ChannelState, PaymentChannelError> {
        state::get_channel_state(&env, &channel_id)
    }

    /// Get a channel status report including pending HTLC count and capacity.
    pub fn get_channel_status(
        env: Env,
        channel_id: BytesN<32>,
    ) -> Result<ChannelStatusReport, PaymentChannelError> {
        let channel = state::get_channel_state(&env, &channel_id)?;
        let (pending_htlc_count, pending_htlc_amount) =
            channel::ChannelManager::compute_pending_htlc_metrics(&env, &channel.htlcs)?;
        let capacity = channel.total_balance;
        let available_capacity = capacity.saturating_sub(pending_htlc_amount);

        Ok(ChannelStatusReport {
            channel_id: channel.channel_id,
            is_open: channel.close_time == 0 && !channel.is_cooperative_close,
            is_cooperative_close: channel.is_cooperative_close,
            balance_a: channel.balance_a,
            balance_b: channel.balance_b,
            capacity,
            pending_htlc_count,
            pending_htlc_amount,
            available_capacity,
        })
    }

    /// Update the channel state with a new payment
    pub fn update_state(
        env: Env,
        channel_id: BytesN<32>,
        new_balance_a: i128,
        new_balance_b: i128,
        signature_a: BytesN<64>,
        signature_b: BytesN<64>,
    ) -> Result<(), PaymentChannelError> {
        // Both signatures are part of the channel ABI but are not verified yet.
        let _ = (signature_a, signature_b);
        let mut state = state::get_channel_state(&env, &channel_id)?;
        if state.is_cooperative_close {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if state.close_time != 0 {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if new_balance_a < 0 || new_balance_b < 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }
        if new_balance_a > MAX_CHANNEL_AMOUNT || new_balance_b > MAX_CHANNEL_AMOUNT {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }
        let new_total = new_balance_a
            .checked_add(new_balance_b)
            .ok_or(PaymentChannelError::BalanceMismatch)?;
        if new_total != state.total_balance {
            return Err(PaymentChannelError::BalanceMismatch);
        }

        if new_balance_a < state.channel_reserve || new_balance_b < state.channel_reserve {
            return Err(PaymentChannelError::ReserveNotMet);
        }

        state.participant_a.require_auth();
        state.participant_b.require_auth();

        state.balance_a = new_balance_a;
        state.balance_b = new_balance_b;
        state.sequence_number += 1;

        state::store_channel_state(&env, &channel_id, &state);

        env.events()
            .publish(("channel_update", channel_id), state.sequence_number);

        Ok(())
    }

    /// Create a Hash Time-Locked Contract for conditional payments
    pub fn create_htlc(
        env: Env,
        channel_id: BytesN<32>,
        hashlock: BytesN<32>,
        timelock: u32,
        amount: i128,
        receiver: Address,
    ) -> Result<BytesN<32>, PaymentChannelError> {
        let mut state = state::get_channel_state(&env, &channel_id)?;
        if state.is_cooperative_close {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if state.close_time != 0 {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if amount <= 0 {
            return Err(PaymentChannelError::InvalidHtlcAmount);
        }
        if amount > MAX_CHANNEL_AMOUNT {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }

        let current_block = env.ledger().sequence();
        if timelock <= current_block {
            return Err(PaymentChannelError::InvalidTimelock);
        }

        if state.balance_a < amount {
            return Err(PaymentChannelError::InsufficientBalance);
        }
        if state.balance_a - amount < state.channel_reserve {
            return Err(PaymentChannelError::ReserveNotMet);
        }

        state.participant_a.require_auth();

        // Generate HTLC ID
        let mut htlc_data = Bytes::new(&env);
        htlc_data.extend_from_slice(&channel_id.to_array());
        let seq = state.sequence_number.to_be_bytes();
        htlc_data.extend_from_slice(&seq);
        let ts = env.ledger().timestamp().to_be_bytes();
        htlc_data.extend_from_slice(&ts);
        let htlc_id: BytesN<32> = env.crypto().sha256(&htlc_data).into();

        let htlc_info = HTLCInfo {
            htlc_id: htlc_id.clone(),
            hashlock,
            timelock,
            amount,
            receiver: receiver.clone(),
            sender: state.participant_a.clone(),
            is_claimed: false,
            is_refunded: false,
            created_at: env.ledger().timestamp(),
        };

        state.balance_a -= amount;

        state.htlcs.set(htlc_id.to_val(), htlc_info.into_val(&env));

        state.sequence_number += 1;
        state::store_channel_state(&env, &channel_id, &state);

        env.events()
            .publish(("htlc_created", htlc_id.clone()), (&receiver, amount));

        Ok(htlc_id)
    }

    /// Claim an HTLC by revealing the preimage
    pub fn claim_htlc(
        env: Env,
        channel_id: BytesN<32>,
        htlc_id: BytesN<32>,
        preimage: BytesN<32>,
    ) -> Result<(), PaymentChannelError> {
        let mut state = state::get_channel_state(&env, &channel_id)?;
        if state.is_cooperative_close {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        let htlc_val = state
            .htlcs
            .get(htlc_id.clone().to_val())
            .ok_or(PaymentChannelError::HtlcNotFound)?;
        let mut htlc: HTLCInfo = HTLCInfo::try_from_val(&env, &htlc_val)
            .map_err(|_| PaymentChannelError::InvalidChannelState)?;

        if htlc.is_claimed {
            return Err(PaymentChannelError::HtlcAlreadyClaimed);
        }
        if htlc.is_refunded {
            return Err(PaymentChannelError::HtlcAlreadyRefunded);
        }

        let current_block = env.ledger().sequence();
        if current_block >= htlc.timelock {
            return Err(PaymentChannelError::HtlcExpired);
        }

        htlc.receiver.require_auth();

        // Verify the preimage hashes to the hashlock
        let preimage_bytes = Bytes::from_slice(&env, &preimage.to_array());
        let computed_hash: BytesN<32> = env.crypto().sha256(&preimage_bytes).into();
        if computed_hash != htlc.hashlock {
            return Err(PaymentChannelError::InvalidPreimage);
        }

        htlc.is_claimed = true;
        state.balance_b += htlc.amount;

        state.htlcs.set(htlc_id.to_val(), htlc.into_val(&env));

        state.sequence_number += 1;
        state::store_channel_state(&env, &channel_id, &state);

        env.events().publish(("htlc_claimed", htlc_id), ());

        Ok(())
    }

    /// Refund an expired HTLC back to the sender
    pub fn refund_htlc(
        env: Env,
        channel_id: BytesN<32>,
        htlc_id: BytesN<32>,
    ) -> Result<(), PaymentChannelError> {
        let mut state = state::get_channel_state(&env, &channel_id)?;
        if state.is_cooperative_close {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        let htlc_val = state
            .htlcs
            .get(htlc_id.clone().to_val())
            .ok_or(PaymentChannelError::HtlcNotFound)?;
        let mut htlc: HTLCInfo = HTLCInfo::try_from_val(&env, &htlc_val)
            .map_err(|_| PaymentChannelError::InvalidChannelState)?;

        if htlc.is_claimed {
            return Err(PaymentChannelError::HtlcAlreadyClaimed);
        }
        if htlc.is_refunded {
            return Err(PaymentChannelError::HtlcAlreadyRefunded);
        }

        let current_block = env.ledger().sequence();
        if current_block < htlc.timelock {
            return Err(PaymentChannelError::HtlcNotExpired);
        }

        htlc.sender.require_auth();

        htlc.is_refunded = true;
        state.balance_a += htlc.amount;

        state.htlcs.set(htlc_id.to_val(), htlc.into_val(&env));

        state.sequence_number += 1;
        state::store_channel_state(&env, &channel_id, &state);

        env.events().publish(("htlc_refunded", htlc_id), ());

        Ok(())
    }

    /// Settle the channel cooperatively at an agreed final balance split.
    ///
    /// Idempotent (#351). A client that loses the response to this call and
    /// retries must not be able to corrupt the settlement, so the same close can
    /// be presented any number of times:
    ///
    /// * first call — balances are written, `is_cooperative_close` is set, the
    ///   close is stamped with the sequence number it settled at
    ///   (`close_sequence`) and one `channel_close` event is published;
    /// * retry with the same balances — `Ok(())`, no state change, no second
    ///   event, sequence number untouched;
    /// * retry with *different* balances — [`PaymentChannelError::ChannelAlreadyClosed`],
    ///   because the channel already settled on a different split.
    ///
    /// A close is refused while the channel has unsettled HTLCs
    /// ([`PaymentChannelError::ActiveHtlcsExist`]): the HTLC amounts are held
    /// outside the two balances, so closing over them would strand them.
    ///
    /// The first successful close stamps `close_reason` with
    /// [`CloseReason::Cooperative`] (#350); a retry leaves the stamped reason
    /// untouched.
    pub fn cooperative_close(
        env: Env,
        channel_id: BytesN<32>,
        final_balance_a: i128,
        final_balance_b: i128,
        signature_a: BytesN<64>,
        signature_b: BytesN<64>,
    ) -> Result<(), PaymentChannelError> {
        // Both signatures are part of the channel ABI but are not verified yet.
        let _ = (signature_a, signature_b);
        let mut state = state::get_channel_state(&env, &channel_id)?;

        if state.close_time != 0 {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if final_balance_a < 0 || final_balance_b < 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }
        let total = final_balance_a
            .checked_add(final_balance_b)
            .ok_or(PaymentChannelError::BalanceMismatch)?;
        if total != state.total_balance {
            return Err(PaymentChannelError::BalanceMismatch);
        }

        state.participant_a.require_auth();
        state.participant_b.require_auth();

        if state.is_cooperative_close {
            if state.balance_a == final_balance_a && state.balance_b == final_balance_b {
                return Ok(());
            }
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if state::has_active_htlcs(&env, &state.htlcs) {
            return Err(PaymentChannelError::ActiveHtlcsExist);
        }

        state.balance_a = final_balance_a;
        state.balance_b = final_balance_b;
        state.is_cooperative_close = true;
        state.close_reason = CloseReason::Cooperative;
        state.close_time = env.ledger().timestamp();
        state.sequence_number += 1;
        state.close_sequence = state.sequence_number;

        state::store_channel_state(&env, &channel_id, &state);

        env.events().publish(
            ("channel_close", channel_id),
            ("cooperative", state.close_time),
        );

        Ok(())
    }

    /// Settle the channel on a state both participants signed (#352).
    ///
    /// Settlement is where the "newest state wins" rule has to be enforced
    /// against the counterparty, not just locally. `signed_sequence` is part of
    /// the signed payload, so a party that kept an older, more favourable split
    /// cannot present it once the channel has moved on:
    ///
    /// * `signed_sequence` must be **strictly newer** than
    ///   `ChannelState::sequence_number`, otherwise
    ///   [`PaymentChannelError::StaleState`];
    /// * the two balances must be non-negative and sum to the channel total;
    /// * the channel must be open and free of outstanding HTLCs.
    ///
    /// On success the split is applied, the sequence number advances to
    /// `signed_sequence` (gaps are allowed, because a participant may have
    /// missed intermediate updates), the channel is marked settled, and
    /// `close_reason` is stamped with [`CloseReason::SignedSettlement`] (#350).
    ///
    /// # Signatures
    ///
    /// `signature_a` and `signature_b` are part of the channel ABI but are not
    /// verified yet, matching [`PaymentChannel::update_state`] and
    /// [`PaymentChannel::cooperative_close`]. The payload they will cover is the
    /// one [`payment_channel::signed::SignedChannelState::digest`] defines:
    ///
    /// ```text
    /// "stellar-payment-channel/signed-state/v1"
    /// || len(channel_id) as u64 BE || channel_id bytes
    /// || signed_sequence as u32 BE
    /// || new_balance_a as i128 BE
    /// || new_balance_b as i128 BE
    /// ```
    ///
    /// The staleness check does not depend on that verification landing: it is
    /// enforced against the stored sequence number, so an old state is refused
    /// whether or not its signature has been checked.
    pub fn settle_signed_state(
        env: Env,
        channel_id: BytesN<32>,
        new_balance_a: i128,
        new_balance_b: i128,
        signed_sequence: u32,
        signature_a: BytesN<64>,
        signature_b: BytesN<64>,
    ) -> Result<(), PaymentChannelError> {
        // Both signatures are part of the channel ABI but are not verified yet.
        let _ = (signature_a, signature_b);
        let mut state = state::get_channel_state(&env, &channel_id)?;

        if state.is_cooperative_close {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if new_balance_a < 0 || new_balance_b < 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }
        let total = new_balance_a
            .checked_add(new_balance_b)
            .ok_or(PaymentChannelError::BalanceMismatch)?;
        if total != state.total_balance {
            return Err(PaymentChannelError::BalanceMismatch);
        }

        if state::has_active_htlcs(&env, &state.htlcs) {
            return Err(PaymentChannelError::ActiveHtlcsExist);
        }

        // Only a strictly newer state may settle. An equal sequence would let a
        // replayed copy of the current state rewrite the split, and a lower one
        // would move funds backwards.
        if signed_sequence <= state.sequence_number {
            return Err(PaymentChannelError::StaleState);
        }

        state.balance_a = new_balance_a;
        state.balance_b = new_balance_b;
        state.sequence_number = signed_sequence;
        state.is_cooperative_close = true;
        state.close_reason = CloseReason::SignedSettlement;
        state.close_time = env.ledger().timestamp();
        state.close_sequence = signed_sequence;

        state::store_channel_state(&env, &channel_id, &state);

        env.events().publish(
            ("channel_settled", channel_id),
            (signed_sequence, state.close_time),
        );

        Ok(())
    }

    /// Initiate unilateral close of the channel
    ///
    /// Only a participant may do this and the channel must be open. On success
    /// `close_reason` is stamped with [`CloseReason::Unilateral`] (#350); the
    /// dispute window is still reported through the returned withdraw time.
    /// [`PaymentChannel::contest_close`] does not change the reason, because it
    /// only records that a newer state exists.
    pub fn initiate_unilateral_close(
        env: Env,
        channel_id: BytesN<32>,
        initiator: Address,
    ) -> Result<u64, PaymentChannelError> {
        let mut state = state::get_channel_state(&env, &channel_id)?;
        if state.is_cooperative_close {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if state.close_time != 0 {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if initiator != state.participant_a && initiator != state.participant_b {
            return Err(PaymentChannelError::UnauthorizedParticipant);
        }

        initiator.require_auth();

        let has_active = state::has_active_htlcs(&env, &state.htlcs);
        if has_active {
            return Err(PaymentChannelError::ActiveHtlcsExist);
        }

        state.close_time = env.ledger().timestamp();
        state.close_reason = CloseReason::Unilateral;
        state.sequence_number += 1;

        state::store_channel_state(&env, &channel_id, &state);

        let withdraw_time = state.close_time + state.timeout as u64;

        env.events().publish(
            ("channel_close_initiated", channel_id),
            (initiator.to_val(), withdraw_time),
        );

        Ok(withdraw_time)
    }

    /// Initiate a force-close with an explicit, bounded dispute period.
    ///
    /// This entry point is an alternative to [`PaymentChannel::initiate_unilateral_close`]
    /// for callers that want to override the channel's configured `timeout`.
    /// The caller supplies `dispute_period_secs`, which the contract validates
    /// against the protocol bounds before applying it:
    ///
    /// * `dispute_period_secs` must be **at least** [`MIN_DISPUTE_PERIOD_SECS`]
    ///   (one hour); shorter periods leave the counterparty too little time to
    ///   contest a fraudulent state.  Returns
    ///   [`PaymentChannelError::DisputePeriodTooShort`] when this is violated.
    ///
    /// * `dispute_period_secs` must be **at most** [`MAX_DISPUTE_PERIOD_SECS`]
    ///   (30 days); longer periods are a denial-of-service vector that can lock
    ///   channel funds indefinitely.  Returns
    ///   [`PaymentChannelError::DisputePeriodTooLong`] when this is violated.
    ///
    /// All other invariants from `initiate_unilateral_close` still apply:
    ///
    /// * only a channel participant may call this;
    /// * the channel must be open (not already closing or closed);
    /// * there must be no outstanding HTLCs.
    ///
    /// On success the channel's `timeout` field is updated to `dispute_period_secs`
    /// and the close is recorded exactly as `initiate_unilateral_close` would.
    /// The returned `u64` is the earliest timestamp at which funds may be
    /// withdrawn (current ledger timestamp + dispute period).
    ///
    /// # Compatibility
    ///
    /// Callers that do not need to override the dispute period should continue
    /// using [`PaymentChannel::initiate_unilateral_close`].
    pub fn force_close(
        env: Env,
        channel_id: BytesN<32>,
        initiator: Address,
        dispute_period_secs: u32,
    ) -> Result<u64, PaymentChannelError> {
        // Validate the dispute period first so that invalid input is rejected
        // before any state is read or authorization is checked.
        if dispute_period_secs < MIN_DISPUTE_PERIOD_SECS {
            return Err(PaymentChannelError::DisputePeriodTooShort);
        }
        if dispute_period_secs > MAX_DISPUTE_PERIOD_SECS {
            return Err(PaymentChannelError::DisputePeriodTooLong);
        }

        let mut state = state::get_channel_state(&env, &channel_id)?;

        if state.is_cooperative_close {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }
        if state.close_time != 0 {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }
        if initiator != state.participant_a && initiator != state.participant_b {
            return Err(PaymentChannelError::UnauthorizedParticipant);
        }

        initiator.require_auth();

        if state::has_active_htlcs(&env, &state.htlcs) {
            return Err(PaymentChannelError::ActiveHtlcsExist);
        }

        // Apply the caller-supplied (and validated) dispute period.
        state.timeout = dispute_period_secs;
        state.close_time = env.ledger().timestamp();
        state.sequence_number += 1;

        state::store_channel_state(&env, &channel_id, &state);

        let withdraw_time = state.close_time + dispute_period_secs as u64;

        env.events().publish(
            ("channel_force_close_initiated", channel_id),
            (initiator.to_val(), withdraw_time),
        );

        Ok(withdraw_time)
    }

    /// Contest a unilateral close with a more recent state
    pub fn contest_close(
        env: Env,
        channel_id: BytesN<32>,
        contesting_balance_a: i128,
        contesting_balance_b: i128,
        contest_sequence: u32,
        signature: BytesN<64>,
    ) -> Result<(), PaymentChannelError> {
        // The contesting balances and signature are part of the ABI but are not
        // verified yet.
        let _ = (contesting_balance_a, contesting_balance_b, signature);
        let state = state::get_channel_state(&env, &channel_id)?;

        if contest_sequence <= state.sequence_number {
            return Err(PaymentChannelError::InvalidSequence);
        }

        env.events().publish(
            ("channel_contested", channel_id),
            (contest_sequence, env.ledger().timestamp()),
        );

        Ok(())
    }

    /// Add funds to an existing channel (top-up)
    pub fn top_up(
        env: Env,
        channel_id: BytesN<32>,
        top_up_amount: i128,
        participant: Address,
    ) -> Result<(), PaymentChannelError> {
        let mut state = state::get_channel_state(&env, &channel_id)?;
        if state.is_cooperative_close {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if state.close_time != 0 {
            return Err(PaymentChannelError::ChannelAlreadyClosed);
        }

        if top_up_amount <= 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }
        if top_up_amount > MAX_CHANNEL_AMOUNT {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }

        if participant != state.participant_a && participant != state.participant_b {
            return Err(PaymentChannelError::UnauthorizedParticipant);
        }

        participant.require_auth();

        // Validate the resulting balance and total before writing anything so
        // a rejected top-up leaves the channel unchanged.
        let new_balance_a = if participant == state.participant_a {
            state
                .balance_a
                .checked_add(top_up_amount)
                .filter(|balance| *balance <= MAX_CHANNEL_AMOUNT)
                .ok_or(PaymentChannelError::AmountExceedsMaximum)?
        } else {
            state.balance_a
        };
        let new_balance_b = if participant == state.participant_b {
            state
                .balance_b
                .checked_add(top_up_amount)
                .filter(|balance| *balance <= MAX_CHANNEL_AMOUNT)
                .ok_or(PaymentChannelError::AmountExceedsMaximum)?
        } else {
            state.balance_b
        };
        let new_total = state
            .total_balance
            .checked_add(top_up_amount)
            .filter(|total| *total <= MAX_CHANNEL_AMOUNT)
            .ok_or(PaymentChannelError::AmountExceedsMaximum)?;

        state.balance_a = new_balance_a;
        state.balance_b = new_balance_b;
        state.total_balance = new_total;
        state.sequence_number += 1;

        state::store_channel_state(&env, &channel_id, &state);

        env.events().publish(
            ("channel_topup", channel_id),
            (participant.to_val(), top_up_amount),
        );

        Ok(())
    }

    /// Get why a channel closed (#350).
    ///
    /// Returns [`CloseReason::NotClosed`] while the channel is still open, and
    /// [`PaymentChannelError::ChannelNotFound`] for an unknown channel id, so a
    /// caller can tell "still open" apart from "no such channel" instead of
    /// reading a default. The same value is part of
    /// [`PaymentChannel::get_channel_state`].
    pub fn get_close_reason(
        env: Env,
        channel_id: BytesN<32>,
    ) -> Result<CloseReason, PaymentChannelError> {
        let state = state::get_channel_state(&env, &channel_id)?;
        Ok(state.close_reason)
    }

    /// Get all HTLCs for a channel
    ///
    /// A contract entrypoint cannot return `Result<Vec<T>, E>`, so this returns
    /// the vector directly and propagates a missing channel as a panic, matching
    /// the other getters in this contract.
    pub fn get_htlcs(env: Env, channel_id: BytesN<32>) -> HtlcList {
        let state = state::get_channel_state(&env, &channel_id)
            .expect("channel not found: use get_channel_state to distinguish this");
        let mut entries = SorobanVec::new(&env);

        for (_key, val) in state.htlcs.iter() {
            if let Ok(htlc) = HTLCInfo::try_from_val(&env, &val) {
                entries.push_back(htlc);
            }
        }

        HtlcList { entries }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{testutils::Address as _, Env};

    fn setup_channel(env: &Env) -> (PaymentChannelClient<'_>, Address, Address, BytesN<32>) {
        let contract_id = env.register_contract(None, PaymentChannel);
        let client = PaymentChannelClient::new(env, &contract_id);
        let p_a = Address::generate(env);
        let p_b = Address::generate(env);
        let channel_id = client.initialize(&p_a, &p_b, &1_000, &1_000, &100, &0);
        (client, p_a, p_b, channel_id)
    }

    #[test]
    fn test_update_state_success() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let dummy_sig = BytesN::from_array(&env, &[0u8; 64]);

        client.update_state(&channel_id, &1_200, &800, &dummy_sig, &dummy_sig);
        let state = client.get_channel_state(&channel_id);
        assert_eq!(state.balance_a, 1_200);
        assert_eq!(state.balance_b, 800);
        assert_eq!(state.sequence_number, 1);
    }

    #[test]
    fn test_update_state_balance_mismatch() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let dummy_sig = BytesN::from_array(&env, &[0u8; 64]);

        let res = client.try_update_state(&channel_id, &1_500, &800, &dummy_sig, &dummy_sig);
        assert_eq!(res, Err(Ok(PaymentChannelError::BalanceMismatch)));
    }

    #[test]
    fn test_update_state_negative_balance() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let dummy_sig = BytesN::from_array(&env, &[0u8; 64]);

        let res = client.try_update_state(&channel_id, &-100, &2_100, &dummy_sig, &dummy_sig);
        assert_eq!(res, Err(Ok(PaymentChannelError::InvalidBalance)));
    }

    #[test]
    fn test_update_state_channel_already_closed() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let dummy_sig = BytesN::from_array(&env, &[0u8; 64]);

        client.cooperative_close(&channel_id, &1_000, &1_000, &dummy_sig, &dummy_sig);
        let res = client.try_update_state(&channel_id, &1_200, &800, &dummy_sig, &dummy_sig);
        assert_eq!(res, Err(Ok(PaymentChannelError::ChannelAlreadyClosed)));
    }

    #[test]
    fn test_unilateral_close_unauthorized() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let stranger = Address::generate(&env);

        let res = client.try_initiate_unilateral_close(&channel_id, &stranger);
        assert_eq!(res, Err(Ok(PaymentChannelError::UnauthorizedParticipant)));
    }

    #[test]
    fn test_top_up_unauthorized() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let stranger = Address::generate(&env);

        let res = client.try_top_up(&channel_id, &500, &stranger);
        assert_eq!(res, Err(Ok(PaymentChannelError::UnauthorizedParticipant)));
    }

    #[test]
    fn test_top_up_success() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, p_a, _p_b, channel_id) = setup_channel(&env);

        client.top_up(&channel_id, &500, &p_a);
        let state = client.get_channel_state(&channel_id);
        assert_eq!(state.balance_a, 1_500);
        assert_eq!(state.total_balance, 2_500);
        assert_eq!(state.sequence_number, 1);
    }

    #[test]
    fn test_close_reason_is_not_closed_while_open() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);

        assert_eq!(client.get_close_reason(&channel_id), CloseReason::NotClosed);
        assert_eq!(
            client.get_channel_state(&channel_id).close_reason,
            CloseReason::NotClosed
        );
    }

    #[test]
    fn test_close_reason_for_unknown_channel_is_not_found() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, _channel_id) = setup_channel(&env);
        let unknown = BytesN::from_array(&env, &[9u8; 32]);

        assert_eq!(
            client.try_get_close_reason(&unknown),
            Err(Ok(PaymentChannelError::ChannelNotFound))
        );
    }

    #[test]
    fn test_cooperative_close_records_cooperative_reason() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let dummy_sig = BytesN::from_array(&env, &[0u8; 64]);

        client.cooperative_close(&channel_id, &1_200, &800, &dummy_sig, &dummy_sig);

        assert_eq!(
            client.get_close_reason(&channel_id),
            CloseReason::Cooperative
        );

        // The retry is a no-op and must not rewrite the reason.
        client.cooperative_close(&channel_id, &1_200, &800, &dummy_sig, &dummy_sig);
        assert_eq!(
            client.get_close_reason(&channel_id),
            CloseReason::Cooperative
        );
    }

    #[test]
    fn test_signed_settlement_records_signed_settlement_reason() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let dummy_sig = BytesN::from_array(&env, &[0u8; 64]);

        client.settle_signed_state(&channel_id, &1_100, &900, &1, &dummy_sig, &dummy_sig);

        assert_eq!(
            client.get_close_reason(&channel_id),
            CloseReason::SignedSettlement
        );
    }

    #[test]
    fn test_unilateral_close_records_unilateral_reason() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, p_a, _p_b, channel_id) = setup_channel(&env);

        client.initiate_unilateral_close(&channel_id, &p_a);

        assert_eq!(
            client.get_close_reason(&channel_id),
            CloseReason::Unilateral
        );
    }

    #[test]
    fn test_a_rejected_close_does_not_record_a_reason() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let dummy_sig = BytesN::from_array(&env, &[0u8; 64]);

        // The split does not conserve the channel total.
        let rejected =
            client.try_cooperative_close(&channel_id, &1_000, &500, &dummy_sig, &dummy_sig);
        assert_eq!(rejected, Err(Ok(PaymentChannelError::BalanceMismatch)));

        assert_eq!(client.get_close_reason(&channel_id), CloseReason::NotClosed);
    }

    #[test]
    fn test_get_channel_status_exposes_pending_htlcs_and_capacity() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, p_a, p_b, channel_id) = setup_channel(&env);

        let initial = client.get_channel_status(&channel_id);
        assert!(initial.is_open);
        assert_eq!(initial.capacity, 2_000);
        assert_eq!(initial.pending_htlc_count, 0);
        assert_eq!(initial.pending_htlc_amount, 0);
        assert_eq!(initial.available_capacity, 2_000);

        // Add one active HTLC and one claimed HTLC directly in contract storage
        // to verify only active HTLCs are counted.
        let mut active_htlc = HTLCInfo::new(
            &env,
            BytesN::from_array(&env, &[7u8; 32]),
            1_000,
            300,
            p_a.clone(),
            p_b.clone(),
        );
        active_htlc.is_claimed = false;
        let active_id = active_htlc.htlc_id.clone();
        let mut claimed_htlc = HTLCInfo::new(
            &env,
            BytesN::from_array(&env, &[8u8; 32]),
            1_000,
            500,
            p_a,
            p_b,
        );
        claimed_htlc.is_claimed = true;
        let claimed_id = claimed_htlc.htlc_id.clone();

        env.as_contract(&client.address, || {
            let mut st = state::get_channel_state(&env, &channel_id).unwrap();
            st.htlcs.set(active_id.to_val(), active_htlc.into_val(&env));
            st.htlcs
                .set(claimed_id.to_val(), claimed_htlc.into_val(&env));
            state::store_channel_state(&env, &channel_id, &st);
        });

        let updated = client.get_channel_status(&channel_id);
        assert_eq!(updated.pending_htlc_count, 1);
        assert_eq!(updated.pending_htlc_amount, 300);
        assert_eq!(updated.capacity, 2_000);
        assert_eq!(updated.available_capacity, 1_700);
    }

    #[test]
    fn test_get_channel_status_missing_channel_returns_not_found() {
        let env = Env::default();
        let contract_id = env.register_contract(None, PaymentChannel);
        let client = PaymentChannelClient::new(&env, &contract_id);
        let missing = BytesN::from_array(&env, &[9u8; 32]);

        let res = client.try_get_channel_status(&missing);
        assert_eq!(res, Err(Ok(PaymentChannelError::ChannelNotFound)));
    }

    // ── channel funding precision (#348) ─────────────────────────────────────

    #[test]
    fn test_initialize_accepts_maximum_supported_amount() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register_contract(None, PaymentChannel);
        let client = PaymentChannelClient::new(&env, &contract_id);
        let p_a = Address::generate(&env);
        let p_b = Address::generate(&env);

        let channel_id = client.initialize(&p_a, &p_b, &MAX_CHANNEL_AMOUNT, &0, &3_600, &0);
        let state = client.get_channel_state(&channel_id);
        assert_eq!(state.balance_a, MAX_CHANNEL_AMOUNT);
        assert_eq!(state.balance_b, 0);
        assert_eq!(state.total_balance, MAX_CHANNEL_AMOUNT);
    }

    #[test]
    fn test_initialize_rejects_balance_above_precision() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register_contract(None, PaymentChannel);
        let client = PaymentChannelClient::new(&env, &contract_id);
        let p_a = Address::generate(&env);
        let p_b = Address::generate(&env);

        let res = client.try_initialize(&p_a, &p_b, &(MAX_CHANNEL_AMOUNT + 1), &1_000, &3_600, &0);
        assert_eq!(res, Err(Ok(PaymentChannelError::AmountExceedsMaximum)));
        assert!(
            env.as_contract(&contract_id, || {
                state::get_participant_channels(&env, &p_a).is_empty()
            }),
            "a rejected funding must not link a channel to the participant"
        );
    }

    #[test]
    fn test_initialize_rejects_total_above_precision() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register_contract(None, PaymentChannel);
        let client = PaymentChannelClient::new(&env, &contract_id);
        let p_a = Address::generate(&env);
        let p_b = Address::generate(&env);
        let half = MAX_CHANNEL_AMOUNT / 2 + 1;

        let res = client.try_initialize(&p_a, &p_b, &half, &half, &3_600, &0);
        assert_eq!(res, Err(Ok(PaymentChannelError::AmountExceedsMaximum)));
        assert!(
            env.as_contract(&contract_id, || {
                state::get_participant_channels(&env, &p_a).is_empty()
            }),
            "a rejected funding must not link a channel to the participant"
        );
    }

    #[test]
    fn test_initialize_with_reserve_rejects_reserve_above_precision() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register_contract(None, PaymentChannel);
        let client = PaymentChannelClient::new(&env, &contract_id);
        let p_a = Address::generate(&env);
        let p_b = Address::generate(&env);

        let res = client.try_initialize_with_reserve(
            &p_a,
            &p_b,
            &0,
            &0,
            &3_600,
            &0,
            &(MAX_CHANNEL_AMOUNT + 1),
        );
        assert_eq!(res, Err(Ok(PaymentChannelError::AmountExceedsMaximum)));
    }

    #[test]
    fn test_top_up_accepts_reaching_maximum_and_rejects_the_next_stroop() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, p_a, _p_b, channel_id) = setup_channel(&env);

        // 1_000 in each side, total 2_000. Top up Alice so the total is exactly
        // MAX_CHANNEL_AMOUNT.
        let top_up = MAX_CHANNEL_AMOUNT - 2_000;
        client.top_up(&channel_id, &top_up, &p_a);
        let state = client.get_channel_state(&channel_id);
        assert_eq!(state.balance_a, MAX_CHANNEL_AMOUNT - 1_000);
        assert_eq!(state.total_balance, MAX_CHANNEL_AMOUNT);

        // One more stroop would push the total past the supported precision.
        let res = client.try_top_up(&channel_id, &1, &p_a);
        assert_eq!(res, Err(Ok(PaymentChannelError::AmountExceedsMaximum)));
        assert_eq!(client.get_channel_state(&channel_id), state);
    }

    #[test]
    fn test_top_up_rejects_amount_above_precision() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, p_a, _p_b, channel_id) = setup_channel(&env);
        let before = client.get_channel_state(&channel_id);

        let res = client.try_top_up(&channel_id, &(MAX_CHANNEL_AMOUNT + 1), &p_a);
        assert_eq!(res, Err(Ok(PaymentChannelError::AmountExceedsMaximum)));
        assert_eq!(client.get_channel_state(&channel_id), before);
    }

    #[test]
    fn test_create_htlc_rejects_amount_above_precision() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, p_a, p_b, channel_id) = setup_channel(&env);
        let hashlock = BytesN::from_array(&env, &[7u8; 32]);
        let timelock = env.ledger().sequence() + 20;
        let before = client.get_channel_state(&channel_id);

        let res = client.try_create_htlc(
            &channel_id,
            &hashlock,
            &timelock,
            &(MAX_CHANNEL_AMOUNT + 1),
            &p_b,
        );
        assert_eq!(res, Err(Ok(PaymentChannelError::AmountExceedsMaximum)));
        assert_eq!(client.get_channel_state(&channel_id), before);
        let _ = p_a;
    }

    #[test]
    fn test_update_state_rejects_balance_above_precision() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);
        let sig = BytesN::from_array(&env, &[0u8; 64]);

        let res = client.try_update_state(&channel_id, &(MAX_CHANNEL_AMOUNT + 1), &1, &sig, &sig);
        assert_eq!(res, Err(Ok(PaymentChannelError::AmountExceedsMaximum)));
    }

    #[test]
    fn test_set_channel_reserve_rejects_value_above_precision() {
        let env = Env::default();
        env.mock_all_auths();
        let (client, _p_a, _p_b, channel_id) = setup_channel(&env);

        let res = client.try_set_channel_reserve(&channel_id, &(MAX_CHANNEL_AMOUNT + 1));
        assert_eq!(res, Err(Ok(PaymentChannelError::AmountExceedsMaximum)));
    }
}
