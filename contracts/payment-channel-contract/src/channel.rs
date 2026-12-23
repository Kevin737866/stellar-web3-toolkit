//! # Payment Channel Module
//!
//! Core channel management logic for the payment channel system.

// Parts of this module are a complete API that the contract entrypoints in
// `lib.rs` do not call yet. They are kept (and exercised by tests) rather than
// deleted, so the allow is scoped to this module instead of the whole crate.
#![allow(dead_code)]

use soroban_sdk::{Address, Bytes, BytesN, Env, Map, TryFromVal, Val};

use crate::error::PaymentChannelError;
use crate::types::{ChannelConfig, ChannelState, HTLCInfo, RouteHop};

/// Channel manager for handling channel operations
pub struct ChannelManager;

impl ChannelManager {
    /// Create a new payment channel
    pub fn create_channel(
        env: &Env,
        participant_a: Address,
        participant_b: Address,
        initial_balance_a: i128,
        initial_balance_b: i128,
        timeout: u32,
        fee_percentage: u32,
    ) -> Result<ChannelState, PaymentChannelError> {
        // Validate inputs
        if initial_balance_a < 0 || initial_balance_b < 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }
        if initial_balance_a > crate::MAX_CHANNEL_AMOUNT
            || initial_balance_b > crate::MAX_CHANNEL_AMOUNT
        {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }
        let initial_total = initial_balance_a
            .checked_add(initial_balance_b)
            .ok_or(PaymentChannelError::AmountExceedsMaximum)?;
        if initial_total > crate::MAX_CHANNEL_AMOUNT {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }

        if timeout < 60 {
            return Err(PaymentChannelError::InvalidTimeout);
        }

        if fee_percentage > 10000 {
            return Err(PaymentChannelError::InvalidFee);
        }

        // Sort participants for deterministic ordering
        let (sorted_a, sorted_b) =
            Self::sort_participants(participant_a.clone(), participant_b.clone());

        // Generate channel ID
        let channel_id = Self::generate_channel_id(env, &sorted_a, &sorted_b);

        // Create channel state
        let channel = ChannelState::new(
            env,
            channel_id,
            sorted_a,
            sorted_b,
            initial_balance_a,
            initial_balance_b,
            timeout,
            fee_percentage,
        );

        // Validate channel reserves
        let config = ChannelConfig::default();
        if initial_balance_a < config.channel_reserve || initial_balance_b < config.channel_reserve
        {
            return Err(PaymentChannelError::ReserveNotMet);
        }

        Ok(channel)
    }

    /// Sort two addresses deterministically
    fn sort_participants(a: Address, b: Address) -> (Address, Address) {
        // Use string representation for ordering
        let a_str = a.to_string();
        let b_str = b.to_string();
        if a_str <= b_str {
            (a, b)
        } else {
            (b, a)
        }
    }

    /// Generate a unique channel ID
    fn generate_channel_id(
        env: &Env,
        participant_a: &Address,
        participant_b: &Address,
    ) -> BytesN<32> {
        let mut data = Bytes::new(env);
        // Serialize addresses using their internal object representation
        let a_obj = participant_a.to_object();
        let b_obj = participant_b.to_object();
        // Extract raw bytes from the address objects via storage
        env.storage().instance().set(&a_obj, &a_obj);
        env.storage().instance().set(&b_obj, &b_obj);
        // Use sequence and timestamp for uniqueness
        let seq = env.ledger().sequence();
        data.extend_from_slice(&seq.to_be_bytes());
        let ts = env.ledger().timestamp();
        data.extend_from_slice(&ts.to_be_bytes());
        // Use contract address as additional entropy
        let contract = env.current_contract_address();
        crate::append_address(&mut data, &contract);

        let hash: BytesN<32> = env.crypto().sha256(&data).into();
        hash
    }

    /// Validate that a payment is valid within this channel
    pub fn validate_payment(
        channel: &ChannelState,
        amount: i128,
        from_a: bool,
        config: &ChannelConfig,
    ) -> Result<(), PaymentChannelError> {
        // Check amount limits
        if amount < config.min_htlc_value {
            return Err(PaymentChannelError::PaymentBelowDustLimit);
        }

        if amount > config.max_htlc_value {
            return Err(PaymentChannelError::AmountExceedsMaximum);
        }

        // Check sender has sufficient balance
        if from_a && channel.balance_a < amount {
            return Err(PaymentChannelError::InsufficientBalance);
        }

        if !from_a && channel.balance_b < amount {
            return Err(PaymentChannelError::InsufficientBalance);
        }

        if config.channel_reserve < 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }

        // Check reserve is maintained (enforce whichever reserve is stricter)
        let effective_reserve = config.channel_reserve.max(channel.channel_reserve);
        if from_a && channel.balance_a - amount < effective_reserve {
            return Err(PaymentChannelError::ReserveNotMet);
        }

        if !from_a && channel.balance_b - amount < effective_reserve {
            return Err(PaymentChannelError::ReserveNotMet);
        }

        Ok(())
    }

    /// Calculate the fee for routing a payment through this channel
    pub fn calculate_fee(channel: &ChannelState, amount: i128) -> i128 {
        (amount * channel.fee_percentage as i128) / 10000
    }

    /// Calculate the fee for a multi-hop route
    pub fn calculate_route_fee(hops: &[RouteHop], amount: i128) -> i128 {
        let mut total_fee = 0i128;
        let mut remaining = amount;

        for hop in hops {
            let fee = Self::calculate_fee_from_amount(remaining, hop.fee, hop.cltv_delta);
            total_fee += fee;
            remaining += fee;
        }

        total_fee
    }

    /// Calculate fee from amount with CLTV delta consideration
    fn calculate_fee_from_amount(amount: i128, base_fee: i128, cltv_delta: u32) -> i128 {
        let proportional_fee = (amount * 100) / 10000;
        let cltv_fee = (cltv_delta as i128 * 10) / 1440;
        base_fee + proportional_fee + cltv_fee
    }

    /// Get the effective balance for sending from a specific direction
    pub fn get_send_capacity(channel: &ChannelState, from_a: bool, reserve: i128) -> i128 {
        if from_a {
            (channel.balance_a - reserve).max(0)
        } else {
            (channel.balance_b - reserve).max(0)
        }
    }

    /// Get the receive capacity for a specific direction
    pub fn get_receive_capacity(channel: &ChannelState, from_a: bool, reserve: i128) -> i128 {
        if from_a {
            (channel.balance_b - reserve).max(0)
        } else {
            (channel.balance_a - reserve).max(0)
        }
    }

    /// Check if the channel supports a payment amount
    pub fn can_support_payment(
        channel: &ChannelState,
        amount: i128,
        from_a: bool,
        reserve: i128,
    ) -> bool {
        let capacity = if from_a {
            Self::get_send_capacity(channel, true, reserve)
        } else {
            Self::get_send_capacity(channel, false, reserve)
        };

        capacity >= amount
    }

    /// Get channel age in seconds
    pub fn get_channel_age(channel: &ChannelState, current_time: u64) -> u64 {
        if channel.created_at > 0 {
            current_time - channel.created_at
        } else {
            0
        }
    }

    /// Calculate channel utilization percentage
    pub fn get_utilization(channel: &ChannelState) -> u32 {
        let max_capacity = channel.total_balance;
        let used_capacity = channel.balance_a.min(channel.balance_b);

        if max_capacity > 0 {
            ((used_capacity as u64 * 100) / max_capacity as u64) as u32
        } else {
            0
        }
    }

    /// Rebalance the channel by swapping capacities
    pub fn rebalance(channel: &mut ChannelState, amount: i128) -> Result<(), PaymentChannelError> {
        if amount < 0 {
            return Err(PaymentChannelError::InvalidBalance);
        }

        let new_a = channel
            .balance_a
            .checked_add(amount)
            .filter(|balance| *balance <= crate::MAX_CHANNEL_AMOUNT)
            .ok_or(PaymentChannelError::AmountExceedsMaximum)?;
        let new_b = channel
            .balance_b
            .checked_add(amount)
            .filter(|balance| *balance <= crate::MAX_CHANNEL_AMOUNT)
            .ok_or(PaymentChannelError::AmountExceedsMaximum)?;
        let new_total = new_a
            .checked_add(new_b)
            .filter(|total| *total <= crate::MAX_CHANNEL_AMOUNT)
            .ok_or(PaymentChannelError::AmountExceedsMaximum)?;

        channel.balance_a = new_a;
        channel.balance_b = new_b;
        channel.total_balance = new_total;
        channel.sequence_number += 1;

        Ok(())
    }

    /// Compute `(pending_htlc_count, pending_htlc_amount)` for active
    /// (unclaimed and unrefunded) HTLCs in a channel's HTLC map.
    pub fn compute_pending_htlc_metrics(
        env: &Env,
        htlcs: &Map<Val, Val>,
    ) -> Result<(u32, i128), PaymentChannelError> {
        let mut count: u32 = 0;
        let mut total_amount: i128 = 0;

        for (_, val) in htlcs.iter() {
            if let Ok(htlc) = HTLCInfo::try_from_val(env, &val) {
                if !htlc.is_claimed && !htlc.is_refunded {
                    if htlc.amount < 0 {
                        return Err(PaymentChannelError::InvalidHtlcAmount);
                    }
                    count = count
                        .checked_add(1)
                        .ok_or(PaymentChannelError::MaxHtlcsReached)?;
                    total_amount = total_amount
                        .checked_add(htlc.amount)
                        .ok_or(PaymentChannelError::InvalidHtlcAmount)?;
                }
            }
        }

        Ok((count, total_amount))
    }

    /// Get a summary of channel state for debugging/monitoring
    pub fn get_channel_summary(
        env: &Env,
        channel: &ChannelState,
    ) -> Result<ChannelSummary, PaymentChannelError> {
        let (pending_htlc_count, pending_htlc_amount) =
            Self::compute_pending_htlc_metrics(env, &channel.htlcs)?;
        Ok(ChannelSummary {
            channel_id: channel.channel_id.clone(),
            participant_a: channel.participant_a.clone(),
            participant_b: channel.participant_b.clone(),
            total_balance: channel.total_balance,
            balance_a: channel.balance_a,
            balance_b: channel.balance_b,
            utilization: Self::get_utilization(channel),
            is_open: channel.close_time == 0 && !channel.is_cooperative_close,
            num_htlcs: channel.htlcs.len(),
            pending_htlc_count,
            pending_htlc_amount,
            capacity: channel.total_balance,
        })
    }
}

/// Summary of channel state for quick overview
#[derive(Clone)]
pub struct ChannelSummary {
    pub channel_id: BytesN<32>,
    pub participant_a: Address,
    pub participant_b: Address,
    pub total_balance: i128,
    pub balance_a: i128,
    pub balance_b: i128,
    pub utilization: u32,
    pub is_open: bool,
    pub num_htlcs: u32,
    pub pending_htlc_count: u32,
    pub pending_htlc_amount: i128,
    pub capacity: i128,
}
