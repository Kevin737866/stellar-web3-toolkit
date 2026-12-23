#![no_std]

//! Token-backed quadratic-conviction governance with a timelocked execution queue.

use reentrancy_guard::with_guard;
use soroban_sdk::token::TokenClient;
use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, Address, Env, String, Symbol, Val, Vec,
};

/// Quorum and threshold use basis points; `10_000` represents 100%.
pub const BPS_SCALE: u32 = 10_000;
/// Longest voting period supported by this contract.
pub const MAX_VOTING_PERIOD: u32 = 120_960;
/// Fixed-point precision for quadratic-conviction vote weight.
pub const WEIGHT_SCALE: u128 = 10_000;
/// Maximum proposal title in bytes.
pub const MAX_TITLE_BYTES: u32 = 128;
/// Maximum proposal description in bytes.
pub const MAX_DESCRIPTION_BYTES: u32 = 4_096;
/// Maximum argument count in a queued execution call.
pub const MAX_PROPOSAL_ARGS: u32 = 16;

const TTL_THRESHOLD: u32 = 100_000;
const TTL_BUMP: u32 = 300_000;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GovernanceConfig {
    pub token: Address,
    pub quorum_bps: u32,
    pub threshold_bps: u32,
    pub timelock_ledgers: u32,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposalState {
    Scheduled,
    Voting,
    AwaitingFinalization,
    Queued,
    Defeated,
    Executed,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Support {
    For,
    Against,
    Abstain,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub id: u32,
    pub proposer: Address,
    pub title: String,
    pub description: String,
    pub target: Address,
    pub method: Symbol,
    pub args: Vec<Val>,
    pub snapshot_supply: i128,
    pub start_ledger: u32,
    pub end_ledger: u32,
    pub execute_after_ledger: u32,
    pub participating_tokens: u128,
    pub votes_for: u128,
    pub votes_against: u128,
    pub votes_abstain: u128,
    pub state: ProposalState,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Config,
    ProposalCounter,
    LockedTotal,
    Proposal(u32),
    Voted(u32, Address),
    Locked(u32, Address),
}

#[contract]
pub struct Governance;

fn config(env: &Env) -> GovernanceConfig {
    let value = env
        .storage()
        .instance()
        .get(&DataKey::Config)
        .expect("governance not initialized");
    bump_instance_ttl(env);
    value
}

fn bump_instance_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_BUMP);
}

fn proposal(env: &Env, id: u32) -> Proposal {
    let key = DataKey::Proposal(id);
    let stored = env
        .storage()
        .persistent()
        .get(&key)
        .unwrap_or_else(|| panic!("proposal not found"));
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
    bump_instance_ttl(env);
    stored
}

fn store_proposal(env: &Env, value: &Proposal) {
    let key = DataKey::Proposal(value.id);
    env.storage().persistent().set(&key, value);
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
}

fn isqrt(value: u128) -> u128 {
    if value < 2 {
        return value;
    }

    let mut root = 1u128 << (128 - value.leading_zeros()).div_ceil(2);
    loop {
        let next = u128::midpoint(root, value / root);
        if next >= root {
            return root;
        }
        root = next;
    }
}

fn vote_weight(amount: i128, lock_ledgers: u32) -> u128 {
    assert!(amount > 0, "vote amount must be positive");
    assert!(
        amount <= i128::from(u64::MAX),
        "vote amount exceeds supported range"
    );
    assert!(lock_ledgers > 0, "vote lock must be positive");

    let squared = (amount as u128)
        .checked_mul(u128::from(lock_ledgers.min(MAX_VOTING_PERIOD)))
        .and_then(|value| value.checked_mul(WEIGHT_SCALE * WEIGHT_SCALE))
        .expect("vote weight overflow")
        / u128::from(MAX_VOTING_PERIOD);
    isqrt(squared)
}

fn mul_div_ceil(value: u128, multiplier: u32, denominator: u32) -> u128 {
    let denominator = u128::from(denominator);
    let multiplier = u128::from(multiplier);
    let whole = (value / denominator)
        .checked_mul(multiplier)
        .expect("threshold calculation overflow");
    let remainder = (value % denominator)
        .checked_mul(multiplier)
        .expect("threshold calculation overflow");
    whole + remainder.div_ceil(denominator)
}

fn proposal_passes(value: &Proposal, settings: &GovernanceConfig) -> bool {
    let quorum = mul_div_ceil(
        value.snapshot_supply as u128,
        settings.quorum_bps,
        BPS_SCALE,
    );
    if value.participating_tokens < quorum {
        return false;
    }

    let decisive_votes = value
        .votes_for
        .checked_add(value.votes_against)
        .expect("vote total overflow");
    if decisive_votes == 0 {
        return false;
    }

    value.votes_for >= mul_div_ceil(decisive_votes, settings.threshold_bps, BPS_SCALE)
}

#[contractimpl]
impl Governance {
    /// Configure the voting token, quorum, approval threshold and execution delay.
    pub fn initialize(
        env: Env,
        admin: Address,
        token: Address,
        quorum_bps: u32,
        threshold_bps: u32,
        timelock_ledgers: u32,
    ) {
        admin.require_auth();
        assert!(
            !env.storage().instance().has(&DataKey::Config),
            "governance already initialized"
        );
        assert!(
            (1..=BPS_SCALE).contains(&quorum_bps),
            "quorum must be between 1 and 10000 bps"
        );
        assert!(
            (1..=BPS_SCALE).contains(&threshold_bps),
            "threshold must be between 1 and 10000 bps"
        );
        assert!(
            (1..=MAX_VOTING_PERIOD).contains(&timelock_ledgers),
            "timelock is outside the supported range"
        );

        env.storage().instance().set(
            &DataKey::Config,
            &GovernanceConfig {
                token,
                quorum_bps,
                threshold_bps,
                timelock_ledgers,
            },
        );
        bump_instance_ttl(&env);
        env.events().publish(
            (symbol_short!("gov_init"), admin),
            (quorum_bps, threshold_bps, timelock_ledgers),
        );
    }

    /// Create a proposal with a bounded voting window and an on-chain call payload.
    #[allow(clippy::too_many_arguments)]
    pub fn create_proposal(
        env: Env,
        proposer: Address,
        title: String,
        description: String,
        target: Address,
        method: Symbol,
        args: Vec<Val>,
        start_ledger: u32,
        end_ledger: u32,
    ) -> u32 {
        with_guard(&env, || {
            proposer.require_auth();
            let settings = config(&env);
            assert!(!title.is_empty(), "proposal title must not be empty");
            assert!(
                title.len() <= MAX_TITLE_BYTES,
                "proposal title is too long"
            );
            assert!(
                description.len() <= MAX_DESCRIPTION_BYTES,
                "proposal description is too long"
            );
            assert!(
                args.len() <= MAX_PROPOSAL_ARGS,
                "proposal has too many execution arguments"
            );

            let current = env.ledger().sequence();
            assert!(start_ledger >= current, "proposal starts in the past");
            assert!(end_ledger > start_ledger, "invalid voting window");
            assert!(
                end_ledger - start_ledger <= MAX_VOTING_PERIOD,
                "voting period is too long"
            );
            assert!(
                end_ledger - current <= MAX_VOTING_PERIOD,
                "proposal end is too far in the future"
            );

            let supply = TokenClient::new(&env, &settings.token).total_supply();
            assert!(supply > 0, "governance token supply must be positive");

            let id = env
                .storage()
                .instance()
                .get::<_, u32>(&DataKey::ProposalCounter)
                .unwrap_or(0)
                .checked_add(1)
                .expect("proposal id overflow");
            env.storage()
                .instance()
                .set(&DataKey::ProposalCounter, &id);

            let state = if current < start_ledger {
                ProposalState::Scheduled
            } else {
                ProposalState::Voting
            };
            let value = Proposal {
                id,
                proposer: proposer.clone(),
                title,
                description,
                target,
                method,
                args,
                snapshot_supply: supply,
                start_ledger,
                end_ledger,
                execute_after_ledger: 0,
                participating_tokens: 0,
                votes_for: 0,
                votes_against: 0,
                votes_abstain: 0,
                state,
            };
            store_proposal(&env, &value);
            env.events().publish(
                (symbol_short!("proposal"), id),
                (proposer, start_ledger, end_ledger),
            );
            id
        })
    }

    /// Lock voting tokens until the voting period ends and cast one vote.
    pub fn cast_vote(
        env: Env,
        voter: Address,
        proposal_id: u32,
        support: Support,
        amount: i128,
    ) {
        with_guard(&env, || {
            voter.require_auth();
            let settings = config(&env);
            let mut value = proposal(&env, proposal_id);
            let current = env.ledger().sequence();
            assert!(
                current >= value.start_ledger && current < value.end_ledger,
                "proposal is not in its voting period"
            );
            assert!(
                matches!(value.state, ProposalState::Scheduled | ProposalState::Voting),
                "proposal does not accept votes"
            );
            assert!(
                amount > 0 && amount <= i128::from(u64::MAX),
                "vote amount is outside supported range"
            );
            let voted_key = DataKey::Voted(proposal_id, voter.clone());
            assert!(
                !env.storage().persistent().has(&voted_key),
                "voter has already voted"
            );

            let weight = vote_weight(amount, value.end_ledger - current);
            let amount_u128 = amount as u128;
            value.participating_tokens = value
                .participating_tokens
                .checked_add(amount_u128)
                .expect("participating token total overflow");
            match support {
                Support::For => {
                    value.votes_for = value
                        .votes_for
                        .checked_add(weight)
                        .expect("vote total overflow");
                }
                Support::Against => {
                    value.votes_against = value
                        .votes_against
                        .checked_add(weight)
                        .expect("vote total overflow");
                }
                Support::Abstain => {
                    value.votes_abstain = value
                        .votes_abstain
                        .checked_add(weight)
                        .expect("vote total overflow");
                }
            }
            value.state = ProposalState::Voting;
            store_proposal(&env, &value);
            env.storage().persistent().set(&voted_key, &true);
            env.storage()
                .persistent()
                .extend_ttl(&voted_key, TTL_THRESHOLD, TTL_BUMP);
            let locked_key = DataKey::Locked(proposal_id, voter.clone());
            env.storage().persistent().set(&locked_key, &amount);
            env.storage()
                .persistent()
                .extend_ttl(&locked_key, TTL_THRESHOLD, TTL_BUMP);
            let locked_total = env
                .storage()
                .instance()
                .get::<_, u128>(&DataKey::LockedTotal)
                .unwrap_or(0)
                .checked_add(amount_u128)
                .expect("locked token total overflow");
            env.storage()
                .instance()
                .set(&DataKey::LockedTotal, &locked_total);

            TokenClient::new(&env, &settings.token).transfer(
                &voter,
                &env.current_contract_address(),
                &amount,
            );
            env.events().publish(
                (symbol_short!("vote"), proposal_id),
                (voter, support, weight),
            );
        });
    }

    /// Close voting, applying token-supply quorum and conviction-weight threshold.
    pub fn finalize_proposal(env: Env, proposal_id: u32) -> ProposalState {
        with_guard(&env, || {
            let settings = config(&env);
            let mut value = proposal(&env, proposal_id);
            assert!(
                env.ledger().sequence() >= value.end_ledger,
                "voting period has not ended"
            );
            assert!(
                matches!(value.state, ProposalState::Scheduled | ProposalState::Voting),
                "proposal is already finalized"
            );

            if proposal_passes(&value, &settings) {
                value.state = ProposalState::Queued;
                value.execute_after_ledger = env
                    .ledger()
                    .sequence()
                    .checked_add(settings.timelock_ledgers)
                    .expect("execution ledger overflow");
            } else {
                value.state = ProposalState::Defeated;
            }
            store_proposal(&env, &value);
            env.events().publish(
                (symbol_short!("finalize"), proposal_id),
                (value.state, value.execute_after_ledger),
            );
            value.state
        })
    }

    /// Execute an approved proposal after its timelock; failed calls roll back the state change.
    pub fn execute_proposal(env: Env, proposal_id: u32) {
        with_guard(&env, || {
            let mut value = proposal(&env, proposal_id);
            assert!(
                value.state == ProposalState::Queued,
                "proposal is not queued"
            );
            assert!(
                env.ledger().sequence() >= value.execute_after_ledger,
                "proposal timelock has not expired"
            );

            value.state = ProposalState::Executed;
            store_proposal(&env, &value);
            let _: Val = env.invoke_contract(&value.target, &value.method, value.args.clone());
            let settings = config(&env);
            let locked_total = env
                .storage()
                .instance()
                .get::<_, u128>(&DataKey::LockedTotal)
                .unwrap_or(0);
            assert!(
                locked_total <= i128::MAX as u128,
                "locked token total exceeds supported range"
            );
            let governance_balance =
                TokenClient::new(&env, &settings.token).balance(&env.current_contract_address());
            assert!(
                governance_balance >= i128::try_from(locked_total).expect("range checked"),
                "execution may not spend escrowed vote tokens"
            );
            env.events()
                .publish((symbol_short!("executed"), proposal_id), ());
        });
    }

    /// Return locked tokens after the proposal's voting period has ended.
    pub fn withdraw_vote_tokens(env: Env, voter: Address, proposal_id: u32) {
        with_guard(&env, || {
            voter.require_auth();
            let settings = config(&env);
            let value = proposal(&env, proposal_id);
            assert!(
                env.ledger().sequence() >= value.end_ledger,
                "vote tokens remain locked until voting ends"
            );
            let key = DataKey::Locked(proposal_id, voter.clone());
            let amount: i128 = env
                .storage()
                .persistent()
                .get(&key)
                .unwrap_or_else(|| panic!("no locked vote tokens"));
            let locked_total = env
                .storage()
                .instance()
                .get::<_, u128>(&DataKey::LockedTotal)
                .unwrap_or(0)
                .checked_sub(amount as u128)
                .expect("locked token total underflow");
            env.storage()
                .instance()
                .set(&DataKey::LockedTotal, &locked_total);
            env.storage().persistent().remove(&key);
            TokenClient::new(&env, &settings.token).transfer(
                &env.current_contract_address(),
                &voter,
                &amount,
            );
        });
    }

    /// Read a proposal, including its current scheduled/voting state.
    pub fn get_proposal(env: Env, proposal_id: u32) -> Proposal {
        let mut value = proposal(&env, proposal_id);
        if matches!(value.state, ProposalState::Scheduled | ProposalState::Voting) {
            let current = env.ledger().sequence();
            value.state = if current < value.start_ledger {
                ProposalState::Scheduled
            } else if current < value.end_ledger {
                ProposalState::Voting
            } else {
                ProposalState::AwaitingFinalization
            };
        }
        value
    }

    /// Whether an address has already cast a vote on a proposal.
    pub fn has_voted(env: Env, proposal_id: u32, voter: Address) -> bool {
        bump_instance_ttl(&env);
        env.storage()
            .persistent()
            .has(&DataKey::Voted(proposal_id, voter))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger as _};
    use soroban_sdk::token::{StellarAssetClient, TokenClient};

    #[contract]
    struct ActionTarget;

    #[contracttype]
    #[derive(Clone)]
    enum TargetKey {
        Count,
    }

    #[contractimpl]
    impl ActionTarget {
        pub fn increment(env: Env) {
            let count = env
                .storage()
                .instance()
                .get::<_, u32>(&TargetKey::Count)
                .unwrap_or(0);
            env.storage()
                .instance()
                .set(&TargetKey::Count, &(count + 1));
        }

        pub fn count(env: Env) -> u32 {
            env.storage()
                .instance()
                .get(&TargetKey::Count)
                .unwrap_or(0)
        }
    }

    fn sample_proposal(env: &Env) -> Proposal {
        Proposal {
            id: 1,
            proposer: Address::generate(env),
            title: String::from_str(env, "Upgrade"),
            description: String::from_str(env, "Change a parameter"),
            target: Address::generate(env),
            method: symbol_short!("update"),
            args: Vec::new(env),
            snapshot_supply: 1_000,
            start_ledger: 1,
            end_ledger: 100,
            execute_after_ledger: 0,
            participating_tokens: 0,
            votes_for: 0,
            votes_against: 0,
            votes_abstain: 0,
            state: ProposalState::Voting,
        }
    }

    #[test]
    fn conviction_weight_is_quadratic_in_balance_and_lock_time() {
        let one = vote_weight(100, 100);
        assert_eq!(vote_weight(400, 100), one * 2);
        assert_eq!(vote_weight(100, 400), one * 2);
        assert!(vote_weight(100, 1) < one);
        assert_eq!(
            vote_weight(100, MAX_VOTING_PERIOD),
            vote_weight(100, MAX_VOTING_PERIOD + 1)
        );
    }

    #[test]
    fn quorum_uses_snapshot_supply_and_threshold_excludes_abstentions() {
        let env = Env::default();
        let mut value = sample_proposal(&env);
        let settings = GovernanceConfig {
            token: Address::generate(&env),
            quorum_bps: 5_000,
            threshold_bps: 6_000,
            timelock_ledgers: 10,
        };

        value.participating_tokens = 499;
        value.votes_for = 100;
        value.votes_against = 1;
        value.votes_abstain = 10_000;
        assert!(!proposal_passes(&value, &settings));

        value.participating_tokens = 500;
        assert!(proposal_passes(&value, &settings));
        value.votes_against = 100;
        assert!(!proposal_passes(&value, &settings));
    }

    #[test]
    fn threshold_math_does_not_overflow_at_u128_boundaries() {
        assert_eq!(mul_div_ceil(u128::MAX, BPS_SCALE, BPS_SCALE), u128::MAX);
        assert_eq!(mul_div_ceil(u128::MAX, 1, BPS_SCALE), u128::MAX.div_ceil(10_000));
    }

    #[test]
    fn token_vote_flows_through_quorum_timelock_execution_and_withdrawal() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_min_persistent_entry_ttl(1_000_000);
        env.ledger().set_max_entry_ttl(1_000_000);

        let admin = Address::generate(&env);
        let voter = Address::generate(&env);
        let token = env
            .register_stellar_asset_contract_v2(admin.clone())
            .address();
        StellarAssetClient::new(&env, &token).mint(&voter, &1_000);

        let governance_id = env.register_contract(None, Governance);
        let governance = GovernanceClient::new(&env, &governance_id);
        governance.initialize(&admin, &token, &5_000, &6_000, &10);

        let target_id = env.register_contract(None, ActionTarget);
        let current = env.ledger().sequence();
        let end = current + 5;
        let proposal_id = governance.create_proposal(
            &voter,
            &String::from_str(&env, "Increment counter"),
            &String::from_str(&env, "Exercise delayed execution"),
            &target_id,
            &symbol_short!("increment"),
            &Vec::new(&env),
            &current,
            &end,
        );
        governance.cast_vote(&voter, &proposal_id, &Support::For, &500);
        assert!(governance.has_voted(&proposal_id, &voter));
        assert!(governance.try_cast_vote(&voter, &proposal_id, &Support::For, &1).is_err());
        assert_eq!(TokenClient::new(&env, &token).balance(&governance_id), 500);

        env.ledger().set_sequence_number(end);
        assert_eq!(
            governance.finalize_proposal(&proposal_id),
            ProposalState::Queued
        );
        assert!(governance.try_execute_proposal(&proposal_id).is_err());
        env.ledger().set_sequence_number(end + 10);
        governance.execute_proposal(&proposal_id);
        assert_eq!(ActionTargetClient::new(&env, &target_id).count(), 1);
        assert_eq!(
            governance.get_proposal(&proposal_id).state,
            ProposalState::Executed
        );
        governance.withdraw_vote_tokens(&voter, &proposal_id);
        assert_eq!(TokenClient::new(&env, &token).balance(&voter), 1_000);
        assert_eq!(TokenClient::new(&env, &token).balance(&governance_id), 0);
    }
}
