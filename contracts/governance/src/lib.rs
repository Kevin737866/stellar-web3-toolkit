//! Token-holder governance and treasury execution for Soroban.
//!
//! Voting power is escrowed in the contract. Creating a proposal snapshots the
//! total escrowed power, and deposits/withdrawals are disabled until every
//! active ballot is finalized, cancelled, or vetoed. This keeps individual
//! voting power consistent with the proposal snapshot without relying on
//! historical SEP-41 balance queries.
//!
//! Ballots use quadratic cost: requesting `n` votes consumes `n * n` units of
//! the voter's escrowed power. The quorum denominator is the proposal's
//! snapshot power and participation includes abstentions; the approval
//! threshold is measured against For + Against quadratic votes.
//!
//! # Proposal lifecycle
//!
//! ```text
//! Active --finalize after voting window--> Queued --timelock--> Executed
//!    |                                        |
//!    +--quorum/threshold not met--> Defeated  +--proposer cancel--> Canceled
//!    +--proposer cancel-----------> Canceled  +--vetoer veto------> Vetoed
//!    +--vetoer veto---------------> Vetoed
//! ```
//!
//! A proposal transfers a fixed amount of the configured treasury token to a
//! recipient. Governance escrow is protected even when the governance token is
//! also the treasury token.

#![no_std]

use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, token::TokenClient, Address, Env,
};

const BPS_DENOMINATOR: i128 = 10_000;
const MAX_PROPOSAL_LIFETIME: u32 = 100_000;
const TTL_THRESHOLD: u32 = 100_000;
const TTL_BUMP: u32 = 200_000;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub admin: Address,
    pub vetoer: Address,
    pub governance_token: Address,
    pub treasury_token: Address,
    pub quorum_bps: u32,
    pub approval_threshold_bps: u32,
    pub proposal_threshold: i128,
    pub voting_period: u32,
    pub timelock: u32,
    pub total_escrowed: i128,
    pub active_proposals: u32,
    pub next_proposal_id: u32,
    pub snapshot_lock_until: u32,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposalStatus {
    Active,
    Queued,
    Defeated,
    Executed,
    Canceled,
    Vetoed,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VoteChoice {
    For,
    Against,
    Abstain,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub id: u32,
    pub proposer: Address,
    pub recipient: Address,
    pub amount: i128,
    pub snapshot_power: i128,
    pub start_ledger: u32,
    pub end_ledger: u32,
    pub eta: u32,
    pub votes_for: i128,
    pub votes_against: i128,
    pub votes_abstain: i128,
    pub participating_power: i128,
    pub status: ProposalStatus,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Config,
    Escrow(Address),
    Delegate(Address),
    Proposal(u32),
    HasVoted(u32, Address),
}

#[contract]
pub struct Governance;

fn read_config(env: &Env) -> Config {
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_BUMP);
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .unwrap_or_else(|| panic!("governance is not initialized"))
}

fn write_config(env: &Env, config: &Config) {
    env.storage().instance().set(&DataKey::Config, config);
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_BUMP);
}

fn escrow_balance(env: &Env, voter: &Address) -> i128 {
    let key = DataKey::Escrow(voter.clone());
    let balance: i128 = env.storage().persistent().get(&key).unwrap_or(0);
    if balance > 0 {
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
    }
    balance
}

fn write_escrow_balance(env: &Env, voter: &Address, balance: i128) {
    let key = DataKey::Escrow(voter.clone());
    if balance == 0 {
        env.storage().persistent().remove(&key);
    } else {
        env.storage().persistent().set(&key, &balance);
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
    }
}

fn read_proposal(env: &Env, id: u32) -> Proposal {
    let key = DataKey::Proposal(id);
    let proposal: Proposal = env
        .storage()
        .persistent()
        .get(&key)
        .unwrap_or_else(|| panic!("unknown proposal"));
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
    proposal
}

fn write_proposal(env: &Env, proposal: &Proposal) {
    let key = DataKey::Proposal(proposal.id);
    env.storage().persistent().set(&key, proposal);
    env.storage()
        .persistent()
        .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
}

fn required_power(total: i128, bps: u32) -> i128 {
    let bps = i128::from(bps);
    let whole = (total / BPS_DENOMINATOR) * bps;
    let remainder = (total % BPS_DENOMINATOR) * bps;
    whole + (remainder + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR
}

fn active_proposal_done(env: &Env, config: &mut Config) {
    config.active_proposals = config
        .active_proposals
        .checked_sub(1)
        .unwrap_or_else(|| panic!("active proposal count underflow"));
    write_config(env, config);
}

fn record_vote(
    env: &Env,
    actor: &Address,
    voter: &Address,
    proposal_id: u32,
    choice: VoteChoice,
    votes: u32,
) {
    let mut proposal = read_proposal(env, proposal_id);
    assert!(
        proposal.status == ProposalStatus::Active,
        "proposal is not active"
    );
    assert!(
        env.ledger().sequence() < proposal.end_ledger,
        "voting period has ended"
    );
    assert!(votes > 0, "vote count must be positive");
    assert!(
        actor == voter
            || env
                .storage()
                .persistent()
                .get::<_, Address>(&DataKey::Delegate(voter.clone()))
                .as_ref()
                == Some(actor),
        "actor is not the voter or its delegate"
    );

    let vote_key = DataKey::HasVoted(proposal_id, voter.clone());
    assert!(
        !env.storage().persistent().has(&vote_key),
        "voter has already voted"
    );
    let power = escrow_balance(env, voter);
    let votes = i128::from(votes);
    let cost = votes * votes;
    assert!(power >= cost, "insufficient quadratic voting power");

    match choice {
        VoteChoice::For => {
            proposal.votes_for = proposal
                .votes_for
                .checked_add(votes)
                .unwrap_or_else(|| panic!("vote tally overflow"));
        }
        VoteChoice::Against => {
            proposal.votes_against = proposal
                .votes_against
                .checked_add(votes)
                .unwrap_or_else(|| panic!("vote tally overflow"));
        }
        VoteChoice::Abstain => {
            proposal.votes_abstain = proposal
                .votes_abstain
                .checked_add(votes)
                .unwrap_or_else(|| panic!("vote tally overflow"));
        }
    }
    proposal.participating_power = proposal
        .participating_power
        .checked_add(cost)
        .unwrap_or_else(|| panic!("participation tally overflow"));

    env.storage().persistent().set(&vote_key, &true);
    env.storage()
        .persistent()
        .extend_ttl(&vote_key, TTL_THRESHOLD, TTL_BUMP);
    write_proposal(env, &proposal);
    env.events().publish(
        (symbol_short!("vote"), proposal_id, voter.clone()),
        (choice, votes, cost),
    );
}

#[contractimpl]
impl Governance {
    /// One-time configuration. Both the voting period and timelock are in
    /// ledgers, and their sum may not exceed `MAX_PROPOSAL_LIFETIME`.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize(
        env: Env,
        admin: Address,
        vetoer: Address,
        governance_token: Address,
        treasury_token: Address,
        quorum_bps: u32,
        approval_threshold_bps: u32,
        proposal_threshold: i128,
        voting_period: u32,
        timelock: u32,
    ) {
        admin.require_auth();
        assert!(
            !env.storage().instance().has(&DataKey::Config),
            "already initialized"
        );
        assert!(
            (1..=10_000).contains(&quorum_bps),
            "quorum must be between 1 and 10000 bps"
        );
        assert!(
            (1..=10_000).contains(&approval_threshold_bps),
            "approval threshold must be between 1 and 10000 bps"
        );
        assert!(proposal_threshold > 0, "proposal threshold must be positive");
        assert!(voting_period > 0, "voting period must be positive");
        assert!(timelock > 0, "timelock must be positive");
        assert!(
            voting_period
                .checked_add(timelock)
                .is_some_and(|lifetime| lifetime <= MAX_PROPOSAL_LIFETIME),
            "proposal lifetime exceeds the supported maximum"
        );

        write_config(
            &env,
            &Config {
                admin,
                vetoer,
                governance_token,
                treasury_token,
                quorum_bps,
                approval_threshold_bps,
                proposal_threshold,
                voting_period,
                timelock,
                total_escrowed: 0,
                active_proposals: 0,
                next_proposal_id: 0,
                snapshot_lock_until: 0,
            },
        );
        env.events().publish((symbol_short!("init"),), ());
    }

    pub fn config(env: Env) -> Config {
        read_config(&env)
    }

    pub fn proposal(env: Env, proposal_id: u32) -> Proposal {
        read_proposal(&env, proposal_id)
    }

    pub fn voting_power(env: Env, voter: Address) -> i128 {
        escrow_balance(&env, &voter)
    }

    /// Escrows governance tokens and adds the deposited amount to voting power.
    pub fn deposit(env: Env, voter: Address, amount: i128) {
        voter.require_auth();
        let mut config = read_config(&env);
        assert!(
            env.ledger().sequence() >= config.snapshot_lock_until,
            "voting power is snapshotted"
        );
        assert!(amount > 0, "deposit must be positive");
        let balance = escrow_balance(&env, &voter)
            .checked_add(amount)
            .unwrap_or_else(|| panic!("voting power overflow"));
        config.total_escrowed = config
            .total_escrowed
            .checked_add(amount)
            .unwrap_or_else(|| panic!("total voting power overflow"));
        TokenClient::new(&env, &config.governance_token).transfer(
            &voter,
            &env.current_contract_address(),
            &amount,
        );
        write_escrow_balance(&env, &voter, balance);
        write_config(&env, &config);
        env.events()
            .publish((symbol_short!("deposit"), voter), amount);
    }

    /// Releases escrow only when no proposal is actively collecting votes.
    pub fn withdraw(env: Env, voter: Address, amount: i128) {
        voter.require_auth();
        let mut config = read_config(&env);
        assert!(
            env.ledger().sequence() >= config.snapshot_lock_until,
            "voting power is snapshotted"
        );
        assert!(amount > 0, "withdrawal must be positive");
        let balance = escrow_balance(&env, &voter);
        assert!(balance >= amount, "insufficient escrowed balance");
        write_escrow_balance(&env, &voter, balance - amount);
        config.total_escrowed -= amount;
        write_config(&env, &config);
        TokenClient::new(&env, &config.governance_token).transfer(
            &env.current_contract_address(),
            &voter,
            &amount,
        );
        env.events()
            .publish((symbol_short!("withdraw"), voter), amount);
    }

    /// Assigns or clears the voter's single delegate. The voter remains the
    /// ballot identity, so a delegate cannot count the same escrow twice.
    pub fn set_delegate(env: Env, voter: Address, delegate: Option<Address>) {
        voter.require_auth();
        if let Some(address) = delegate {
            assert!(address != voter, "cannot delegate to yourself");
            let key = DataKey::Delegate(voter.clone());
            env.storage().persistent().set(&key, &address);
            env.storage()
                .persistent()
                .extend_ttl(&key, TTL_THRESHOLD, TTL_BUMP);
            env.events()
                .publish((symbol_short!("delegate"), voter), address);
        } else {
            env.storage()
                .persistent()
                .remove(&DataKey::Delegate(voter.clone()));
            env.events()
                .publish((symbol_short!("delegate"), voter), ());
        }
    }

    /// Opens an executable treasury proposal. The proposer must hold at least
    /// the configured proposal threshold in escrow.
    pub fn propose(env: Env, proposer: Address, recipient: Address, amount: i128) -> u32 {
        proposer.require_auth();
        let mut config = read_config(&env);
        assert!(amount > 0, "proposal amount must be positive");
        assert!(
            escrow_balance(&env, &proposer) >= config.proposal_threshold,
            "proposer does not meet the proposal threshold"
        );
        let id = config.next_proposal_id;
        config.next_proposal_id = id
            .checked_add(1)
            .unwrap_or_else(|| panic!("proposal id space exhausted"));
        config.active_proposals = config
            .active_proposals
            .checked_add(1)
            .unwrap_or_else(|| panic!("active proposal count overflow"));
        let start = env.ledger().sequence();
        let end = start
            .checked_add(config.voting_period)
            .unwrap_or_else(|| panic!("voting end ledger overflow"));
        config.snapshot_lock_until = config.snapshot_lock_until.max(end);
        write_config(&env, &config);

        write_proposal(
            &env,
            &Proposal {
                id,
                proposer: proposer.clone(),
                recipient: recipient.clone(),
                amount,
                snapshot_power: config.total_escrowed,
                start_ledger: start,
                end_ledger: end,
                eta: 0,
                votes_for: 0,
                votes_against: 0,
                votes_abstain: 0,
                participating_power: 0,
                status: ProposalStatus::Active,
            },
        );
        env.events().publish(
            (symbol_short!("proposal"), symbol_short!("create"), id),
            (proposer, recipient, amount, start, end),
        );
        id
    }

    /// Casts the caller's own quadratic ballot. `votes` costs `votes²` escrow
    /// units.
    pub fn cast_vote(
        env: Env,
        voter: Address,
        proposal_id: u32,
        choice: VoteChoice,
        votes: u32,
    ) {
        voter.require_auth();
        record_vote(&env, &voter, &voter, proposal_id, choice, votes);
    }

    /// Casts a voter's ballot through its configured delegate.
    pub fn cast_vote_as_delegate(
        env: Env,
        delegate: Address,
        voter: Address,
        proposal_id: u32,
        choice: VoteChoice,
        votes: u32,
    ) {
        delegate.require_auth();
        record_vote(&env, &delegate, &voter, proposal_id, choice, votes);
    }

    /// Finalizes an ended ballot. Successful proposals enter the timelock;
    /// defeated proposals become terminal immediately.
    pub fn finalize(env: Env, proposal_id: u32) -> ProposalStatus {
        let mut config = read_config(&env);
        let mut proposal = read_proposal(&env, proposal_id);
        assert!(
            proposal.status == ProposalStatus::Active,
            "proposal is not active"
        );
        assert!(
            env.ledger().sequence() >= proposal.end_ledger,
            "voting period has not ended"
        );

        let quorum = proposal.participating_power
            >= required_power(proposal.snapshot_power, config.quorum_bps);
        let decided_votes = proposal
            .votes_for
            .checked_add(proposal.votes_against)
            .unwrap_or_else(|| panic!("vote tally overflow"));
        let approval = decided_votes > 0
            && proposal.votes_for
                >= required_power(decided_votes, config.approval_threshold_bps);
        let status = if quorum && approval {
            proposal.status = ProposalStatus::Queued;
            proposal.eta = env
                .ledger()
                .sequence()
                .checked_add(config.timelock)
                .unwrap_or_else(|| panic!("execution ledger overflow"));
            ProposalStatus::Queued
        } else {
            proposal.status = ProposalStatus::Defeated;
            ProposalStatus::Defeated
        };
        active_proposal_done(&env, &mut config);
        write_proposal(&env, &proposal);
        env.events().publish(
            (symbol_short!("proposal"), symbol_short!("final"), proposal_id),
            (status, proposal.eta, proposal.participating_power),
        );
        status
    }

    /// Executes the approved treasury transfer after the proposal timelock.
    pub fn execute(env: Env, proposal_id: u32) {
        let mut proposal = read_proposal(&env, proposal_id);
        assert!(
            proposal.status == ProposalStatus::Queued,
            "proposal is not queued"
        );
        assert!(
            env.ledger().sequence() >= proposal.eta,
            "execution timelock has not elapsed"
        );
        let config = read_config(&env);
        let token = TokenClient::new(&env, &config.treasury_token);
        let mut protected_escrow = 0;
        if config.governance_token == config.treasury_token {
            protected_escrow = config.total_escrowed;
        }
        let required_balance = protected_escrow
            .checked_add(proposal.amount)
            .unwrap_or_else(|| panic!("treasury amount overflow"));
        assert!(
            token.balance(&env.current_contract_address()) >= required_balance,
            "insufficient unencumbered treasury balance"
        );

        proposal.status = ProposalStatus::Executed;
        write_proposal(&env, &proposal);
        token.transfer(
            &env.current_contract_address(),
            &proposal.recipient,
            &proposal.amount,
        );
        env.events().publish(
            (symbol_short!("proposal"), symbol_short!("exec"), proposal_id),
            (proposal.recipient, proposal.amount),
        );
    }

    /// Allows the proposer to cancel an active or queued proposal.
    pub fn cancel(env: Env, proposal_id: u32, proposer: Address) {
        proposer.require_auth();
        let mut config = read_config(&env);
        let mut proposal = read_proposal(&env, proposal_id);
        assert!(proposal.proposer == proposer, "only the proposer may cancel");
        assert!(
            proposal.status == ProposalStatus::Active
                || proposal.status == ProposalStatus::Queued,
            "proposal cannot be canceled"
        );
        if proposal.status == ProposalStatus::Active {
            active_proposal_done(&env, &mut config);
        }
        proposal.status = ProposalStatus::Canceled;
        write_proposal(&env, &proposal);
        env.events().publish(
            (symbol_short!("proposal"), symbol_short!("cancel"), proposal_id),
            proposer,
        );
    }

    /// Allows the configured vetoer to stop an active or queued proposal.
    pub fn veto(env: Env, proposal_id: u32, vetoer: Address) {
        vetoer.require_auth();
        let mut config = read_config(&env);
        assert!(vetoer == config.vetoer, "only the vetoer may veto");
        let mut proposal = read_proposal(&env, proposal_id);
        assert!(
            proposal.status == ProposalStatus::Active
                || proposal.status == ProposalStatus::Queued,
            "proposal cannot be vetoed"
        );
        if proposal.status == ProposalStatus::Active {
            active_proposal_done(&env, &mut config);
        }
        proposal.status = ProposalStatus::Vetoed;
        write_proposal(&env, &proposal);
        env.events().publish(
            (symbol_short!("proposal"), symbol_short!("veto"), proposal_id),
            vetoer,
        );
    }
}

#[cfg(test)]
mod test {
    extern crate std;

    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger as _};
    use soroban_sdk::token::StellarAssetClient;

    struct Fixture {
        env: Env,
        vetoer: Address,
        alice: Address,
        proxy: Address,
        recipient: Address,
        token: Address,
        client: GovernanceClient<'static>,
    }

    impl Fixture {
        fn new() -> Self {
            let env = Env::default();
            env.mock_all_auths();
            env.ledger().set_min_persistent_entry_ttl(1_000_000);
            env.ledger().set_max_entry_ttl(1_000_000);
            env.ledger().set_sequence_number(1_000);
            let admin = Address::generate(&env);
            let vetoer = Address::generate(&env);
            let alice = Address::generate(&env);
            let proxy = Address::generate(&env);
            let recipient = Address::generate(&env);
            let token = env
                .register_stellar_asset_contract_v2(admin.clone())
                .address();
            let contract_id = env.register_contract(None, Governance);
            let client = GovernanceClient::new(&env, &contract_id);
            client.initialize(
                &admin,
                &vetoer,
                &token,
                &token,
                &5_000,
                &5_000,
                &100,
                &10,
                &5,
            );
            StellarAssetClient::new(&env, &token).mint(&alice, &1_000);
            client.deposit(&alice, &1_000);
            StellarAssetClient::new(&env, &token).mint(&contract_id, &500);
            Fixture {
                env,
                vetoer,
                alice,
                proxy,
                recipient,
                token,
                client,
            }
        }

        fn propose(&self) -> u32 {
            self.client.propose(&self.alice, &self.recipient, &50)
        }

        fn at(&self, ledger: u32) {
            self.env.ledger().set_sequence_number(ledger);
        }
    }

    #[test]
    fn quadratic_delegated_ballot_queues_and_executes_after_timelock() {
        let f = Fixture::new();
        f.client.set_delegate(&f.alice, &Some(f.proxy.clone()));
        let id = f.propose();
        let proposal = f.client.proposal(&id);
        assert_eq!(proposal.snapshot_power, 1_000);

        // 23 quadratic votes consume 529 of the 1,000 escrowed power.
        f.client.cast_vote_as_delegate(
            &f.proxy,
            &f.alice,
            &id,
            &VoteChoice::For,
            &23,
        );
        f.at(proposal.end_ledger);
        assert_eq!(f.client.finalize(&id), ProposalStatus::Queued);
        let eta = f.client.proposal(&id).eta;
        assert!(f.client.try_execute(&id).is_err());
        f.at(eta);
        f.client.execute(&id);

        assert_eq!(
            TokenClient::new(&f.env, &f.token).balance(&f.recipient),
            50
        );
        assert_eq!(f.client.proposal(&id).status, ProposalStatus::Executed);
    }

    #[test]
    fn quadratic_cost_prevents_overvoting_and_each_voter_votes_once() {
        let f = Fixture::new();
        let id = f.propose();
        assert!(f
            .client
            .try_cast_vote(&f.alice, &id, &VoteChoice::For, &32)
            .is_err());
        f.client
            .cast_vote(&f.alice, &id, &VoteChoice::For, &10);
        assert!(f
            .client
            .try_cast_vote(&f.alice, &id, &VoteChoice::Against, &1)
            .is_err());
    }

    #[test]
    fn active_ballots_freeze_escrow_and_proposer_can_cancel() {
        let f = Fixture::new();
        let id = f.propose();
        assert!(f.client.try_deposit(&f.alice, &1).is_err());
        assert!(f.client.try_withdraw(&f.alice, &1).is_err());

        let end = f.client.proposal(&id).end_ledger;
        f.client.cancel(&id, &f.alice);
        assert_eq!(f.client.proposal(&id).status, ProposalStatus::Canceled);
        f.at(end);
        f.client.deposit(&f.alice, &1);
        assert_eq!(f.client.voting_power(&f.alice), 1_001);
    }

    #[test]
    fn ended_ballots_release_the_snapshot_even_before_finalization() {
        let f = Fixture::new();
        let id = f.propose();
        f.at(f.client.proposal(&id).end_ledger);
        f.client.withdraw(&f.alice, &100);
        assert_eq!(f.client.voting_power(&f.alice), 900);
    }

    #[test]
    fn quorum_and_approval_threshold_are_both_required() {
        let f = Fixture::new();
        let id = f.propose();
        f.client
            .cast_vote(&f.alice, &id, &VoteChoice::Against, &23);
        f.at(f.client.proposal(&id).end_ledger);
        assert_eq!(f.client.finalize(&id), ProposalStatus::Defeated);
    }

    #[test]
    fn insufficient_participation_defeats_proposal() {
        let f = Fixture::new();
        let id = f.propose();
        f.client
            .cast_vote(&f.alice, &id, &VoteChoice::For, &10);
        f.at(f.client.proposal(&id).end_ledger);
        assert_eq!(f.client.finalize(&id), ProposalStatus::Defeated);
    }

    #[test]
    fn vetoer_can_veto_active_proposal_but_unrelated_account_cannot() {
        let f = Fixture::new();
        let id = f.propose();
        let outsider = Address::generate(&f.env);
        assert!(f.client.try_veto(&id, &outsider).is_err());
        f.client.veto(&id, &f.vetoer);
        assert_eq!(f.client.proposal(&id).status, ProposalStatus::Vetoed);
        assert_eq!(f.client.config().active_proposals, 0);
    }

    #[test]
    fn same_token_treasury_cannot_spend_voter_escrow() {
        let f = Fixture::new();
        let id = f.propose();
        f.client
            .cast_vote(&f.alice, &id, &VoteChoice::For, &23);
        f.at(f.client.proposal(&id).end_ledger);
        f.client.finalize(&id);
        f.at(f.client.proposal(&id).eta);

        // Only 500 tokens are treasury funds; escrowed voting power stays held.
        assert_eq!(
            TokenClient::new(&f.env, &f.token).balance(&f.client.address),
            1_500
        );
        f.client.execute(&id);
        assert_eq!(
            TokenClient::new(&f.env, &f.token).balance(&f.client.address),
            1_450
        );
    }
}
