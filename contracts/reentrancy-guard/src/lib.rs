#![no_std]

use soroban_sdk::{symbol_short, Env};

const GUARD_KEY: soroban_sdk::Symbol = symbol_short!("reent");

/// Run a state-changing operation while rejecting nested entry into the same
/// contract. A failed Soroban invocation rolls back the guard write as well.
pub fn with_guard<T>(env: &Env, operation: impl FnOnce() -> T) -> T {
    assert!(
        !env.storage().instance().get(&GUARD_KEY).unwrap_or(false),
        "reentrant call"
    );
    env.storage().instance().set(&GUARD_KEY, &true);
    let result = operation();
    env.storage().instance().remove(&GUARD_KEY);
    result
}

/// Whether a guarded operation is currently in progress.
pub fn is_entered(env: &Env) -> bool {
    env.storage().instance().get(&GUARD_KEY).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{contract, contractimpl, Env};

    #[contract]
    struct GuardFixture;

    #[contractimpl]
    impl GuardFixture {
        pub fn succeeds(env: Env) -> bool {
            let entered_during_call = with_guard(&env, || is_entered(&env));
            entered_during_call && !is_entered(&env)
        }

        pub fn returns_error(env: Env) -> bool {
            let result: Result<(), &str> = with_guard(&env, || Err("operation failed"));
            result == Err("operation failed") && !is_entered(&env)
        }

        pub fn nested(env: Env) {
            with_guard(&env, || with_guard(&env, || ()));
        }
    }

    #[test]
    fn guard_is_cleared_after_success_and_error_values() {
        let env = Env::default();
        let id = env.register_contract(None, GuardFixture);
        let client = GuardFixtureClient::new(&env, &id);
        assert!(client.succeeds());
        assert!(client.returns_error());
    }

    #[test]
    fn nested_guarded_calls_are_rejected() {
        let env = Env::default();
        let id = env.register_contract(None, GuardFixture);
        let client = GuardFixtureClient::new(&env, &id);
        assert!(client.try_nested().is_err());
    }
}
