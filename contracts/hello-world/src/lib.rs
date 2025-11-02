#![allow(non_snake_case)]
#![no_std]
use soroban_sdk::{contract, contracttype, contractimpl, log, Env, Symbol, String, Address, symbol_short};

// Structure to store recovery key information
#[contracttype]
#[derive(Clone)]
pub struct RecoveryKey {
    pub key_id: u64,
    pub owner: Address,
    pub encrypted_key: String,
    pub created_at: u64,
    pub is_active: bool,
}

// Structure to track vault statistics
#[contracttype]
#[derive(Clone)]
pub struct VaultStats {
    pub total_keys: u64,
    pub active_keys: u64,
    pub revoked_keys: u64,
}

// Mapping for recovery keys
#[contracttype]
pub enum KeyBook {
    Key(u64)
}

// Counter for generating unique key IDs
const KEY_COUNTER: Symbol = symbol_short!("KEY_CNT");

// Symbol for vault statistics
const VAULT_STATS: Symbol = symbol_short!("V_STATS");

#[contract]
pub struct StellarVaultContract;

#[contractimpl]
impl StellarVaultContract {

    // Function to store a new recovery key
    pub fn store_recovery_key(env: Env, owner: Address, encrypted_key: String) -> u64 {
        owner.require_auth();
        
        let mut key_counter: u64 = env.storage().instance().get(&KEY_COUNTER).unwrap_or(0);
        key_counter += 1;
        
        let timestamp = env.ledger().timestamp();
        
        let recovery_key = RecoveryKey {
            key_id: key_counter,
            owner: owner.clone(),
            encrypted_key,
            created_at: timestamp,
            is_active: true,
        };
        
        let mut stats = Self::get_vault_stats(env.clone());
        stats.total_keys += 1;
        stats.active_keys += 1;
        
        env.storage().instance().set(&KeyBook::Key(key_counter), &recovery_key);
        env.storage().instance().set(&KEY_COUNTER, &key_counter);
        env.storage().instance().set(&VAULT_STATS, &stats);
        
        env.storage().instance().extend_ttl(5000, 5000);
        
        log!(&env, "Recovery key stored with ID: {}", key_counter);
        
        key_counter
    }

    // Function to retrieve a recovery key by ID
    pub fn get_recovery_key(env: Env, key_id: u64, requester: Address) -> RecoveryKey {
        requester.require_auth();
        
        let key = KeyBook::Key(key_id);
        let recovery_key: RecoveryKey = env.storage().instance().get(&key).unwrap_or(RecoveryKey {
            key_id: 0,
            owner: requester.clone(),
            encrypted_key: String::from_str(&env, "NOT_FOUND"),
            created_at: 0,
            is_active: false,
        });
        
        if recovery_key.key_id != 0 && recovery_key.owner == requester {
            log!(&env, "Recovery key retrieved: {}", key_id);
            recovery_key
        } else {
            log!(&env, "Unauthorized access or key not found");
            panic!("Unauthorized access or key not found");
        }
    }

    // Function to revoke a recovery key
    pub fn revoke_recovery_key(env: Env, key_id: u64, owner: Address) {
        owner.require_auth();
        
        let key = KeyBook::Key(key_id);
        let mut recovery_key: RecoveryKey = env.storage().instance().get(&key).unwrap_or_else(|| {
            panic!("Key not found");
        });
        
        if recovery_key.owner != owner {
            log!(&env, "Unauthorized: Not the owner");
            panic!("Unauthorized: Not the owner");
        }
        
        if !recovery_key.is_active {
            log!(&env, "Key already revoked");
            panic!("Key already revoked");
        }
        
        recovery_key.is_active = false;
        
        let mut stats = Self::get_vault_stats(env.clone());
        stats.active_keys -= 1;
        stats.revoked_keys += 1;
        
        env.storage().instance().set(&key, &recovery_key);
        env.storage().instance().set(&VAULT_STATS, &stats);
        
        env.storage().instance().extend_ttl(5000, 5000);
        
        log!(&env, "Recovery key revoked: {}", key_id);
    }

    // Function to get vault statistics
    pub fn get_vault_stats(env: Env) -> VaultStats {
        env.storage().instance().get(&VAULT_STATS).unwrap_or(VaultStats {
            total_keys: 0,
            active_keys: 0,
            revoked_keys: 0,
        })
    }
}