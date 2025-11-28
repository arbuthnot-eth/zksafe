/// ZK Login Attestation Registry
/// 
/// Stores compact attestations of ZK proofs on-chain.
/// Full proofs stored off-chain, can be verified against merkle_root.
module zksafe_verifier::attestation {
    use sui::object::{Self, UID};
    use sui::tx_context::{Self, TxContext};
    use sui::transfer;
    use sui::clock::{Self, Clock};
    use sui::event;
    use sui::ed25519;
    use std::vector;

    // ============ Constants ============
    
    const E_INVALID_SIGNATURE: u64 = 1;
    const E_ATTESTATION_EXISTS: u64 = 2;
    const E_INVALID_NONCE: u64 = 3;

    // ============ Structs ============

    /// ZK Login attestation - proves user authenticated via OIDC
    public struct ZKLoginAttestation has key, store {
        id: UID,
        /// Merkle root of the Ligero proof (commitment)
        merkle_root: vector<u8>,
        /// Zitadel/IdP public key used for verification
        idp_pubkey: vector<u8>,
        /// Hash binding: Poseidon(ephemeral_key, randomness)
        nonce_binding: vector<u8>,
        /// User's ephemeral public key (session key)
        ephemeral_pubkey: vector<u8>,
        /// Unix timestamp when attestation was created
        created_at: u64,
        /// Optional: IPFS/Walrus CID for full proof
        proof_location: vector<u8>,
    }

    /// Registry of all attestations (for lookup)
    public struct AttestationRegistry has key {
        id: UID,
        /// Count of attestations
        count: u64,
    }

    // ============ Events ============

    public struct AttestationCreated has copy, drop {
        attestation_id: address,
        ephemeral_pubkey: vector<u8>,
        merkle_root: vector<u8>,
        timestamp: u64,
    }

    // ============ Init ============

    fun init(ctx: &mut TxContext) {
        let registry = AttestationRegistry {
            id: object::new(ctx),
            count: 0,
        };
        transfer::share_object(registry);
    }

    // ============ Public Functions ============

    /// Create a new ZK login attestation
    /// Called after generating a valid Ligero proof locally
    public entry fun create_attestation(
        registry: &mut AttestationRegistry,
        clock: &Clock,
        merkle_root: vector<u8>,
        idp_pubkey: vector<u8>,
        nonce_binding: vector<u8>,
        ephemeral_pubkey: vector<u8>,
        proof_location: vector<u8>,
        ctx: &mut TxContext
    ) {
        // Verify merkle_root is 32 bytes
        assert!(vector::length(&merkle_root) == 32, E_INVALID_NONCE);
        
        let timestamp = clock::timestamp_ms(clock);
        
        let attestation = ZKLoginAttestation {
            id: object::new(ctx),
            merkle_root,
            idp_pubkey,
            nonce_binding,
            ephemeral_pubkey,
            created_at: timestamp,
            proof_location,
        };

        let attestation_id = object::uid_to_address(&attestation.id);

        // Emit event
        event::emit(AttestationCreated {
            attestation_id,
            ephemeral_pubkey: attestation.ephemeral_pubkey,
            merkle_root: attestation.merkle_root,
            timestamp,
        });

        registry.count = registry.count + 1;

        // Transfer to sender (they own their attestation)
        transfer::transfer(attestation, tx_context::sender(ctx));
    }

    /// Verify an attestation matches expected values
    /// Used by contracts that want to check if a user has valid ZK login
    public fun verify_attestation(
        attestation: &ZKLoginAttestation,
        expected_idp_pubkey: vector<u8>,
        expected_ephemeral_pubkey: vector<u8>,
    ): bool {
        attestation.idp_pubkey == expected_idp_pubkey &&
        attestation.ephemeral_pubkey == expected_ephemeral_pubkey
    }

    /// Get the merkle root for off-chain proof verification
    public fun get_merkle_root(attestation: &ZKLoginAttestation): vector<u8> {
        attestation.merkle_root
    }

    /// Get the proof location (IPFS/Walrus CID)
    public fun get_proof_location(attestation: &ZKLoginAttestation): vector<u8> {
        attestation.proof_location
    }

    /// Get creation timestamp
    public fun get_created_at(attestation: &ZKLoginAttestation): u64 {
        attestation.created_at
    }

    /// Get ephemeral pubkey
    public fun get_ephemeral_pubkey(attestation: &ZKLoginAttestation): vector<u8> {
        attestation.ephemeral_pubkey
    }

    /// Check if attestation is still fresh (within time window)
    public fun is_fresh(attestation: &ZKLoginAttestation, clock: &Clock, max_age_ms: u64): bool {
        let now = clock::timestamp_ms(clock);
        let age = now - attestation.created_at;
        age <= max_age_ms
    }
}

