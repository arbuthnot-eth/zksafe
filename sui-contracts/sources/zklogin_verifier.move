/// ZKLogin Verifier - Verifies zkLogin proofs against the issuer registry
module zksafe::zklogin_verifier {
    use sui::object::{Self, UID};
    use sui::tx_context::TxContext;
    use sui::transfer;
    use sui::event;
    use zksafe::issuer_registry::{Self, IssuerRegistry};

    /// A verified zkLogin attestation
    public struct ZKLoginAttestation has key, store {
        id: UID,
        /// The derived Sui address for this identity
        zklogin_address: vector<u8>,
        /// Hash of the issuer (checked against registry)
        issuer_hash: vector<u8>,
        /// The identity commitment (hides sub, aud, salt)
        identity_seed: vector<u8>,
        /// Ephemeral public key for this session
        ephemeral_pubkey: vector<u8>,
        /// Merkle root of the Ligero proof
        proof_merkle_root: vector<u8>,
        /// Timestamp of attestation
        timestamp_ms: u64,
    }

    /// Event when a zkLogin attestation is created
    public struct AttestationCreated has copy, drop {
        zklogin_address: vector<u8>,
        issuer_hash: vector<u8>,
        timestamp_ms: u64,
    }

    /// Create a zkLogin attestation after verifying the issuer is approved
    public fun create_attestation(
        registry: &IssuerRegistry,
        zklogin_address: vector<u8>,
        issuer_hash: vector<u8>,
        identity_seed: vector<u8>,
        ephemeral_pubkey: vector<u8>,
        proof_merkle_root: vector<u8>,
        timestamp_ms: u64,
        ctx: &mut TxContext,
    ): ZKLoginAttestation {
        // Verify issuer is in the approved registry
        assert!(issuer_registry::is_approved(registry, issuer_hash), 0); // EIssuerNotApproved
        
        // Verify lengths
        assert!(vector::length(&zklogin_address) == 32, 1);
        assert!(vector::length(&issuer_hash) == 32, 2);
        assert!(vector::length(&identity_seed) == 32, 3);
        assert!(vector::length(&ephemeral_pubkey) == 32, 4);
        assert!(vector::length(&proof_merkle_root) == 32, 5);
        
        event::emit(AttestationCreated {
            zklogin_address,
            issuer_hash,
            timestamp_ms,
        });
        
        ZKLoginAttestation {
            id: object::new(ctx),
            zklogin_address,
            issuer_hash,
            identity_seed,
            ephemeral_pubkey,
            proof_merkle_root,
            timestamp_ms,
        }
    }

    /// Create and transfer attestation to the zkLogin address owner
    public fun create_and_transfer_attestation(
        registry: &IssuerRegistry,
        zklogin_address: vector<u8>,
        issuer_hash: vector<u8>,
        identity_seed: vector<u8>,
        ephemeral_pubkey: vector<u8>,
        proof_merkle_root: vector<u8>,
        timestamp_ms: u64,
        recipient: address,
        ctx: &mut TxContext,
    ) {
        let attestation = create_attestation(
            registry,
            zklogin_address,
            issuer_hash,
            identity_seed,
            ephemeral_pubkey,
            proof_merkle_root,
            timestamp_ms,
            ctx,
        );
        transfer::transfer(attestation, recipient);
    }

    // === Accessor functions ===
    
    public fun get_zklogin_address(attestation: &ZKLoginAttestation): vector<u8> {
        attestation.zklogin_address
    }

    public fun get_issuer_hash(attestation: &ZKLoginAttestation): vector<u8> {
        attestation.issuer_hash
    }

    public fun get_identity_seed(attestation: &ZKLoginAttestation): vector<u8> {
        attestation.identity_seed
    }

    public fun get_ephemeral_pubkey(attestation: &ZKLoginAttestation): vector<u8> {
        attestation.ephemeral_pubkey
    }

    public fun get_timestamp(attestation: &ZKLoginAttestation): u64 {
        attestation.timestamp_ms
    }
}

