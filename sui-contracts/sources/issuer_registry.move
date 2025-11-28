/// IssuerRegistry - Stores hashes of approved identity providers
/// 
/// Privacy: Only issuer hashes are stored, not the actual issuer URLs.
/// This allows verification without revealing which IdP a user is using.
module zksafe::issuer_registry {
    use sui::object::{Self, UID};
    use sui::tx_context::{Self, TxContext};
    use sui::transfer;
    use sui::dynamic_field;
    use sui::event;

    /// The registry object that holds approved issuer hashes
    public struct IssuerRegistry has key {
        id: UID,
        admin: address,
        issuer_count: u64,
    }

    /// Capability for admin operations
    public struct AdminCap has key, store {
        id: UID,
    }

    /// Event emitted when an issuer is added
    public struct IssuerAdded has copy, drop {
        issuer_hash: vector<u8>,
        idp_pubkey: vector<u8>,
    }

    /// Event emitted when an issuer is removed
    public struct IssuerRemoved has copy, drop {
        issuer_hash: vector<u8>,
    }

    /// Issuer entry stored as dynamic field value
    public struct IssuerEntry has store, drop {
        idp_pubkey: vector<u8>,  // EdDSA public key of the IdP
        enabled: bool,
    }

    /// Create the registry (one-time setup)
    public fun create_registry(ctx: &mut TxContext) {
        let registry = IssuerRegistry {
            id: object::new(ctx),
            admin: tx_context::sender(ctx),
            issuer_count: 0,
        };
        
        let admin_cap = AdminCap {
            id: object::new(ctx),
        };
        
        transfer::share_object(registry);
        transfer::transfer(admin_cap, tx_context::sender(ctx));
    }

    /// Add an approved issuer (admin only)
    /// issuer_hash: SHA256("zksafe_iss:" || issuer_url)
    /// idp_pubkey: The EdDSA public key of the identity provider
    public fun add_issuer(
        registry: &mut IssuerRegistry,
        _admin_cap: &AdminCap,
        issuer_hash: vector<u8>,
        idp_pubkey: vector<u8>,
        ctx: &mut TxContext,
    ) {
        assert!(tx_context::sender(ctx) == registry.admin, 0); // ENotAdmin
        assert!(vector::length(&issuer_hash) == 32, 1); // EInvalidHashLength
        assert!(vector::length(&idp_pubkey) == 32, 2); // EInvalidPubkeyLength
        
        let entry = IssuerEntry {
            idp_pubkey,
            enabled: true,
        };
        
        dynamic_field::add(&mut registry.id, issuer_hash, entry);
        registry.issuer_count = registry.issuer_count + 1;
        
        event::emit(IssuerAdded {
            issuer_hash,
            idp_pubkey,
        });
    }

    /// Check if an issuer hash is approved
    public fun is_approved(registry: &IssuerRegistry, issuer_hash: vector<u8>): bool {
        if (!dynamic_field::exists_(&registry.id, issuer_hash)) {
            return false
        };
        let entry: &IssuerEntry = dynamic_field::borrow(&registry.id, issuer_hash);
        entry.enabled
    }

    /// Get the IdP public key for an issuer hash
    public fun get_idp_pubkey(registry: &IssuerRegistry, issuer_hash: vector<u8>): vector<u8> {
        let entry: &IssuerEntry = dynamic_field::borrow(&registry.id, issuer_hash);
        entry.idp_pubkey
    }

    /// Disable an issuer (admin only) - doesn't delete, just disables
    public fun disable_issuer(
        registry: &mut IssuerRegistry,
        _admin_cap: &AdminCap,
        issuer_hash: vector<u8>,
        ctx: &mut TxContext,
    ) {
        assert!(tx_context::sender(ctx) == registry.admin, 0);
        
        let entry: &mut IssuerEntry = dynamic_field::borrow_mut(&mut registry.id, issuer_hash);
        entry.enabled = false;
        
        event::emit(IssuerRemoved { issuer_hash });
    }

    /// Get issuer count
    public fun issuer_count(registry: &IssuerRegistry): u64 {
        registry.issuer_count
    }
}

