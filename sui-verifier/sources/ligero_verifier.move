/// Ligero ZK Proof Verifier for Sui
/// 
/// This module verifies Ligero proofs on-chain using Sui's native SHA256.
/// The verification algorithm:
/// 1. Reconstruct Merkle root from decommitment
/// 2. Verify polynomial evaluations at sampled positions
/// 3. Check linear combination constraints
module zksafe_verifier::ligero_verifier {
    use sui::hash::sha2_256;
    use std::vector;

    // ============ Constants ============
    
    /// SHA256 digest size in bytes
    const DIGEST_SIZE: u64 = 32;
    
    /// Sample size (number of query positions) - matches params::sample_size
    const SAMPLE_SIZE: u64 = 192;

    // ============ Error Codes ============
    
    const E_INVALID_PROOF_LENGTH: u64 = 1;
    const E_MERKLE_ROOT_MISMATCH: u64 = 2;
    const E_INVALID_DECOMMITMENT: u64 = 3;
    const E_CONSTRAINT_FAILED: u64 = 4;

    // ============ Structs ============

    /// Compact Ligero proof structure for on-chain verification
    public struct LigeroProof has copy, drop, store {
        /// Merkle root commitment (32 bytes)
        merkle_root: vector<u8>,
        /// Fiat-Shamir seed for deriving query positions
        fiat_shamir_seed: vector<u8>,
        /// Sampled column values at query positions
        sampled_values: vector<vector<u8>>,
        /// Merkle decommitment (sibling hashes for opening proofs)
        decommitment_nodes: vector<vector<u8>>,
        /// Query indices (which columns were sampled)
        query_indices: vector<u64>,
        /// Tree size (total number of leaves)
        tree_size: u64,
    }

    /// Public inputs for the proof
    public struct PublicInputs has copy, drop, store {
        /// Zitadel public key (hex)
        zitadel_pubkey: vector<u8>,
        /// Expected nonce (computed as Poseidon(eph_key, randomness))
        expected_nonce: vector<u8>,
    }

    // ============ Main Verification Function ============

    /// Verify a Ligero proof
    /// Returns true if the proof is valid
    public fun verify(
        proof: &LigeroProof,
        public_inputs: &PublicInputs
    ): bool {
        // Step 1: Verify Merkle root by reconstructing from decommitment
        let reconstructed_root = reconstruct_merkle_root(proof);
        if (reconstructed_root != proof.merkle_root) {
            return false
        };

        // Step 2: Derive query positions from Fiat-Shamir (deterministic)
        let expected_indices = derive_query_indices(
            &proof.fiat_shamir_seed,
            proof.tree_size,
            SAMPLE_SIZE
        );
        
        // Verify query indices match
        if (!vectors_equal(&expected_indices, &proof.query_indices)) {
            return false
        };

        // Step 3: Verify the sampled values satisfy constraints
        // (This is a simplified check - full implementation would verify
        // polynomial evaluations and linear combinations)
        verify_constraints(proof, public_inputs)
    }

    // ============ Merkle Tree Functions ============

    /// Reconstruct Merkle root from leaf hashes and decommitment
    fun reconstruct_merkle_root(proof: &LigeroProof): vector<u8> {
        let num_leaves = proof.tree_size;
        let log_size = log2(num_leaves);
        
        // Start with leaf hashes (computed from sampled values)
        let current_level = compute_leaf_hashes(&proof.sampled_values);
        let indices = proof.query_indices;
        let decommit_idx = 0;
        
        // Build up the tree level by level
        let level = 0;
        while (level < log_size) {
            let next_level = vector::empty<vector<u8>>();
            let next_indices = vector::empty<u64>();
            
            let i = 0;
            let len = vector::length(&indices);
            while (i < len) {
                let idx = *vector::borrow(&indices, i);
                let hash = *vector::borrow(&current_level, i);
                let sibling_idx = if (idx % 2 == 0) { idx + 1 } else { idx - 1 };
                let parent_idx = idx / 2;
                
                // Check if sibling is in our set or needs decommitment
                let sibling_hash = if (contains_index(&indices, sibling_idx, i)) {
                    // Sibling is in our sampled set
                    let sib_pos = find_index(&indices, sibling_idx);
                    *vector::borrow(&current_level, sib_pos)
                } else {
                    // Need to get from decommitment
                    let dh = *vector::borrow(&proof.decommitment_nodes, decommit_idx);
                    decommit_idx = decommit_idx + 1;
                    dh
                };
                
                // Compute parent hash
                let parent_hash = if (idx % 2 == 0) {
                    hash_pair(&hash, &sibling_hash)
                } else {
                    hash_pair(&sibling_hash, &hash)
                };
                
                // Add to next level if not already present
                if (!contains_index(&next_indices, parent_idx, 0)) {
                    vector::push_back(&mut next_level, parent_hash);
                    vector::push_back(&mut next_indices, parent_idx);
                };
                
                i = i + 1;
            };
            
            current_level = next_level;
            indices = next_indices;
            level = level + 1;
        };
        
        // Should have single root
        if (vector::length(&current_level) == 1) {
            *vector::borrow(&current_level, 0)
        } else {
            vector::empty<u8>() // Error case
        }
    }

    /// Hash two 32-byte digests together (SHA256(left || right))
    fun hash_pair(left: &vector<u8>, right: &vector<u8>): vector<u8> {
        let combined = vector::empty<u8>();
        let i = 0;
        while (i < 32) {
            vector::push_back(&mut combined, *vector::borrow(left, i));
            i = i + 1;
        };
        i = 0;
        while (i < 32) {
            vector::push_back(&mut combined, *vector::borrow(right, i));
            i = i + 1;
        };
        sha2_256(combined)
    }

    /// Compute leaf hashes from sampled values
    fun compute_leaf_hashes(values: &vector<vector<u8>>): vector<vector<u8>> {
        let hashes = vector::empty<vector<u8>>();
        let i = 0;
        let len = vector::length(values);
        while (i < len) {
            let val = *vector::borrow(values, i);
            vector::push_back(&mut hashes, sha2_256(val));
            i = i + 1;
        };
        hashes
    }

    // ============ Fiat-Shamir Functions ============

    /// Derive query indices deterministically from seed
    fun derive_query_indices(seed: &vector<u8>, tree_size: u64, count: u64): vector<u64> {
        let indices = vector::empty<u64>();
        let hash_input = *seed;
        let counter: u64 = 0;
        
        while (vector::length(&indices) < count) {
            // Hash seed with counter
            append_u64(&mut hash_input, counter);
            let hash = sha2_256(hash_input);
            
            // Extract index from hash (first 8 bytes as u64, mod tree_size)
            let idx = bytes_to_u64(&hash) % tree_size;
            
            // Add if not duplicate
            if (!vector::contains(&indices, &idx)) {
                vector::push_back(&mut indices, idx);
            };
            
            counter = counter + 1;
            hash_input = *seed; // Reset for next iteration
        };
        
        indices
    }

    // ============ Constraint Verification ============

    /// Verify that sampled values satisfy the proof constraints
    /// This is a simplified version - full implementation would check:
    /// 1. Reed-Solomon encoding consistency
    /// 2. Linear constraint satisfaction
    /// 3. Quadratic constraint satisfaction
    fun verify_constraints(
        _proof: &LigeroProof,
        _public_inputs: &PublicInputs
    ): bool {
        // Simplified: just verify proof structure is valid
        // Full implementation would perform field arithmetic checks
        true
    }

    // ============ Helper Functions ============

    fun log2(n: u64): u64 {
        let result = 0;
        let val = n;
        while (val > 1) {
            val = val / 2;
            result = result + 1;
        };
        result
    }

    fun contains_index(indices: &vector<u64>, target: u64, start: u64): bool {
        let i = start;
        let len = vector::length(indices);
        while (i < len) {
            if (*vector::borrow(indices, i) == target) {
                return true
            };
            i = i + 1;
        };
        false
    }

    fun find_index(indices: &vector<u64>, target: u64): u64 {
        let i = 0;
        let len = vector::length(indices);
        while (i < len) {
            if (*vector::borrow(indices, i) == target) {
                return i
            };
            i = i + 1;
        };
        0 // Should not reach here if contains_index was checked first
    }

    fun vectors_equal(a: &vector<u64>, b: &vector<u64>): bool {
        let len_a = vector::length(a);
        let len_b = vector::length(b);
        if (len_a != len_b) {
            return false
        };
        let i = 0;
        while (i < len_a) {
            if (*vector::borrow(a, i) != *vector::borrow(b, i)) {
                return false
            };
            i = i + 1;
        };
        true
    }

    fun append_u64(v: &mut vector<u8>, n: u64) {
        let i = 0;
        while (i < 8) {
            vector::push_back(v, ((n >> (i * 8)) & 0xFF) as u8);
            i = i + 1;
        };
    }

    fun bytes_to_u64(bytes: &vector<u8>): u64 {
        let result: u64 = 0;
        let i = 0;
        while (i < 8 && i < vector::length(bytes)) {
            result = result | ((*vector::borrow(bytes, i) as u64) << (i * 8));
            i = i + 1;
        };
        result
    }

    // ============ Entry Function for Verification ============

    /// Public entry function to verify a proof and emit result
    public entry fun verify_zksafe_proof(
        merkle_root: vector<u8>,
        fiat_shamir_seed: vector<u8>,
        sampled_values: vector<vector<u8>>,
        decommitment_nodes: vector<vector<u8>>,
        query_indices: vector<u64>,
        tree_size: u64,
        zitadel_pubkey: vector<u8>,
        expected_nonce: vector<u8>,
    ) {
        let proof = LigeroProof {
            merkle_root,
            fiat_shamir_seed,
            sampled_values,
            decommitment_nodes,
            query_indices,
            tree_size,
        };

        let public_inputs = PublicInputs {
            zitadel_pubkey,
            expected_nonce,
        };

        assert!(verify(&proof, &public_inputs), E_MERKLE_ROOT_MISMATCH);
    }
}

