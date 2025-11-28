use serde::Deserialize;
use ed25519_dalek::{VerifyingKey, Signature, Verifier};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Sha256, Digest};

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
}

#[derive(Deserialize)]
struct JwtPayload {
    iss: String,
    nonce: String,
    sub: String,
    aud: serde_json::Value,
}

fn decode_b64(input: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(input).expect("Invalid Base64")
}

/// Hash issuer to hide which IdP is being used
fn hash_issuer(iss: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"zksafe_iss:");
    hasher.update(iss.as_bytes());
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// SHA256-based identity commitment with hashed issuer
fn compute_identity_seed(iss_hash: &[u8; 32], sub: &str, aud: &str, salt: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"zksafe_v1:");
    hasher.update(iss_hash);  // Use hashed issuer
    hasher.update(b":sub:");
    hasher.update(sub.as_bytes());
    hasher.update(b":");
    hasher.update(aud.as_bytes());
    hasher.update(b":");
    hasher.update(salt.as_bytes());
    
    let result = hasher.finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&result);
    seed
}

fn main() {
    // Args: [0:binary, 1:ZitadelKey, 2:ExpectedNonce, 3:ExpectedIssHash, 4:ExpectedSeed, 5:Salt, 6:JWT]
    // 
    // Privacy model:
    // - ExpectedIssHash: PUBLIC (checked against on-chain registry)
    // - ExpectedSeed: PUBLIC (identity commitment)
    // - Salt, JWT: PRIVATE (hidden in proof)
    
    let args: Vec<String> = std::env::args().collect();
    
    if args.len() < 7 {
        panic!("Usage: guest <PUBKEY> <NONCE> <ISS_HASH> <SEED> <SALT> <JWT>");
    }

    let zitadel_pubkey_hex = &args[1];
    let expected_nonce = &args[2];
    let expected_iss_hash_hex = &args[3];
    let expected_seed_hex = &args[4];
    let salt = &args[5];
    let jwt_token = &args[6];

    // 1. PARSE JWT
    let parts: Vec<&str> = jwt_token.split('.').collect();
    if parts.len() != 3 { panic!("Invalid JWT format"); }

    let header_bytes = decode_b64(parts[0]);
    let payload_bytes = decode_b64(parts[1]);
    let signature_bytes = decode_b64(parts[2]);

    let header: JwtHeader = serde_json::from_slice(&header_bytes).expect("Bad Header");
    let payload: JwtPayload = serde_json::from_slice(&payload_bytes).expect("Bad Payload");

    if header.alg != "EdDSA" { panic!("Algorithm must be EdDSA"); }

    // 2. VERIFY JWT SIGNATURE
    let msg = format!("{}.{}", parts[0], parts[1]);
    let pk_bytes = hex::decode(zitadel_pubkey_hex).expect("Invalid Pubkey Hex");
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes[..].try_into().unwrap()).expect("Invalid Key");
    let signature = Signature::from_bytes(&signature_bytes[..].try_into().unwrap());

    verifying_key.verify(msg.as_bytes(), &signature).expect("JWT SIGNATURE INVALID");
    
    // 3. VERIFY NONCE
    if payload.nonce != *expected_nonce {
        panic!("NONCE MISMATCH");
    }
    
    // 4. COMPUTE AND VERIFY ISSUER HASH (hides which IdP)
    let computed_iss_hash = hash_issuer(&payload.iss);
    let computed_iss_hash_hex = hex::encode(&computed_iss_hash);
    
    if computed_iss_hash_hex != *expected_iss_hash_hex {
        panic!("ISSUER HASH MISMATCH - IdP not in expected set");
    }
    
    // 5. COMPUTE AND VERIFY IDENTITY SEED
    let aud_str = match &payload.aud {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => arr.first().and_then(|v| v.as_str()).unwrap_or("").to_string(),
        _ => String::new(),
    };
    
    let computed_seed = compute_identity_seed(&computed_iss_hash, &payload.sub, &aud_str, salt);
    let computed_seed_hex = hex::encode(&computed_seed);
    
    if computed_seed_hex != *expected_seed_hex {
        panic!("IDENTITY SEED MISMATCH");
    }
}
