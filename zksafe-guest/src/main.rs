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

/// SHA256-based identity commitment (simpler, proven to work)
fn compute_identity_seed(iss: &str, sub: &str, aud: &str, salt: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"zksafe_v1:");
    hasher.update(iss.as_bytes());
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
    // Args: [0:binary, 1:ZitadelKey, 2:ExpectedNonce, 3:ExpectedSeed, 4:Salt, 5:JWT]
    let args: Vec<String> = std::env::args().collect();
    
    if args.len() < 6 {
        panic!("Usage: guest <ZITADEL_PUBKEY> <EXPECTED_NONCE> <EXPECTED_SEED> <SALT> <JWT>");
    }

    let zitadel_pubkey_hex = &args[1];
    let expected_nonce = &args[2];
    let expected_seed_hex = &args[3];
    let salt = &args[4];
    let jwt_token = &args[5];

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
    
    // 4. COMPUTE AND VERIFY IDENTITY SEED
    let aud_str = match &payload.aud {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => arr.first().and_then(|v| v.as_str()).unwrap_or("").to_string(),
        _ => String::new(),
    };
    
    let computed_seed = compute_identity_seed(&payload.iss, &payload.sub, &aud_str, salt);
    let computed_seed_hex = hex::encode(&computed_seed);
    
    if computed_seed_hex != *expected_seed_hex {
        panic!("IDENTITY SEED MISMATCH");
    }
}
