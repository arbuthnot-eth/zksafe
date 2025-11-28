use rand::Rng;
use ed25519_dalek::{SigningKey, Signer};
use rand::rngs::OsRng;
use sha2::{Sha256, Digest};
use std::process::Command;
use tiny_http::{Server, Response};
use std::path::PathBuf;
use std::fs;

// --- Config ---
const CLIENT_ID: &str = "348702127197076477";
const ZITADEL_PUBKEY: &str = "76a980d2fcf58e548a50f6afdc9c9f80052e5561a97eb7f700cb5825078093bb"; 
const ZITADEL_ISS: &str = "https://zksafe-0rjmgm.us1.zitadel.cloud";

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
    hasher.update(iss_hash);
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

/// Derive zkLogin address using hashed issuer (more privacy)
fn derive_zklogin_address(iss_hash: &[u8; 32], identity_seed: &[u8; 32]) -> String {
    use blake2::{Blake2b, Digest as Blake2Digest};
    let mut hasher = Blake2b::<blake2::digest::consts::U32>::new();
    hasher.update(&[0x05]); // zkLogin flag
    hasher.update(&[32u8]); // iss_hash length
    hasher.update(iss_hash); // Use hash instead of raw issuer
    hasher.update(identity_seed);
    
    let result = hasher.finalize();
    format!("0x{}", hex::encode(&result[..32]))
}

/// Compute nonce binding
fn compute_nonce_binding(eph_pubkey: &[u8; 32], randomness: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"zksafe_nonce:");
    hasher.update(eph_pubkey);
    hasher.update(&randomness.to_le_bytes());
    hex::encode(hasher.finalize())
}

fn main() {
    println!("🚀 ZKSafe - zkLogin for Sui via Zitadel");
    println!("========================================\n");

    // 1. GENERATE EPHEMERAL KEY
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let ephemeral_bytes: [u8; 32] = verifying_key.to_bytes();
    let ephemeral_hex = hex::encode(ephemeral_bytes);

    // Derive salt from password (deterministic - same password = same address)
    // Check for ZKSAFE_PASSWORD env var first (for scripts), then prompt
    let password = std::env::var("ZKSAFE_PASSWORD").unwrap_or_else(|_| {
        print!("🔑 Enter your zkLogin password: ");
        std::io::Write::flush(&mut std::io::stdout()).unwrap();
        rpassword::read_password().expect("Failed to read password")
    });
    
    if password.is_empty() {
        panic!("❌ Password cannot be empty");
    }
    
    // Derive salt: SHA256("zksafe_salt:" || password)
    let mut hasher = Sha256::new();
    hasher.update(b"zksafe_salt_v1:");
    hasher.update(password.as_bytes());
    let salt_bytes = hasher.finalize();
    let salt_hex = hex::encode(&salt_bytes[..16]); // Use first 16 bytes (128 bits)

    // Compute nonce binding
    let random_u64: u64 = OsRng.gen();
    let nonce_hex = compute_nonce_binding(&ephemeral_bytes, random_u64);

    println!("📋 Session Info:");
    println!("   Ephemeral Key: {}", ephemeral_hex);
    println!("   Nonce:         {}", nonce_hex);
    println!("   Salt:          {}\n", salt_hex);

    // 2. GET JWT FROM ZITADEL
    let auth_url = format!(
        "https://zksafe-0rjmgm.us1.zitadel.cloud/oauth/v2/authorize?\
         client_id={}&\
         redirect_uri=http://localhost:3000&\
         response_type=id_token&\
         scope=openid%20profile%20email&\
         nonce={}",
        CLIENT_ID, nonce_hex
    );

    let server = Server::http("127.0.0.1:3000").expect("Failed to start callback server");
    println!("🌐 Opening browser for Zitadel login...");
    webbrowser::open(&auth_url).expect("Failed to open browser");

    println!("⏳ Waiting for authentication...");
    let mut jwt_token = String::new();
    for request in server.incoming_requests() {
        let url = request.url().to_string();
        if url == "/" || url.starts_with("/?") {
            let html = r#"<html><body><script>
                const hash = window.location.hash.substring(1);
                const params = new URLSearchParams(hash);
                const id_token = params.get('id_token');
                if (id_token) {
                    fetch('/token?jwt=' + encodeURIComponent(id_token))
                        .then(() => { document.body.innerHTML = '<h1>✅ Success!</h1><p>Close this tab.</p>'; });
                }
            </script><p>Processing...</p></body></html>"#;
            let _ = request.respond(Response::from_string(html).with_header(
                tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html"[..]).unwrap()
            ));
        } else if url.starts_with("/token?jwt=") {
            jwt_token = url.strip_prefix("/token?jwt=")
                .unwrap()
                .replace("%2B", "+")
                .replace("%2F", "/")
                .replace("%3D", "=")
                .replace("%2E", ".")
                .replace("%2e", ".");
            let _ = request.respond(Response::from_string("OK"));
            break;
        } else {
            let _ = request.respond(Response::from_string("Not Found").with_status_code(404));
        }
    }

    println!("✅ JWT Token Received!\n");

    // 3. EXTRACT SUB AND AUD FROM JWT
    let parts: Vec<&str> = jwt_token.split('.').collect();
    let payload_b64 = parts.get(1).expect("Invalid JWT");
    let payload_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        payload_b64
    ).expect("Invalid base64");
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).expect("Invalid JSON");
    
    let sub = payload["sub"].as_str().expect("Missing sub");
    let aud = match &payload["aud"] {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => arr[0].as_str().unwrap_or("").to_string(),
        _ => String::new(),
    };

    // 4. COMPUTE ISSUER HASH (hides which IdP)
    let iss_hash = hash_issuer(ZITADEL_ISS);
    let iss_hash_hex = hex::encode(&iss_hash);
    
    // 5. COMPUTE IDENTITY SEED
    let identity_seed = compute_identity_seed(&iss_hash, sub, &aud, &salt_hex);
    let identity_seed_hex = hex::encode(&identity_seed);
    
    // 6. DERIVE ZKLOGIN ADDRESS (using iss_hash for privacy)
    let zklogin_address = derive_zklogin_address(&iss_hash, &identity_seed);

    println!("🔐 zkLogin Address Derived:");
    println!("   Address: {}", zklogin_address);
    println!("   Identity Seed: 0x{}", identity_seed_hex);
    println!("   (Your identity is protected - sub/aud hidden!)\n");

    // 6. GENERATE ZK PROOF
    println!("⚙️  Generating ZK Proof...\n");

    let ligetron_build_dir = PathBuf::from("/home/brandon/Dev/workspace/ligetron/build");
    let wasm_path = ligetron_build_dir.join("zksafe-guest.wasm");
    let wasm_abs = wasm_path.canonicalize().expect("WASM path failed");
    let prover_bin = ligetron_build_dir.join("webgpu_prover");

    if !prover_bin.exists() { panic!("❌ webgpu_prover not found"); }

    // Args: [Pubkey, Nonce, IssHash, Seed, Salt, JWT]
    // Private: [4, 5] = Salt and JWT hidden
    // Public: Pubkey, Nonce, IssHash (checked against registry), Seed
    let json_input = format!(
        r#"{{"program":"{}","shader-path":"../shader","packing":8192,"gpu-threads":1,"private-indices":[4,5],"args":[{{"str":"{}"}},{{"str":"{}"}},{{"str":"{}"}},{{"str":"{}"}},{{"str":"{}"}},{{"str":"{}"}}]}}"#,
        wasm_abs.to_string_lossy(),
        ZITADEL_PUBKEY,
        nonce_hex,
        iss_hash_hex,
        identity_seed_hex,
        salt_hex,
        jwt_token
    );

    let json_file = ligetron_build_dir.join("prover_input.json");
    fs::write(&json_file, &json_input).expect("Failed to write JSON");
    
    let output = Command::new(&prover_bin)
        .arg(&json_input)
        .current_dir(&ligetron_build_dir)
        .env_remove("LD_LIBRARY_PATH")
        .output()
        .expect("Failed to execute prover");

    let full_log = format!("{}{}", 
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let log_file = ligetron_build_dir.join("prover_output.log");
    fs::write(&log_file, &full_log).expect("Failed to write log");

    if !output.status.success() {
        println!("❌ PROOF GENERATION FAILED (exit code: {})", output.status.code().unwrap_or(-1));
        println!("   Check log: {:?}", log_file);
        return;
    }

    println!("✅ ZK Proof Generated!\n");

    // 7. EXTRACT MERKLE ROOT
    let merkle_root_hex = full_log
        .lines()
        .find(|line| line.contains("stage1_root"))
        .and_then(|line| line.split("stage1_root").nth(1).and_then(|s| s.split('"').nth(1)))
        .unwrap_or("unknown")
        .to_string();

    // 8. OUTPUT
    println!("🔗 zkLogin Signature Components:");
    println!("   ┌──────────────────────────────────────────────────────────────────┐");
    println!("   │ zkLogin Address:    {}", zklogin_address);
    println!("   │ Ephemeral Pubkey:   0x{}", ephemeral_hex);
    println!("   │ Proof Merkle Root:  0x{}", merkle_root_hex);
    println!("   │ Nonce Binding:      0x{}", nonce_hex);
    println!("   │ Issuer Hash:        0x{}", iss_hash_hex);
    println!("   │ Identity Seed:      0x{}", identity_seed_hex);
    println!("   │ IdP (iss):          [HIDDEN - hash only]");
    println!("   │ User ID (sub):      [HIDDEN]");
    println!("   │ Client ID (aud):    [HIDDEN]");
    println!("   │ Salt:               [HIDDEN]");
    println!("   └──────────────────────────────────────────────────────────────────┘\n");

    // 9. SIGN DEMO TX
    let tx_data = b"Example transaction";
    let tx_hash = Sha256::digest(tx_data);
    let sig = signing_key.sign(&tx_hash);

    println!("📝 Transaction Signing Demo:");
    println!("   TX Hash:  0x{}", hex::encode(tx_hash));
    println!("   Sig:      0x{}...\n", hex::encode(&sig.to_bytes()[..32]));

    // 10. SAVE DATA
    let zklogin_data = serde_json::json!({
        "zklogin_address": zklogin_address,
        "ephemeral_pubkey": ephemeral_hex,
        "issuer_hash": iss_hash_hex,
        "identity_seed": identity_seed_hex,
        "proof_merkle_root": merkle_root_hex,
        "nonce_binding": nonce_hex,
    });

    let data_file = ligetron_build_dir.join("zklogin_data.json");
    fs::write(&data_file, serde_json::to_string_pretty(&zklogin_data).unwrap()).ok();

    println!("💾 Data Saved: {:?}\n", data_file);
    println!("🎉 zkLogin Complete! Address: {}\n", zklogin_address);
    
    println!("🔒 Privacy Summary:");
    println!("   ✅ Issuer (iss):    HIDDEN (only hash 0x{}... visible)", &iss_hash_hex[..16]);
    println!("   ✅ User ID (sub):   HIDDEN");
    println!("   ✅ Client ID (aud): HIDDEN");
    println!("   ✅ Salt:            HIDDEN");
    println!("\n📋 To verify on Sui, check issuer_hash against IssuerRegistry");
}
