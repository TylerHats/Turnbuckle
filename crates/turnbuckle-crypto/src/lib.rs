//! Cryptographic primitives for Turnbuckle:
//! - Argon2id password hashing
//! - HKDF-SHA256 + AES-256-GCM SecretVault with master key persistence
//! - HMAC-SHA256 hash-chained audit digests (`v2:`)
//! - RFC 6238 TOTP + HMAC-SHA256 recovery codes
//! - X25519 WireGuard keypair generation & validation
//! - Self-hosted ALTCHA-style SHA-256 Proof-of-Work challenges
//! - Ephemeral TURN HMAC-SHA1 credentials
//! - Windows PE Authenticode PKCS#7 structural verifier

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Context, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2, Params, Version,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Secret, TOTP};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

pub fn random_token_urlsafe(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Constant-time string comparison without leaking secret length by comparing SHA-256 digests.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    ha.as_slice().ct_eq(hb.as_slice()).into()
}

pub fn hash_password(password: &str) -> Result<String> {
    if password.len() < 8 {
        bail!("Password must be at least 8 characters long.");
    }
    let salt = SaltString::generate(&mut rand::thread_rng());
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("Argon2id hash failure: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, encoded_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[derive(Debug, Serialize, Deserialize)]
struct VaultKeyFile {
    version: u32,
    key_b64: String,
    created_at: DateTime<Utc>,
}

/// Master-keyed AES-256-GCM + HKDF-SHA256 secret vault.
#[derive(Clone)]
pub struct SecretVault {
    master_key: Zeroizing<[u8; 32]>,
}

impl SecretVault {
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self {
            master_key: Zeroizing::new(key),
        }
    }

    /// Loads master key in priority order:
    /// 1. `TURNBUCKLE_MASTER_KEY_FILE`
    /// 2. `TURNBUCKLE_MASTER_KEY` (hex or base64, 32 bytes)
    /// 3. `<data_dir>/.vault-key.json` (auto-created with 0600 permissions if absent)
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        if let Ok(key_file) = std::env::var("TURNBUCKLE_MASTER_KEY_FILE") {
            let trimmed = key_file.trim();
            if !trimmed.is_empty() {
                let raw = fs::read_to_string(trimmed)
                    .with_context(|| format!("reading TURNBUCKLE_MASTER_KEY_FILE {}", trimmed))?;
                return Self::parse_key_material(raw.trim());
            }
        }
        if let Ok(env_key) = std::env::var("TURNBUCKLE_MASTER_KEY") {
            let trimmed = env_key.trim();
            if !trimmed.is_empty() {
                return Self::parse_key_material(trimmed);
            }
        }

        fs::create_dir_all(data_dir).context("creating data directory for vault key")?;
        let vault_path = data_dir.join(".vault-key.json");
        if vault_path.exists() {
            let content = fs::read_to_string(&vault_path).context("reading .vault-key.json")?;
            let parsed: VaultKeyFile =
                serde_json::from_str(&content).context("parsing .vault-key.json")?;
            return Self::parse_key_material(&parsed.key_b64);
        }

        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        let file = VaultKeyFile {
            version: 1,
            key_b64: B64.encode(key),
            created_at: Utc::now(),
        };
        let serialized = serde_json::to_string_pretty(&file)?;
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&vault_path) {
                Ok(mut f) => {
                    f.write_all(serialized.as_bytes())
                        .context("writing .vault-key.json")?;
                    f.sync_all().context("syncing .vault-key.json")?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let content =
                        fs::read_to_string(&vault_path).context("reading .vault-key.json")?;
                    let parsed: VaultKeyFile =
                        serde_json::from_str(&content).context("parsing .vault-key.json")?;
                    return Self::parse_key_material(&parsed.key_b64);
                }
                Err(e) => return Err(e).context("creating .vault-key.json"),
            }
        }
        Ok(Self::from_bytes(key))
    }

    fn parse_key_material(raw: &str) -> Result<Self> {
        if raw.len() == 64 {
            if let Ok(bytes) = hex::decode(raw) {
                if bytes.len() == 32 {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&bytes);
                    return Ok(Self::from_bytes(out));
                }
            }
        }
        if let Ok(bytes) = B64.decode(raw) {
            if bytes.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                return Ok(Self::from_bytes(out));
            }
        }
        // Stretch passphrases / short keys with Argon2id instead of single-pass HKDF
        let params = Params::new(65_536, 3, 1, Some(32))
            .map_err(|e| anyhow!("Argon2id params error: {e}"))?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        argon2
            .hash_password_into(raw.as_bytes(), b"tb-vault-kdf-v2!", &mut out)
            .map_err(|e| anyhow!("Argon2id key derivation failure: {e}"))?;
        Ok(Self::from_bytes(out))
    }

    pub fn derive_subkey(&self, purpose: &str) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(b"turnbuckle-vault-v1"), &*self.master_key);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(purpose.as_bytes(), &mut *okm)
            .expect("32-byte HKDF expansion never fails");
        okm
    }

    pub fn encrypt(&self, purpose: &str, plaintext: &str) -> Result<String> {
        let subkey = self.derive_subkey(purpose);
        let cipher = Aes256Gcm::new_from_slice(&*subkey)
            .map_err(|e| anyhow!("AES-256-GCM init error: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: purpose.as_bytes(),
                },
            )
            .map_err(|e| anyhow!("AES-256-GCM encrypt error: {e}"))?;
        Ok(format!(
            "v1:{}:{}",
            B64.encode(nonce_bytes),
            B64.encode(ciphertext)
        ))
    }

    pub fn decrypt(&self, purpose: &str, envelope: &str) -> Result<String> {
        let parts: Vec<&str> = envelope.splitn(3, ':').collect();
        if parts.len() != 3 || parts[0] != "v1" {
            bail!("Invalid vault envelope format.");
        }
        let nonce_bytes = B64.decode(parts[1]).context("decoding vault nonce")?;
        if nonce_bytes.len() != 12 {
            bail!("Invalid vault nonce length.");
        }
        let ciphertext = B64.decode(parts[2]).context("decoding vault ciphertext")?;
        let subkey = self.derive_subkey(purpose);
        let cipher = Aes256Gcm::new_from_slice(&*subkey)
            .map_err(|e| anyhow!("AES-256-GCM init error: {e}"))?;
        let plaintext = cipher
            .decrypt(
                &Nonce::from(<[u8; 12]>::try_from(nonce_bytes.as_slice()).unwrap()),
                Payload {
                    msg: &ciphertext,
                    aad: purpose.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("Vault decryption or AAD verification failed."))?;
        String::from_utf8(plaintext).context("vault plaintext is not valid UTF-8")
    }

    pub fn hmac_sha256_hex(&self, purpose: &str, msg: &[u8]) -> String {
        let key = self.derive_subkey(purpose);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*key).expect("HMAC key len valid");
        mac.update(msg);
        hex::encode(mac.finalize().into_bytes())
    }

    pub fn verify_hmac_sha256_hex(&self, purpose: &str, msg: &[u8], hex_sig: &str) -> bool {
        let expected = self.hmac_sha256_hex(purpose, msg);
        constant_time_eq_hex(&expected, hex_sig)
    }
}

/// Cryptographic HMAC-SHA256 hash-chained audit record digest (`v2:`).
pub fn compute_audit_entry_hash(
    vault: &SecretVault,
    seq: i64,
    id: &str,
    tenant_id: Option<&str>,
    actor_email: Option<&str>,
    action: &str,
    target_type: &str,
    target_id: Option<&str>,
    details_json: &str,
    created_at: &str,
    prev_hash: &str,
) -> String {
    let payload = format!(
        "{seq}|{id}|{}|{}|{action}|{target_type}|{}|{details_json}|{created_at}|{prev_hash}",
        tenant_id.unwrap_or(""),
        actor_email.unwrap_or(""),
        target_id.unwrap_or("")
    );
    format!("v2:{}", vault.hmac_sha256_hex("audit-chain-v2", payload.as_bytes()))
}

/// WireGuard X25519 keypair helpers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WgKeypair {
    pub private_key_b64: String,
    pub public_key_b64: String,
}

pub fn generate_wireguard_keypair() -> WgKeypair {
    let secret = StaticSecret::random_from_rng(rand::thread_rng());
    let public = PublicKey::from(&secret);
    WgKeypair {
        private_key_b64: B64.encode(secret.to_bytes()),
        public_key_b64: B64.encode(public.to_bytes()),
    }
}

pub fn is_valid_wireguard_pubkey(pubkey_b64: &str) -> bool {
    B64.decode(pubkey_b64.trim())
        .map(|b| b.len() == 32)
        .unwrap_or(false)
}

/// RFC 6238 TOTP & recovery codes.
pub struct TotpSetup {
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub recovery_codes_plain: Vec<String>,
    pub recovery_codes_hashes: Vec<String>,
}

pub fn create_totp_setup(vault: &SecretVault, issuer: &str, account_email: &str) -> Result<TotpSetup> {
    let mut raw = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut raw);
    let secret = Secret::Raw(raw.to_vec());
    let secret_b32 = secret.to_encoded().to_string();
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret.to_bytes().map_err(|e| anyhow!("{e}"))?,
        Some(issuer.to_string()),
        account_email.to_string(),
    )
    .map_err(|e| anyhow!("TOTP setup error: {e}"))?;

    let mut plain_codes = Vec::with_capacity(10);
    let mut hashed_codes = Vec::with_capacity(10);
    for _ in 0..10 {
        let mut entropy = [0u8; 10]; // 80-bit entropy
        rand::thread_rng().fill_bytes(&mut entropy);
        let code = format!(
            "{}-{}-{}-{}-{}",
            hex::encode(&entropy[0..2]),
            hex::encode(&entropy[2..4]),
            hex::encode(&entropy[4..6]),
            hex::encode(&entropy[6..8]),
            hex::encode(&entropy[8..10]),
        )
        .to_uppercase();
        hashed_codes.push(vault.hmac_sha256_hex("totp-recovery", code.as_bytes()));
        plain_codes.push(code);
    }

    Ok(TotpSetup {
        secret_base32: secret_b32,
        otpauth_uri: totp.get_url(),
        recovery_codes_plain: plain_codes,
        recovery_codes_hashes: hashed_codes,
    })
}

/// Verifies a 6-digit RFC 6238 TOTP code across `[step - 1, step, step + 1]` and returns
/// the matched 30-second time step for replay prevention.
pub fn verify_totp_code_with_step(secret_base32: &str, code: &str) -> Option<u64> {
    let secret = Secret::Encoded(secret_base32.to_string()).to_bytes().ok()?;
    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, secret, None, String::new()).ok()?;
    let trimmed = code.trim();
    let now_secs = Utc::now().timestamp().max(0) as u64;
    let cur_step = now_secs / 30;
    for candidate_step in [cur_step.saturating_sub(1), cur_step, cur_step.saturating_add(1)] {
        let expected = totp.generate(candidate_step * 30);
        if constant_time_eq_str(&expected, trimmed) {
            return Some(candidate_step);
        }
    }
    None
}

pub fn verify_totp_code(secret_base32: &str, code: &str) -> bool {
    verify_totp_code_with_step(secret_base32, code).is_some()
}

pub fn current_totp_code(secret_base32: &str) -> Option<String> {
    let secret = Secret::Encoded(secret_base32.to_string()).to_bytes().ok()?;
    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, secret, None, String::new()).ok()?;
    totp.generate_current().ok()
}

/// Self-hosted ALTCHA-style SHA-256 Proof-of-Work challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AltchaChallenge {
    pub algorithm: String,
    pub challenge: String,
    pub salt: String,
    pub maxnumber: u64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AltchaPayload {
    pub algorithm: String,
    pub challenge: String,
    pub number: u64,
    pub salt: String,
    pub signature: String,
}

pub fn issue_altcha_challenge(vault: &SecretVault, maxnumber: u64, ttl_secs: i64) -> AltchaChallenge {
    let exp = Utc::now().timestamp() + ttl_secs;
    let nonce = random_token_urlsafe(12);
    let salt = format!("{nonce}?expires={exp}");
    let secret_number: u64 = rand::Rng::gen_range(&mut rand::thread_rng(), 1000..=maxnumber.max(2000));
    let challenge = sha256_hex(format!("{salt}{secret_number}").as_bytes());
    let signature = vault.hmac_sha256_hex("altcha-pow", format!("{challenge}|{salt}").as_bytes());
    AltchaChallenge {
        algorithm: "SHA-256".to_string(),
        challenge,
        salt,
        maxnumber,
        signature,
    }
}

pub fn verify_altcha_payload(vault: &SecretVault, payload: &AltchaPayload) -> Result<()> {
    if payload.algorithm != "SHA-256" {
        bail!("Unsupported PoW algorithm.");
    }
    if !vault.verify_hmac_sha256_hex(
        "altcha-pow",
        format!("{}|{}", payload.challenge, payload.salt).as_bytes(),
        &payload.signature,
    ) {
        bail!("Invalid PoW challenge signature.");
    }
    if let Some((_, exp_str)) = payload.salt.split_once("?expires=") {
        let exp: i64 = exp_str.parse().context("invalid PoW expiry")?;
        if Utc::now().timestamp() > exp {
            bail!("PoW challenge expired.");
        }
    } else {
        bail!("Malformed PoW salt.");
    }
    let computed = sha256_hex(format!("{}{}", payload.salt, payload.number).as_bytes());
    if !constant_time_eq_hex(&computed, &payload.challenge) {
        bail!("PoW solution mismatch.");
    }
    Ok(())
}

/// Ephemeral TURN HMAC-SHA1 credential generator (RFC 5766 / Coturn REST API compatible).
pub fn generate_turn_ephemeral_creds(
    turn_secret: &[u8],
    device_id: &str,
    ttl_secs: i64,
) -> (String, String, DateTime<Utc>) {
    let expires_at = Utc::now() + chrono::Duration::seconds(ttl_secs);
    let username = format!("{}:{}", expires_at.timestamp(), device_id);
    let mut mac = <HmacSha1 as Mac>::new_from_slice(turn_secret).expect("HMAC-SHA1 accepts any len");
    mac.update(username.as_bytes());
    let password = B64.encode(mac.finalize().into_bytes());
    (username, password, expires_at)
}

pub fn verify_turn_ephemeral_creds(turn_secret: &[u8], username: &str, password: &str) -> bool {
    let Some((exp_str, _)) = username.split_once(':') else {
        return false;
    };
    let Ok(exp_ts) = exp_str.parse::<i64>() else {
        return false;
    };
    if Utc::now().timestamp() > exp_ts {
        return false;
    }
    let mut mac = <HmacSha1 as Mac>::new_from_slice(turn_secret).expect("HMAC-SHA1 accepts any len");
    mac.update(username.as_bytes());
    let expected = B64.encode(mac.finalize().into_bytes());
    constant_time_eq_hex(&expected, password)
}

/// Structural Windows PE Authenticode PKCS#7 verification (mirrors Vitrine-RMM's verifier).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSignatureCheck {
    pub signed: bool,
    pub cert_size: u32,
    pub reason: String,
}

pub fn verify_pe_authenticode_structure(buf: &[u8]) -> PeSignatureCheck {
    let fail = |reason: &str| PeSignatureCheck {
        signed: false,
        cert_size: 0,
        reason: reason.to_string(),
    };
    if buf.len() < 64 || buf[0] != 0x4d || buf[1] != 0x5a {
        return fail("Missing MZ DOS header signature.");
    }
    let e_lfanew = u32::from_le_bytes(buf[0x3c..0x40].try_into().unwrap()) as usize;
    if e_lfanew < 0x40 || e_lfanew + 24 > buf.length_compat() {
        return fail("Invalid PE e_lfanew offset.");
    }
    if &buf[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return fail("Missing PE\\0\\0 signature.");
    }
    let size_of_opt = u16::from_le_bytes(buf[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let opt_offset = e_lfanew + 24;
    if size_of_opt < 96 || opt_offset + size_of_opt > buf.len() {
        return fail("Truncated or invalid PE Optional Header.");
    }
    let magic = u16::from_le_bytes(buf[opt_offset..opt_offset + 2].try_into().unwrap());
    let (num_rva_off, data_dir_start) = match magic {
        0x10b => (opt_offset + 92, opt_offset + 96),
        0x20b => (opt_offset + 108, opt_offset + 112),
        _ => return fail("Unsupported PE Optional Header magic."),
    };
    if num_rva_off + 4 > opt_offset + size_of_opt {
        return fail("PE Optional Header missing NumberOfRvaAndSizes.");
    }
    let num_data_dirs = u32::from_le_bytes(buf[num_rva_off..num_rva_off + 4].try_into().unwrap());
    let sec_dir_off = data_dir_start + 4 * 8;
    if num_data_dirs <= 4 || sec_dir_off + 8 > opt_offset + size_of_opt || sec_dir_off + 8 > buf.len() {
        return fail("PE binary is missing Security DataDirectory entry.");
    }
    let cert_offset = u32::from_le_bytes(buf[sec_dir_off..sec_dir_off + 4].try_into().unwrap()) as usize;
    let cert_size = u32::from_le_bytes(buf[sec_dir_off + 4..sec_dir_off + 8].try_into().unwrap());
    if cert_offset == 0 || cert_size < 16 {
        return fail("PE Security DataDirectory is empty (unsigned binary).");
    }
    if cert_offset + (cert_size as usize) > buf.len() {
        return fail("PE WIN_CERTIFICATE table extends past end of file.");
    }
    let dw_len = u32::from_le_bytes(buf[cert_offset..cert_offset + 4].try_into().unwrap());
    let w_cert_type = u16::from_le_bytes(buf[cert_offset + 6..cert_offset + 8].try_into().unwrap());
    if dw_len < 16 || dw_len > cert_size || w_cert_type != 0x0002 {
        return fail("Invalid WIN_CERTIFICATE PKCS#7 SignedData header.");
    }
    PeSignatureCheck {
        signed: true,
        cert_size,
        reason: "Valid PE Authenticode WIN_CERTIFICATE PKCS#7 container present.".to_string(),
    }
}

trait SliceLenCompat {
    fn length_compat(&self) -> usize;
}
impl SliceLenCompat for [u8] {
    fn length_compat(&self) -> usize {
        self.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_password_hash() {
        let hash = hash_password("SuperSecure!123").unwrap();
        assert!(verify_password("SuperSecure!123", &hash));
        assert!(!verify_password("WrongPassword", &hash));
    }

    #[test]
    fn test_vault_encrypt_decrypt_aad() {
        let vault = SecretVault::from_bytes([7u8; 32]);
        let enc = vault.encrypt("smtp-password", "secret-pass").unwrap();
        assert!(enc.starts_with("v1:"));
        assert_eq!(vault.decrypt("smtp-password", &enc).unwrap(), "secret-pass");
        assert!(vault.decrypt("other-purpose", &enc).is_err());
    }

    #[test]
    fn test_altcha_pow_roundtrip() {
        let vault = SecretVault::from_bytes([9u8; 32]);
        let ch = issue_altcha_challenge(&vault, 5000, 120);
        // Solve brute-force in test
        let mut found = None;
        for n in 0..=ch.maxnumber {
            if sha256_hex(format!("{}{}", ch.salt, n).as_bytes()) == ch.challenge {
                found = Some(n);
                break;
            }
        }
        let n = found.expect("PoW solution exists within maxnumber");
        let payload = AltchaPayload {
            algorithm: ch.algorithm,
            challenge: ch.challenge,
            number: n,
            salt: ch.salt,
            signature: ch.signature,
        };
        verify_altcha_payload(&vault, &payload).unwrap();
    }

    #[test]
    fn test_turn_ephemeral_creds() {
        let secret = b"turnbuckle-turn-secret";
        let (u, p, _) = generate_turn_ephemeral_creds(secret, "dev-1", 600);
        assert!(verify_turn_ephemeral_creds(secret, &u, &p));
        assert!(!verify_turn_ephemeral_creds(b"wrong", &u, &p));
    }

    #[test]
    fn test_vault_passphrase_argon2id_kdf() {
        let v1 = SecretVault::parse_key_material("correct-horse-battery-staple").unwrap();
        let v2 = SecretVault::parse_key_material("correct-horse-battery-staple").unwrap();
        let ct = v1.encrypt("kdf-test", "hello").unwrap();
        assert_eq!(v2.decrypt("kdf-test", &ct).unwrap(), "hello");
    }

    #[test]
    fn test_constant_time_eq_str_and_recovery_entropy() {
        assert!(constant_time_eq_str("secret-pin-123", "secret-pin-123"));
        assert!(!constant_time_eq_str("secret-pin-123", "secret-pin-124"));
        assert!(!constant_time_eq_str("short", "much-longer-secret"));

        let vault = SecretVault::from_bytes([11u8; 32]);
        let setup = create_totp_setup(&vault, "Turnbuckle", "user@example.com").unwrap();
        assert_eq!(setup.recovery_codes_plain.len(), 10);
        for code in &setup.recovery_codes_plain {
            assert_eq!(code.len(), 24); // 5 groups of 4 hex chars + 4 hyphens = 80 bits
            assert_eq!(code, &code.to_uppercase());
        }
    }
}
