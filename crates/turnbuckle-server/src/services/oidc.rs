//! Native OpenID Connect (OIDC) client backed by `ring`.
//! Eliminates `jsonwebtoken` and transitive `rsa` (Marvin Attack) dependencies while enforcing
//! Discovery, S256 PKCE, state/nonce binding, and asymmetric JWKS verification.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use turnbuckle_crypto::random_token_urlsafe;

#[derive(Debug, Clone, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcTokenResponse {
    pub access_token: Option<String>,
    pub id_token: Option<String>,
    pub token_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedIdTokenClaims {
    pub sub: String,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub exp: usize,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

pub fn generate_pkce_s256() -> (String, String) {
    let verifier = random_token_urlsafe(32);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub async fn discover(http: &reqwest::Client, issuer_url: &str) -> Result<OidcDiscovery> {
    let base = issuer_url.trim().trim_end_matches('/');
    if base.is_empty() {
        bail!("Empty OIDC issuer URL");
    }
    let well_known = format!("{base}/.well-known/openid-configuration");
    let resp = http
        .get(&well_known)
        .header("Accept", "application/json")
        .send()
        .await
        .with_context(|| format!("fetching {well_known}"))?;
    if !resp.status().is_success() {
        bail!("OIDC discovery returned HTTP {}", resp.status().as_u16());
    }
    let disc: OidcDiscovery = resp.json().await.context("parsing OIDC discovery JSON")?;
    if disc.issuer.trim_end_matches('/') != base {
        bail!(
            "OIDC discovery issuer mismatch: expected '{}', got '{}'",
            issuer_url,
            disc.issuer
        );
    }
    Ok(disc)
}

pub fn build_auth_url(
    disc: &OidcDiscovery,
    client_id: &str,
    redirect_uri: &str,
    scopes: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> Result<String> {
    let mut seen = HashSet::new();
    let mut scope_list = vec!["openid".to_string()];
    seen.insert("openid".to_string());
    for raw in scopes.split_whitespace() {
        let s = raw.trim();
        if !s.is_empty() && seen.insert(s.to_string()) {
            scope_list.push(s.to_string());
        }
    }
    let mut url = url::Url::parse(&disc.authorization_endpoint)
        .context("invalid OIDC authorization_endpoint URL")?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &scope_list.join(" "))
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url.to_string())
}

pub async fn exchange_code(
    http: &reqwest::Client,
    disc: &OidcDiscovery,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<OidcTokenResponse> {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
        ("client_id", client_id),
    ];
    if !client_secret.is_empty() {
        form.push(("client_secret", client_secret));
    }
    let mut req = http
        .post(&disc.token_endpoint)
        .header("Accept", "application/json")
        .form(&form);
    if !client_secret.is_empty() {
        req = req.basic_auth(client_id, Some(client_secret));
    }
    let resp = req.send().await.context("OIDC token endpoint request")?;
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("OIDC token endpoint returned HTTP {}: {}", status.as_u16(), body_text);
    }
    serde_json::from_str(&body_text).context("parsing OIDC token response JSON")
}

fn expected_kty_for_alg(alg: &str) -> Option<&'static str> {
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => Some("RSA"),
        "ES256" | "ES384" => Some("EC"),
        "EdDSA" => Some("OKP"),
        _ => None,
    }
}

fn select_jwk<'a>(jwks: &'a JwkSet, header: &JwtHeader, expected_kty: &str) -> Result<&'a Jwk> {
    let signing_keys: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| k.key_use.as_deref() != Some("enc") && k.kty != "oct")
        .collect();

    let jwk = if let Some(kid) = header.kid.as_deref() {
        signing_keys
            .into_iter()
            .find(|k| k.kid.as_deref() == Some(kid))
            .ok_or_else(|| anyhow!("No matching signing JWK found for kid '{kid}'"))?
    } else {
        let mut by_kty = signing_keys
            .into_iter()
            .filter(|k| k.kty == expected_kty);
        let first = by_kty
            .next()
            .ok_or_else(|| anyhow!("No usable signing JWK in JWKS for kty '{expected_kty}'"))?;
        if by_kty.next().is_some() && header.alg.is_empty() {
            bail!("Ambiguous JWKS without kid");
        }
        first
    };

    if jwk.kty != expected_kty {
        bail!(
            "JWK key type '{}' does not match token algorithm '{}'",
            jwk.kty,
            header.alg
        );
    }
    if let Some(jwk_alg) = jwk.alg.as_deref() {
        if jwk_alg != header.alg {
            bail!(
                "JWK alg '{}' does not match token header alg '{}'",
                jwk_alg,
                header.alg
            );
        }
    }
    Ok(jwk)
}

fn decode_jwk_coord(field: Option<&str>, name: &str, width: usize) -> Result<Vec<u8>> {
    let b64 = field.ok_or_else(|| anyhow!("EC JWK missing '{name}' coordinate"))?;
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .with_context(|| format!("decoding EC JWK '{name}' coordinate"))?;
    let trimmed = if raw.len() > width && raw.iter().take(raw.len() - width).all(|&b| b == 0) {
        &raw[raw.len() - width..]
    } else {
        raw.as_slice()
    };
    if trimmed.len() > width {
        bail!("EC JWK '{name}' coordinate exceeds {width} bytes");
    }
    let mut padded = vec![0u8; width];
    padded[width - trimmed.len()..].copy_from_slice(trimmed);
    Ok(padded)
}

fn verify_jws_signature(
    alg: &str,
    jwk: &Jwk,
    signing_input: &[u8],
    sig: &[u8],
) -> Result<()> {
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            let n_b64 = jwk.n.as_deref().ok_or_else(|| anyhow!("RSA JWK missing 'n'"))?;
            let e_b64 = jwk.e.as_deref().ok_or_else(|| anyhow!("RSA JWK missing 'e'"))?;
            let n_raw = URL_SAFE_NO_PAD.decode(n_b64).context("decoding RSA JWK 'n'")?;
            let e_raw = URL_SAFE_NO_PAD.decode(e_b64).context("decoding RSA JWK 'e'")?;
            let n_trim = match n_raw.iter().position(|&b| b != 0) {
                Some(idx) => &n_raw[idx..],
                None => bail!("Invalid zero RSA modulus"),
            };
            let e_trim = match e_raw.iter().position(|&b| b != 0) {
                Some(idx) => &e_raw[idx..],
                None => bail!("Invalid zero RSA exponent"),
            };
            let rsa_alg: &'static signature::RsaParameters = match alg {
                "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
                "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
                "PS512" => &signature::RSA_PSS_2048_8192_SHA512,
                _ => unreachable!(),
            };
            RsaPublicKeyComponents { n: n_trim, e: e_trim }
                .verify(rsa_alg, signing_input, sig)
                .map_err(|_| anyhow!("OIDC ID token RSA signature verification failed"))?;
        }
        "ES256" | "ES384" => {
            let (expected_crv, width, ec_alg): (&str, usize, &dyn signature::VerificationAlgorithm) =
                match alg {
                    "ES256" => ("P-256", 32, &signature::ECDSA_P256_SHA256_FIXED),
                    "ES384" => ("P-384", 48, &signature::ECDSA_P384_SHA384_FIXED),
                    _ => unreachable!(),
                };
            if let Some(crv) = jwk.crv.as_deref() {
                if crv != expected_crv {
                    bail!("EC JWK curve '{crv}' does not match algorithm '{alg}'");
                }
            }
            let x = decode_jwk_coord(jwk.x.as_deref(), "x", width)?;
            let y = decode_jwk_coord(jwk.y.as_deref(), "y", width)?;
            let mut sec1 = Vec::with_capacity(1 + width * 2);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            UnparsedPublicKey::new(ec_alg, &sec1)
                .verify(signing_input, sig)
                .map_err(|_| anyhow!("OIDC ID token ECDSA signature verification failed"))?;
        }
        "EdDSA" => {
            if let Some(crv) = jwk.crv.as_deref() {
                if crv != "Ed25519" {
                    bail!("Unsupported OKP curve '{crv}' for EdDSA");
                }
            }
            let x_b64 = jwk.x.as_deref().ok_or_else(|| anyhow!("EdDSA JWK missing 'x'"))?;
            let x_bytes = URL_SAFE_NO_PAD.decode(x_b64).context("decoding EdDSA JWK 'x'")?;
            UnparsedPublicKey::new(&signature::ED25519, &x_bytes)
                .verify(signing_input, sig)
                .map_err(|_| anyhow!("OIDC ID token EdDSA signature verification failed"))?;
        }
        _ => bail!("Unsupported asymmetric OIDC ID token algorithm: {alg}"),
    }
    Ok(())
}

pub fn verify_id_token_with_jwks(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    validate_exp: bool,
) -> Result<VerifiedIdTokenClaims> {
    let mut parts = id_token.split('.');
    let header_b64 = parts.next().ok_or_else(|| anyhow!("Malformed OIDC ID token"))?;
    let payload_b64 = parts.next().ok_or_else(|| anyhow!("Malformed OIDC ID token"))?;
    let sig_b64 = parts.next().ok_or_else(|| anyhow!("Malformed OIDC ID token"))?;
    if parts.next().is_some() {
        bail!("Malformed OIDC ID token: unexpected extra segments");
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .context("decoding OIDC ID token header")?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).context("parsing OIDC ID token header JSON")?;

    // Reject symmetric HMAC / none / unknown algorithms before touching JWKS
    let expected_kty = expected_kty_for_alg(&header.alg)
        .ok_or_else(|| anyhow!("Unsupported asymmetric OIDC ID token algorithm: {}", header.alg))?;

    let jwk = select_jwk(jwks, &header, expected_kty)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .context("decoding OIDC ID token signature")?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    verify_jws_signature(&header.alg, jwk, signing_input.as_bytes(), &sig_bytes)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .context("decoding OIDC ID token payload")?;
    let claims: VerifiedIdTokenClaims =
        serde_json::from_slice(&payload_bytes).context("parsing OIDC ID token claims JSON")?;

    let norm_expected_iss = expected_issuer.trim_end_matches('/');
    let got_iss = claims
        .iss
        .as_deref()
        .map(|s| s.trim_end_matches('/'))
        .ok_or_else(|| anyhow!("OIDC ID token missing 'iss' claim"))?;
    if got_iss != norm_expected_iss {
        bail!(
            "OIDC ID token issuer mismatch: expected '{}', got '{}'",
            expected_issuer,
            claims.iss.as_deref().unwrap_or_default()
        );
    }

    let aud_ok = match claims.extra.get("aud") {
        Some(serde_json::Value::String(s)) => s == expected_client_id,
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str() == Some(expected_client_id)),
        _ => false,
    };
    if !aud_ok {
        bail!("OIDC ID token audience mismatch");
    }

    if validate_exp {
        let now = chrono::Utc::now().timestamp();
        if claims.exp == 0 || (claims.exp as i64) + 60 < now {
            bail!("OIDC ID token is expired");
        }
        if let Some(nbf) = claims.extra.get("nbf").and_then(|v| v.as_i64()) {
            if now + 60 < nbf {
                bail!("OIDC ID token is not yet valid");
            }
        }
    }

    if claims.nonce.as_deref() != Some(expected_nonce) {
        bail!("OIDC ID token nonce mismatch");
    }
    Ok(claims)
}

pub async fn fetch_jwks_and_verify_id_token(
    http: &reqwest::Client,
    disc: &OidcDiscovery,
    id_token: &str,
    expected_client_id: &str,
    expected_nonce: &str,
) -> Result<VerifiedIdTokenClaims> {
    let resp = http
        .get(&disc.jwks_uri)
        .header("Accept", "application/json")
        .send()
        .await
        .context("fetching OIDC JWKS")?;
    if !resp.status().is_success() {
        bail!("OIDC JWKS endpoint returned HTTP {}", resp.status().as_u16());
    }
    let jwks: JwkSet = resp.json().await.context("parsing OIDC JWKS")?;
    verify_id_token_with_jwks(&id_token, &jwks, &disc.issuer, expected_client_id, expected_nonce, true)
}

pub async fn fetch_userinfo(
    http: &reqwest::Client,
    userinfo_url: &str,
    access_token: &str,
) -> Result<serde_json::Value> {
    let resp = http
        .get(userinfo_url)
        .bearer_auth(access_token)
        .header("Accept", "application/json")
        .send()
        .await
        .context("fetching OIDC userinfo")?;
    if !resp.status().is_success() {
        bail!("OIDC userinfo returned HTTP {}", resp.status().as_u16());
    }
    resp.json().await.context("parsing OIDC userinfo JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    fn sign_jwt(header: serde_json::Value, claims: serde_json::Value, sign_fn: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = sign_fn(signing_input.as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig);
        format!("{signing_input}.{s}")
    }

    #[test]
    fn test_pkce_and_auth_url_scope_dedup() {
        let (verifier, challenge) = generate_pkce_s256();
        assert!(!verifier.is_empty());
        assert_eq!(
            challenge,
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
        );

        let disc = OidcDiscovery {
            issuer: "https://auth.example.com/application/o/tb/".to_string(),
            authorization_endpoint: "https://auth.example.com/application/o/authorize/".to_string(),
            token_endpoint: "https://auth.example.com/application/o/token/".to_string(),
            userinfo_endpoint: None,
            jwks_uri: "https://auth.example.com/application/o/tb/jwks/".to_string(),
        };
        let url = build_auth_url(
            &disc,
            "client-1",
            "https://vpn.example.com/api/auth/oidc/callback",
            "openid profile email openid",
            "state-abc",
            "nonce-xyz",
            &challenge,
        )
        .unwrap();
        assert!(url.contains("scope=openid+profile+email"));
        assert!(!url.contains("openid+profile+email+openid"));
        assert!(url.contains("code_challenge_method=S256"));
    }

    #[test]
    fn test_jwks_verification_roundtrip_and_rejections() {
        let rng = SystemRandom::new();

        // Ephemeral P-256 ES256 keypair generated at test runtime
        let ec_pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let ec_kp = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, ec_pkcs8.as_ref(), &rng).unwrap();
        let ec_pub = ec_kp.public_key().as_ref();
        assert_eq!(ec_pub.len(), 65);
        assert_eq!(ec_pub[0], 0x04);

        // Ephemeral Ed25519 keypair generated at test runtime
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();

        let jwks = JwkSet {
            keys: vec![
                Jwk {
                    kty: "EC".to_string(),
                    kid: Some("ec-1".to_string()),
                    key_use: Some("sig".to_string()),
                    alg: Some("ES256".to_string()),
                    crv: Some("P-256".to_string()),
                    n: None,
                    e: None,
                    x: Some(URL_SAFE_NO_PAD.encode(&ec_pub[1..33])),
                    y: Some(URL_SAFE_NO_PAD.encode(&ec_pub[33..65])),
                },
                Jwk {
                    kty: "OKP".to_string(),
                    kid: Some("ed-1".to_string()),
                    key_use: Some("sig".to_string()),
                    alg: Some("EdDSA".to_string()),
                    crv: Some("Ed25519".to_string()),
                    n: None,
                    e: None,
                    x: Some(URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref())),
                    y: None,
                },
            ],
        };

        let future_exp = (chrono::Utc::now().timestamp() + 300) as usize;
        let valid_claims = serde_json::json!({
            "sub": "u-oidc-1",
            "iss": "https://auth.example.com/",
            "aud": ["c1", "extra"],
            "nonce": "n1",
            "email": "u1@example.com",
            "exp": future_exp
        });

        let es_tok = sign_jwt(
            serde_json::json!({"alg": "ES256", "kid": "ec-1", "typ": "JWT"}),
            valid_claims.clone(),
            |msg| ec_kp.sign(&rng, msg).unwrap().as_ref().to_vec(),
        );
        let verified = verify_id_token_with_jwks(&es_tok, &jwks, "https://auth.example.com", "c1", "n1", true).unwrap();
        assert_eq!(verified.sub, "u-oidc-1");
        assert_eq!(verified.email.as_deref(), Some("u1@example.com"));

        let ed_tok = sign_jwt(
            serde_json::json!({"alg": "EdDSA", "kid": "ed-1", "typ": "JWT"}),
            valid_claims.clone(),
            |msg| ed_kp.sign(msg).as_ref().to_vec(),
        );
        let verified_ed = verify_id_token_with_jwks(&ed_tok, &jwks, "https://auth.example.com/", "c1", "n1", true).unwrap();
        assert_eq!(verified_ed.sub, "u-oidc-1");

        // 1. Symmetric HS256 / alg confusion rejected
        let hs_tok = sign_jwt(
            serde_json::json!({"alg": "HS256", "typ": "JWT"}),
            valid_claims.clone(),
            |_| b"hmac-sig".to_vec(),
        );
        let err = verify_id_token_with_jwks(&hs_tok, &jwks, "https://auth.example.com/", "c1", "n1", false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Unsupported asymmetric"), "got: {err}");

        // 2. Wrong kid / kty confusion rejected
        let kty_mismatch = sign_jwt(
            serde_json::json!({"alg": "ES256", "kid": "ed-1", "typ": "JWT"}),
            valid_claims.clone(),
            |msg| ec_kp.sign(&rng, msg).unwrap().as_ref().to_vec(),
        );
        assert!(verify_id_token_with_jwks(&kty_mismatch, &jwks, "https://auth.example.com/", "c1", "n1", true).is_err());

        // 3. Tampered signature rejected
        let mut tampered = es_tok.clone();
        tampered.pop();
        tampered.push(if es_tok.ends_with('A') { 'B' } else { 'A' });
        assert!(verify_id_token_with_jwks(&tampered, &jwks, "https://auth.example.com/", "c1", "n1", true).is_err());

        // 4. Wrong nonce / issuer / audience / expired token rejected
        assert!(verify_id_token_with_jwks(&es_tok, &jwks, "https://auth.example.com/", "c1", "wrong-nonce", true).is_err());
        assert!(verify_id_token_with_jwks(&es_tok, &jwks, "https://evil.example.com/", "c1", "n1", true).is_err());
        assert!(verify_id_token_with_jwks(&es_tok, &jwks, "https://auth.example.com/", "other-client", "n1", true).is_err());

        let expired_claims = serde_json::json!({
            "sub": "u-oidc-1",
            "iss": "https://auth.example.com/",
            "aud": "c1",
            "nonce": "n1",
            "exp": (chrono::Utc::now().timestamp() - 120) as usize
        });
        let exp_tok = sign_jwt(
            serde_json::json!({"alg": "ES256", "kid": "ec-1", "typ": "JWT"}),
            expired_claims,
            |msg| ec_kp.sign(&rng, msg).unwrap().as_ref().to_vec(),
        );
        assert!(verify_id_token_with_jwks(&exp_tok, &jwks, "https://auth.example.com/", "c1", "n1", true).is_err());
    }
}
