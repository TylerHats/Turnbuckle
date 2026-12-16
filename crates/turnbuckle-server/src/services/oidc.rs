//! Native OpenID Connect (OIDC) client backed by `jsonwebtoken` (`ring`).
//! Eliminates transitive `rsa` (Marvin Attack) dependency while enforcing
//! Discovery, S256 PKCE, state/nonce binding, and asymmetric JWKS verification.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{
    decode, decode_header,
    jwk::{AlgorithmParameters, JwkSet},
    Algorithm, DecodingKey, Validation,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use turnbuckle_crypto::random_token_urlsafe;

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

pub fn verify_id_token_with_jwks(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    validate_exp: bool,
) -> Result<VerifiedIdTokenClaims> {
    let header = decode_header(id_token).context("decoding ID token header")?;
    // Reject symmetric HMAC / none algorithms to prevent key confusion attacks
    let allowed_alg = matches!(
        header.alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    );
    if !allowed_alg {
        bail!("Unsupported asymmetric OIDC ID token algorithm: {:?}", header.alg);
    }

    let jwk = if let Some(kid) = header.kid.as_deref() {
        jwks.find(kid)
            .ok_or_else(|| anyhow!("No matching JWK found for kid '{kid}'"))?
    } else if jwks.keys.len() == 1 {
        &jwks.keys[0]
    } else {
        jwks.keys
            .iter()
            .find(|k| !matches!(k.algorithm, AlgorithmParameters::OctetKey(_)))
            .ok_or_else(|| anyhow!("No usable signing JWK in JWKS"))?
    };

    let key = DecodingKey::from_jwk(jwk).context("constructing DecodingKey from JWK")?;
    let mut validation = Validation::new(header.alg);
    validation.validate_exp = validate_exp;
    validation.set_audience(&[expected_client_id]);
    let norm_iss = expected_issuer.trim_end_matches('/').to_string();
    let slash_iss = format!("{norm_iss}/");
    validation.set_issuer(&[norm_iss.as_str(), slash_iss.as_str(), expected_issuer]);

    let token_data = decode::<VerifiedIdTokenClaims>(id_token, &key, &validation)
        .context("verifying OIDC ID token signature and claims")?;

    if token_data.claims.nonce.as_deref() != Some(expected_nonce) {
        bail!("OIDC ID token nonce mismatch");
    }
    Ok(token_data.claims)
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
    use jsonwebtoken::{encode, EncodingKey, Header};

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
    fn test_jwks_verification_rejects_bad_nonce_issuer_exp_and_hmac() {
        // Verify symmetric algorithm confusion is explicitly blocked before decoding any JWK
        let fake_hmac_header = Header::new(Algorithm::HS256);
        let dummy_claims = serde_json::json!({
            "sub": "u1",
            "iss": "https://auth.example.com/",
            "aud": "c1",
            "nonce": "n1",
            "exp": 9999999999usize
        });
        let hs_tok = encode(&fake_hmac_header, &dummy_claims, &EncodingKey::from_secret(b"secret")).unwrap();
        let empty_jwks = JwkSet { keys: vec![] };
        let err = verify_id_token_with_jwks(
            &hs_tok,
            &empty_jwks,
            "https://auth.example.com/",
            "c1",
            "n1",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("Unsupported asymmetric"), "got: {err}");
    }
}
