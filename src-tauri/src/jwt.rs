//! JWT bearer assertion for the Salesforce OAuth 2.0 JWT Bearer flow.
//!
//! Salesforce only accepts RS256 and four claims: `iss` (consumer key),
//! `sub` (username), `aud` (login/test/site URL) and `exp`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{AppError, AppResult};

/// Salesforce rejects an assertion whose `exp` lies more than 3 minutes out;
/// the UI warns past this, the backend allows up to a day for testing.
const MAX_LIFETIME_SECONDS: u64 = 86_400;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimsInput {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub lifetime_seconds: u64,
}

/// Field order is the order shown in the decoded payload.
#[derive(Debug, Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: u64,
}

#[derive(Debug, Serialize)]
struct Header {
    alg: &'static str,
    typ: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedJwt {
    pub token: String,
    pub encoded_header: String,
    pub encoded_payload: String,
    pub encoded_signature: String,
    pub header_json: String,
    pub payload_json: String,
    pub expires_at: u64,
    pub signature_verified: bool,
}

pub fn validate(input: &ClaimsInput) -> AppResult<()> {
    if input.iss.trim().is_empty() {
        return Err(AppError::Invalid(
            "Renseignez le Consumer Key (iss).".into(),
        ));
    }
    if input.sub.trim().is_empty() {
        return Err(AppError::Invalid(
            "Renseignez le username Salesforce (sub).".into(),
        ));
    }
    if !input.aud.trim().starts_with("https://") {
        return Err(AppError::Invalid(
            "L'audience (aud) doit être une URL https://.".into(),
        ));
    }
    if input.lifetime_seconds == 0 || input.lifetime_seconds > MAX_LIFETIME_SECONDS {
        return Err(AppError::Invalid(format!(
            "La durée de validité doit être comprise entre 1 et {MAX_LIFETIME_SECONDS} secondes."
        )));
    }
    Ok(())
}

pub fn sign(key: &RsaPrivateKey, input: &ClaimsInput, now_unix: u64) -> AppResult<SignedJwt> {
    validate(input)?;

    let header = Header {
        alg: "RS256",
        typ: "JWT",
    };
    let claims = Claims {
        iss: input.iss.trim(),
        sub: input.sub.trim(),
        aud: input.aud.trim().trim_end_matches('/'),
        exp: now_unix + input.lifetime_seconds,
    };

    let header_compact =
        serde_json::to_vec(&header).map_err(|e| AppError::Crypto(e.to_string()))?;
    let payload_compact =
        serde_json::to_vec(&claims).map_err(|e| AppError::Crypto(e.to_string()))?;
    let encoded_header = URL_SAFE_NO_PAD.encode(header_compact);
    let encoded_payload = URL_SAFE_NO_PAD.encode(payload_compact);
    let signing_input = format!("{encoded_header}.{encoded_payload}");

    let signing_key = SigningKey::<Sha256>::new(key.clone());
    let signature = signing_key
        .try_sign(signing_input.as_bytes())
        .map_err(|e| AppError::Crypto(e.to_string()))?;
    let signature_bytes = signature.to_vec();

    // Checked with the public half straight away, so the UI's "signature
    // verified" reflects an actual verification, not an assumption.
    let signature_verified = verify(
        &RsaPublicKey::from(key),
        signing_input.as_bytes(),
        &signature_bytes,
    );

    let encoded_signature = URL_SAFE_NO_PAD.encode(&signature_bytes);
    Ok(SignedJwt {
        token: format!("{signing_input}.{encoded_signature}"),
        encoded_header,
        encoded_payload,
        encoded_signature,
        header_json: serde_json::to_string_pretty(&header)
            .map_err(|e| AppError::Crypto(e.to_string()))?,
        payload_json: serde_json::to_string_pretty(&claims)
            .map_err(|e| AppError::Crypto(e.to_string()))?,
        expires_at: claims.exp,
        signature_verified,
    })
}

pub fn verify(public_key: &RsaPublicKey, message: &[u8], signature: &[u8]) -> bool {
    let Ok(signature) = Signature::try_from(signature) else {
        return false;
    };
    VerifyingKey::<Sha256>::new(public_key.clone())
        .verify(message, &signature)
        .is_ok()
}
