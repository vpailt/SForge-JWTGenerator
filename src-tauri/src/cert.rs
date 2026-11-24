use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub subject: String,
    pub common_name: Option<String>,
    pub issuer: String,
    pub serial: String,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub key_algorithm: String,
    pub key_size: Option<usize>,
    pub sha1_fingerprint: String,
    pub sha256_fingerprint: String,
}

pub fn describe(der: &[u8]) -> AppResult<CertificateInfo> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|e| AppError::Certificate(e.to_string()))?;

    let (key_algorithm, key_size) = match cert.public_key().parsed() {
        Ok(PublicKey::RSA(rsa)) => ("RSA".to_string(), Some(rsa.key_size())),
        Ok(PublicKey::EC(ec)) => ("EC".to_string(), Some(ec.key_size())),
        Ok(PublicKey::DSA(_)) => ("DSA".to_string(), None),
        Ok(_) | Err(_) => (cert.public_key().algorithm.algorithm.to_id_string(), None),
    };

    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string);

    Ok(CertificateInfo {
        subject: cert.subject().to_string(),
        common_name,
        issuer: cert.issuer().to_string(),
        serial: cert.raw_serial_as_string(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        key_algorithm,
        key_size,
        sha1_fingerprint: hex_colon(&Sha1::digest(der)),
        sha256_fingerprint: hex_colon(&Sha256::digest(der)),
    })
}

/// DER of the certificate's SubjectPublicKeyInfo, to check it against the key.
pub fn spki_der(der: &[u8]) -> AppResult<Vec<u8>> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|e| AppError::Certificate(e.to_string()))?;
    Ok(cert.public_key().raw.to_vec())
}

pub fn to_pem(der: &[u8]) -> String {
    crate::pem::encode("CERTIFICATE", der)
}

fn hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
