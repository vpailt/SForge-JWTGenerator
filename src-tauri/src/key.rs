use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding, PrivateKeyInfo};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};

use crate::error::{AppError, AppResult};

/// OID 1.2.840.113549.1.1.1
const RSA_ENCRYPTION_OID: &str = "1.2.840.113549.1.1.1";

pub fn rsa_from_pkcs8(der: &[u8]) -> AppResult<RsaPrivateKey> {
    let info = PrivateKeyInfo::try_from(der)
        .map_err(|e| AppError::Crypto(format!("clé PKCS#8 illisible : {e}")))?;
    if info.algorithm.oid.to_string() != RSA_ENCRYPTION_OID {
        return Err(AppError::NotRsa);
    }
    RsaPrivateKey::from_pkcs8_der(der)
        .map_err(|e| AppError::Crypto(format!("clé RSA illisible : {e}")))
}

pub fn key_size_bits(key: &RsaPrivateKey) -> usize {
    key.size() * 8
}

pub fn private_pem(key: &RsaPrivateKey) -> AppResult<String> {
    key.to_pkcs8_pem(LineEnding::LF)
        .map(|pem| pem.to_string())
        .map_err(|e| AppError::Crypto(e.to_string()))
}

pub fn public_pem(key: &RsaPrivateKey) -> AppResult<String> {
    RsaPublicKey::from(key)
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| AppError::Crypto(e.to_string()))
}

pub fn public_spki_der(key: &RsaPrivateKey) -> AppResult<Vec<u8>> {
    RsaPublicKey::from(key)
        .to_public_key_der()
        .map(|doc| doc.as_bytes().to_vec())
        .map_err(|e| AppError::Crypto(e.to_string()))
}
