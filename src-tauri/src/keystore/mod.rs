mod jks;
mod pkcs12;

use serde::Serialize;

use crate::error::{AppError, AppResult};

const JCEKS_MAGIC: u32 = 0xCECE_CECE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KeystoreFormat {
    Jks,
    Pkcs12,
}

/// One keystore entry as listed, before any private key is decrypted.
pub struct RawEntry {
    pub alias: String,
    pub has_private_key: bool,
    pub leaf_cert: Option<Vec<u8>>,
}

/// A decrypted private key and its certificate chain (leaf first).
pub struct KeyMaterial {
    pub alias: String,
    pub pkcs8_der: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
}

pub fn detect(data: &[u8]) -> AppResult<KeystoreFormat> {
    let magic = data
        .get(..4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| AppError::Malformed("fichier vide ou trop court".into()))?;
    match magic {
        jks::MAGIC => Ok(KeystoreFormat::Jks),
        JCEKS_MAGIC => Err(AppError::UnsupportedJceks),
        // PKCS#12 is a DER SEQUENCE.
        _ if data[0] == 0x30 => Ok(KeystoreFormat::Pkcs12),
        _ => Err(AppError::Malformed(
            "format non reconnu (attendu : JKS, PKCS#12 .p12/.pfx)".into(),
        )),
    }
}

/// Lists the entries. Returns `None` for a PKCS#12 store opened without a
/// password: its aliases live inside the encrypted content.
pub fn list(
    data: &[u8],
    password: Option<&str>,
) -> AppResult<(KeystoreFormat, Option<Vec<RawEntry>>)> {
    let format = detect(data)?;
    let entries = match format {
        KeystoreFormat::Jks => Some(
            jks::parse(data, password)?
                .into_iter()
                .map(|entry| match entry {
                    jks::JksEntry::PrivateKey { alias, chain, .. } => RawEntry {
                        alias,
                        has_private_key: true,
                        leaf_cert: chain.into_iter().next(),
                    },
                    jks::JksEntry::TrustedCert { alias, cert } => RawEntry {
                        alias,
                        has_private_key: false,
                        leaf_cert: Some(cert),
                    },
                })
                .collect(),
        ),
        KeystoreFormat::Pkcs12 => match password {
            Some(password) => Some(pkcs12::list(data, password)?),
            None => None,
        },
    };
    Ok((format, entries))
}

/// Decrypts the private key of `alias`. `key_password` only matters for JKS,
/// where each key may have its own password; it defaults to the store's.
pub fn unlock(
    data: &[u8],
    alias: &str,
    store_password: &str,
    key_password: Option<&str>,
) -> AppResult<KeyMaterial> {
    match detect(data)? {
        KeystoreFormat::Jks => {
            let entry = jks::parse(data, Some(store_password))?
                .into_iter()
                .find(|e| e.alias() == alias)
                .ok_or_else(|| AppError::AliasNotFound(alias.to_string()))?;
            match entry {
                jks::JksEntry::PrivateKey {
                    alias,
                    encrypted_key,
                    chain,
                } => {
                    let pkcs8_der =
                        jks::recover_key(&encrypted_key, key_password.unwrap_or(store_password))?;
                    Ok(KeyMaterial {
                        alias,
                        pkcs8_der,
                        chain,
                    })
                }
                jks::JksEntry::TrustedCert { alias, .. } => Err(AppError::NoPrivateKey(alias)),
            }
        }
        KeystoreFormat::Pkcs12 => pkcs12::unlock(data, alias, store_password),
    }
}

#[cfg(test)]
mod tests;
