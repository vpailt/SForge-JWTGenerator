use p12_keystore::error::Error as P12Error;
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};

use super::{KeyMaterial, RawEntry};
use crate::error::{AppError, AppResult};

fn open(data: &[u8], password: &str) -> AppResult<KeyStore> {
    // Relaxed: keep keys whose certificate bag is not linked by localKeyId,
    // rather than silently dropping them.
    KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Relaxed).map_err(map_error)
}

fn map_error(error: P12Error) -> AppError {
    match error {
        P12Error::MacError(_) | P12Error::UnpadError | P12Error::Pkcs5Error(_) => {
            AppError::WrongStorePassword
        }
        other => AppError::Malformed(other.to_string()),
    }
}

pub fn list(data: &[u8], password: &str) -> AppResult<Vec<RawEntry>> {
    let store = open(data, password)?;
    Ok(store
        .entries()
        .filter_map(|(alias, entry)| match entry {
            KeyStoreEntry::PrivateKeyChain(chain) => Some(RawEntry {
                alias: alias.clone(),
                has_private_key: true,
                leaf_cert: chain.certs().first().map(|c| c.as_der().to_vec()),
            }),
            KeyStoreEntry::Certificate(cert) => Some(RawEntry {
                alias: alias.clone(),
                has_private_key: false,
                leaf_cert: Some(cert.as_der().to_vec()),
            }),
            KeyStoreEntry::Secret(_) => None,
        })
        .collect())
}

pub fn unlock(data: &[u8], alias: &str, password: &str) -> AppResult<KeyMaterial> {
    let store = open(data, password)?;
    match store.entry(alias) {
        Some(KeyStoreEntry::PrivateKeyChain(chain)) => Ok(KeyMaterial {
            alias: alias.to_string(),
            pkcs8_der: chain.key().as_der().to_vec(),
            chain: chain.certs().iter().map(|c| c.as_der().to_vec()).collect(),
        }),
        Some(_) => Err(AppError::NoPrivateKey(alias.to_string())),
        None => Err(AppError::AliasNotFound(alias.to_string())),
    }
}
