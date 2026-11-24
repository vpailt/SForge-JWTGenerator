use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::cert::{self, CertificateInfo};
use crate::error::{AppError, AppResult};
use crate::jwt::{self, ClaimsInput, SignedJwt};
use crate::key;
use crate::keystore::{self, KeystoreFormat};

/// A keystore is a few KB; anything this large is not one.
const MAX_KEYSTORE_BYTES: u64 = 10 * 1024 * 1024;

/// The decrypted key lives here and only here: the frontend never receives
/// private key material, it asks the backend to sign or to write a file.
#[derive(Default)]
pub struct AppState {
    unlocked: Mutex<Option<UnlockedKey>>,
}

struct UnlockedKey {
    private_key: RsaPrivateKey,
    chain: Vec<Vec<u8>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntrySummary {
    alias: String,
    has_private_key: bool,
    certificate: Option<CertificateInfo>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeystoreInfo {
    path: String,
    file_name: String,
    format: KeystoreFormat,
    /// `None` when the store must be unlocked before its entries can be read (PKCS#12).
    entries: Option<Vec<EntrySummary>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockedInfo {
    alias: String,
    key_size: usize,
    certificate: Option<CertificateInfo>,
    chain_length: usize,
    /// False when the leaf certificate does not carry this key's public half —
    /// a Salesforce app holding that certificate would reject every assertion.
    key_matches_certificate: bool,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum ExportKind {
    Public,
    Private,
    Certificate,
}

fn read_keystore(path: &str) -> AppResult<Vec<u8>> {
    let size = std::fs::metadata(path)?.len();
    if size > MAX_KEYSTORE_BYTES {
        return Err(AppError::Invalid(
            "Fichier trop volumineux pour être un keystore.".into(),
        ));
    }
    Ok(std::fs::read(path)?)
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.is_empty())
}

#[tauri::command]
pub fn inspect_keystore(path: String, password: Option<String>) -> AppResult<KeystoreInfo> {
    let data = read_keystore(&path)?;
    let (format, entries) = keystore::list(&data, non_empty(password).as_deref())?;
    let entries = entries.map(|entries| {
        entries
            .into_iter()
            .map(|entry| EntrySummary {
                alias: entry.alias,
                has_private_key: entry.has_private_key,
                certificate: entry
                    .leaf_cert
                    .as_deref()
                    .and_then(|der| cert::describe(der).ok()),
            })
            .collect()
    });
    let file_name = Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    Ok(KeystoreInfo {
        path,
        file_name,
        format,
        entries,
    })
}

#[tauri::command]
pub fn unlock_entry(
    state: State<'_, AppState>,
    path: String,
    alias: String,
    store_password: String,
    key_password: Option<String>,
) -> AppResult<UnlockedInfo> {
    let data = read_keystore(&path)?;
    let material = keystore::unlock(
        &data,
        &alias,
        &store_password,
        non_empty(key_password).as_deref(),
    )?;
    let private_key = key::rsa_from_pkcs8(&material.pkcs8_der)?;

    let leaf = material.chain.first();
    let certificate = leaf.map(|der| cert::describe(der)).transpose()?;
    let key_matches_certificate = match leaf {
        Some(der) => cert::spki_der(der)? == key::public_spki_der(&private_key)?,
        None => false,
    };

    let info = UnlockedInfo {
        alias: material.alias,
        key_size: key::key_size_bits(&private_key),
        certificate,
        chain_length: material.chain.len(),
        key_matches_certificate,
    };
    *state.unlocked.lock() = Some(UnlockedKey {
        private_key,
        chain: material.chain,
    });
    Ok(info)
}

#[tauri::command]
pub fn sign_jwt(state: State<'_, AppState>, claims: ClaimsInput) -> AppResult<SignedJwt> {
    let guard = state.unlocked.lock();
    let unlocked = guard.as_ref().ok_or(AppError::NoUnlockedKey)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| AppError::Crypto(format!("horloge système invalide : {e}")))?
        .as_secs();
    jwt::sign(&unlocked.private_key, &claims, now)
}

#[tauri::command]
pub fn export_pem(
    state: State<'_, AppState>,
    kind: ExportKind,
    destination: String,
) -> AppResult<()> {
    let guard = state.unlocked.lock();
    let unlocked = guard.as_ref().ok_or(AppError::NoUnlockedKey)?;
    let pem = match kind {
        ExportKind::Private => key::private_pem(&unlocked.private_key)?,
        ExportKind::Public => key::public_pem(&unlocked.private_key)?,
        ExportKind::Certificate => {
            let leaf = unlocked.chain.first().ok_or_else(|| {
                AppError::Invalid("Cette entrée ne contient aucun certificat.".into())
            })?;
            cert::to_pem(leaf)
        }
    };
    std::fs::write(&destination, pem)?;
    Ok(())
}

#[tauri::command]
pub fn clear_key(state: State<'_, AppState>) {
    *state.unlocked.lock() = None;
}
