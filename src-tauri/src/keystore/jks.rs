//! Reader for the proprietary Sun JKS keystore format.
//!
//! Layout (big-endian throughout):
//!
//! ```text
//! magic u32 = 0xFEEDFEED | version u32 (1 or 2) | count u32
//! entry*: tag u32 (1 = private key, 2 = trusted cert) | alias UTF | timestamp u64
//!   tag 1: key len u32 | EncryptedPrivateKeyInfo DER | chain len u32 | cert*
//!   tag 2: cert
//!   cert: (v2 only) type UTF | len u32 | DER
//! SHA-1(password UTF-16BE || "Mighty Aphrodite" || every byte above)
//! ```
//!
//! Private keys are wrapped by `sun.security.provider.KeyProtector`, a SHA-1
//! keystream XOR — see [`recover_key`].

use sha1::{Digest, Sha1};

use crate::error::{AppError, AppResult};

pub const MAGIC: u32 = 0xFEED_FEED;
const TAG_PRIVATE_KEY: u32 = 1;
const TAG_TRUSTED_CERT: u32 = 2;
const DIGEST_LEN: usize = 20;
const INTEGRITY_SALT: &[u8] = b"Mighty Aphrodite";
/// OID 1.3.6.1.4.1.42.2.17.1.1 — Sun's proprietary key protection algorithm.
const SUN_KEY_PROTECTOR_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x2a, 0x02, 0x11, 0x01, 0x01];

pub enum JksEntry {
    PrivateKey {
        alias: String,
        encrypted_key: Vec<u8>,
        chain: Vec<Vec<u8>>,
    },
    TrustedCert {
        alias: String,
        cert: Vec<u8>,
    },
}

impl JksEntry {
    pub fn alias(&self) -> &str {
        match self {
            JksEntry::PrivateKey { alias, .. } | JksEntry::TrustedCert { alias, .. } => alias,
        }
    }
}

/// Parses the keystore. With a password, the trailing integrity digest is
/// checked; without one, entries are listed unverified (JKS aliases and
/// certificates are stored in clear, only private keys are encrypted).
pub fn parse(data: &[u8], store_password: Option<&str>) -> AppResult<Vec<JksEntry>> {
    if data.len() < 12 + DIGEST_LEN {
        return Err(AppError::Malformed("fichier trop court".into()));
    }
    let body_len = data.len() - DIGEST_LEN;
    let mut reader = Reader::new(&data[..body_len]);

    if reader.u32()? != MAGIC {
        return Err(AppError::Malformed("signature JKS absente".into()));
    }
    let version = reader.u32()?;
    if version != 1 && version != 2 {
        return Err(AppError::Malformed(format!(
            "version JKS {version} inconnue"
        )));
    }
    let count = reader.u32()?;

    let mut entries = Vec::with_capacity(count.min(1024) as usize);
    for _ in 0..count {
        let tag = reader.u32()?;
        let alias = reader.utf()?;
        let _timestamp = reader.u64()?;
        match tag {
            TAG_PRIVATE_KEY => {
                let key_len = reader.u32()? as usize;
                let encrypted_key = reader.bytes(key_len)?.to_vec();
                let chain_len = reader.u32()?;
                let mut chain = Vec::new();
                for _ in 0..chain_len {
                    chain.push(read_cert(&mut reader, version)?);
                }
                entries.push(JksEntry::PrivateKey {
                    alias,
                    encrypted_key,
                    chain,
                });
            }
            TAG_TRUSTED_CERT => {
                let cert = read_cert(&mut reader, version)?;
                entries.push(JksEntry::TrustedCert { alias, cert });
            }
            other => {
                return Err(AppError::Malformed(format!(
                    "type d'entrée JKS {other} non pris en charge"
                )));
            }
        }
    }

    if let Some(password) = store_password {
        let mut hasher = Sha1::new();
        hasher.update(utf16_be(password));
        hasher.update(INTEGRITY_SALT);
        hasher.update(&data[..body_len]);
        if hasher.finalize().as_slice() != &data[body_len..] {
            return Err(AppError::WrongStorePassword);
        }
    }

    Ok(entries)
}

fn read_cert(reader: &mut Reader, version: u32) -> AppResult<Vec<u8>> {
    if version == 2 {
        let cert_type = reader.utf()?;
        if cert_type != "X.509" {
            return Err(AppError::Malformed(format!(
                "type de certificat « {cert_type} » non pris en charge"
            )));
        }
    }
    let len = reader.u32()? as usize;
    Ok(reader.bytes(len)?.to_vec())
}

/// Decrypts a JKS-protected key into its PKCS#8 `PrivateKeyInfo` DER.
///
/// The protected blob is `salt(20) || ciphertext || check(20)`. The keystream
/// is `SHA1(pwd || salt)`, then `SHA1(pwd || previous block)` for each further
/// 20-byte block; `check` is `SHA1(pwd || plaintext)`, which is the only way
/// to tell a wrong password from a right one.
pub fn recover_key(encrypted_private_key_info: &[u8], password: &str) -> AppResult<Vec<u8>> {
    let protected = extract_protected_key(encrypted_private_key_info)?;
    if protected.len() < 2 * DIGEST_LEN {
        return Err(AppError::Malformed("clé protégée trop courte".into()));
    }
    let salt = &protected[..DIGEST_LEN];
    let ciphertext = &protected[DIGEST_LEN..protected.len() - DIGEST_LEN];
    let check = &protected[protected.len() - DIGEST_LEN..];
    let password_bytes = utf16_be(password);

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut block = salt.to_vec();
    for chunk in ciphertext.chunks(DIGEST_LEN) {
        let mut hasher = Sha1::new();
        hasher.update(&password_bytes);
        hasher.update(&block);
        block = hasher.finalize().to_vec();
        plaintext.extend(chunk.iter().zip(&block).map(|(c, k)| c ^ k));
    }

    let mut hasher = Sha1::new();
    hasher.update(&password_bytes);
    hasher.update(&plaintext);
    if hasher.finalize().as_slice() != check {
        return Err(AppError::WrongKeyPassword);
    }
    Ok(plaintext)
}

/// Pulls the OCTET STRING out of
/// `EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }`.
fn extract_protected_key(der: &[u8]) -> AppResult<&[u8]> {
    let malformed = || AppError::Malformed("EncryptedPrivateKeyInfo invalide".into());

    let (tag, outer, _) = der_tlv(der).ok_or_else(malformed)?;
    if tag != 0x30 {
        return Err(malformed());
    }
    let (tag, algorithm, rest) = der_tlv(outer).ok_or_else(malformed)?;
    if tag != 0x30 {
        return Err(malformed());
    }
    let (tag, oid, _) = der_tlv(algorithm).ok_or_else(malformed)?;
    if tag != 0x06 || oid != SUN_KEY_PROTECTOR_OID {
        return Err(AppError::Malformed(
            "algorithme de protection de clé inconnu (seul le format JKS standard est pris en charge)".into(),
        ));
    }
    let (tag, key, _) = der_tlv(rest).ok_or_else(malformed)?;
    if tag != 0x04 {
        return Err(malformed());
    }
    Ok(key)
}

/// Splits one DER TLV off the front of `input`: (tag, value, remainder).
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first & 0x80 == 0 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// Java's `char[]` password as raw bytes: one big-endian UTF-16 unit per char.
fn utf16_be(password: &str) -> Vec<u8> {
    password.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn bytes(&mut self, len: usize) -> AppResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len());
        let end = end.ok_or_else(|| AppError::Malformed("fin de fichier inattendue".into()))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u16(&mut self) -> AppResult<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> AppResult<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> AppResult<u64> {
        let b = self.bytes(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(b);
        Ok(u64::from_be_bytes(buf))
    }

    /// Java `DataInput.readUTF`: u16 length + modified UTF-8. Aliases are
    /// plain text in practice, so a lossy UTF-8 decode is enough.
    fn utf(&mut self) -> AppResult<String> {
        let len = self.u16()? as usize;
        Ok(String::from_utf8_lossy(self.bytes(len)?).into_owned())
    }
}
