//! Fixtures were generated with keytool (JDK 25), see `tests/fixtures/`:
//! - `test.jks`: `sfjwt` (key pass = store pass), `other` (key pass `keypass123`), `trusted` (certificate only)
//! - `test.p12`: `sfjwt`
//! - `ec.jks`: `eckey`, an EC key
//! - `sfjwt.key.pem` / `sfjwt.pub.pem`: `sfjwt` from `test.jks` as extracted by openssl
//!
//! Store password is `changeit` everywhere. Throwaway keys, test use only.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsa::pkcs8::DecodePublicKey;
use rsa::RsaPublicKey;

use super::*;
use crate::{cert, jwt, key};

const PASSWORD: &str = "changeit";

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn fixture_text(name: &str) -> String {
    String::from_utf8(fixture(name))
        .expect("utf-8 fixture")
        .replace("\r\n", "\n")
}

#[test]
fn detects_formats() {
    assert_eq!(detect(&fixture("test.jks")).unwrap(), KeystoreFormat::Jks);
    assert_eq!(
        detect(&fixture("test.p12")).unwrap(),
        KeystoreFormat::Pkcs12
    );
    assert!(matches!(
        detect(&[0xCE, 0xCE, 0xCE, 0xCE, 0, 0]),
        Err(AppError::UnsupportedJceks)
    ));
    assert!(matches!(
        detect(b"hello world"),
        Err(AppError::Malformed(_))
    ));
}

#[test]
fn lists_jks_entries_without_password() {
    let (format, entries) = list(&fixture("test.jks"), None).unwrap();
    assert_eq!(format, KeystoreFormat::Jks);
    let entries = entries.expect("JKS is listable without password");
    let mut aliases: Vec<_> = entries
        .iter()
        .map(|e| (e.alias.as_str(), e.has_private_key))
        .collect();
    aliases.sort();
    assert_eq!(
        aliases,
        vec![("other", true), ("sfjwt", true), ("trusted", false)]
    );
    assert!(entries.iter().all(|e| e.leaf_cert.is_some()));
}

#[test]
fn rejects_wrong_jks_store_password() {
    assert!(matches!(
        list(&fixture("test.jks"), Some("nope")),
        Err(AppError::WrongStorePassword)
    ));
    assert!(matches!(
        unlock(&fixture("test.jks"), "sfjwt", "nope", None),
        Err(AppError::WrongStorePassword)
    ));
}

#[test]
fn unlocks_jks_key_identical_to_openssl_extraction() {
    let material = unlock(&fixture("test.jks"), "sfjwt", PASSWORD, None).unwrap();
    let private_key = key::rsa_from_pkcs8(&material.pkcs8_der).unwrap();
    assert_eq!(key::key_size_bits(&private_key), 2048);
    assert_eq!(
        key::private_pem(&private_key).unwrap(),
        fixture_text("sfjwt.key.pem")
    );
    assert_eq!(
        key::public_pem(&private_key).unwrap(),
        fixture_text("sfjwt.pub.pem")
    );
    assert_eq!(cert::to_pem(&material.chain[0]), fixture_text("sfjwt.crt"));
    assert_eq!(
        cert::spki_der(&material.chain[0]).unwrap(),
        key::public_spki_der(&private_key).unwrap()
    );
}

#[test]
fn jks_key_with_its_own_password() {
    let data = fixture("test.jks");
    assert!(matches!(
        unlock(&data, "other", PASSWORD, None),
        Err(AppError::WrongKeyPassword)
    ));
    let material = unlock(&data, "other", PASSWORD, Some("keypass123")).unwrap();
    assert!(key::rsa_from_pkcs8(&material.pkcs8_der).is_ok());
}

#[test]
fn trusted_cert_and_unknown_alias_are_refused() {
    let data = fixture("test.jks");
    assert!(matches!(
        unlock(&data, "trusted", PASSWORD, None),
        Err(AppError::NoPrivateKey(_))
    ));
    assert!(matches!(
        unlock(&data, "missing", PASSWORD, None),
        Err(AppError::AliasNotFound(_))
    ));
}

#[test]
fn ec_key_is_refused_as_not_rsa() {
    let material = unlock(&fixture("ec.jks"), "eckey", PASSWORD, None).unwrap();
    assert!(matches!(
        key::rsa_from_pkcs8(&material.pkcs8_der),
        Err(AppError::NotRsa)
    ));
}

#[test]
fn pkcs12_needs_password_then_unlocks() {
    let data = fixture("test.p12");
    let (format, entries) = list(&data, None).unwrap();
    assert_eq!(format, KeystoreFormat::Pkcs12);
    assert!(entries.is_none());

    assert!(matches!(
        list(&data, Some("nope")),
        Err(AppError::WrongStorePassword)
    ));

    let entries = list(&data, Some(PASSWORD)).unwrap().1.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].alias, "sfjwt");
    assert!(entries[0].has_private_key);

    let material = unlock(&data, "sfjwt", PASSWORD, None).unwrap();
    let private_key = key::rsa_from_pkcs8(&material.pkcs8_der).unwrap();
    let info = cert::describe(&material.chain[0]).unwrap();
    assert_eq!(info.common_name.as_deref(), Some("sfjwt-p12"));
    assert_eq!(
        cert::spki_der(&material.chain[0]).unwrap(),
        key::public_spki_der(&private_key).unwrap()
    );
}

#[test]
fn signs_a_salesforce_assertion_verifiable_with_the_exported_public_key() {
    let material = unlock(&fixture("test.jks"), "sfjwt", PASSWORD, None).unwrap();
    let private_key = key::rsa_from_pkcs8(&material.pkcs8_der).unwrap();
    let claims = jwt::ClaimsInput {
        iss: "3MVG9-consumer-key".into(),
        sub: "integration@example.com".into(),
        aud: "https://login.salesforce.com/".into(),
        lifetime_seconds: 180,
    };

    let signed = jwt::sign(&private_key, &claims, 1_800_000_000).unwrap();
    assert!(signed.signature_verified);
    assert_eq!(signed.expires_at, 1_800_000_180);

    let parts: Vec<_> = signed.token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header = URL_SAFE_NO_PAD.decode(parts[0]).unwrap();
    assert_eq!(header, br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
    assert_eq!(
        String::from_utf8(payload).unwrap(),
        r#"{"iss":"3MVG9-consumer-key","sub":"integration@example.com","aud":"https://login.salesforce.com","exp":1800000180}"#
    );

    let public_key = RsaPublicKey::from_public_key_pem(&fixture_text("sfjwt.pub.pem")).unwrap();
    let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let message = format!("{}.{}", parts[0], parts[1]);
    assert!(jwt::verify(&public_key, message.as_bytes(), &signature));
    assert!(!jwt::verify(&public_key, b"tampered", &signature));
}

#[test]
fn claims_are_validated() {
    let base = jwt::ClaimsInput {
        iss: "key".into(),
        sub: "user@example.com".into(),
        aud: "https://test.salesforce.com".into(),
        lifetime_seconds: 180,
    };
    assert!(jwt::validate(&base).is_ok());
    assert!(jwt::validate(&jwt::ClaimsInput {
        iss: " ".into(),
        ..base.clone()
    })
    .is_err());
    assert!(jwt::validate(&jwt::ClaimsInput {
        sub: String::new(),
        ..base.clone()
    })
    .is_err());
    assert!(jwt::validate(&jwt::ClaimsInput {
        aud: "http://login.salesforce.com".into(),
        ..base.clone()
    })
    .is_err());
    assert!(jwt::validate(&jwt::ClaimsInput {
        lifetime_seconds: 0,
        ..base
    })
    .is_err());
}
