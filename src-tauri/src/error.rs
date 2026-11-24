use serde::{Serialize, Serializer};

/// Every error the frontend can receive. Messages are user-facing, hence French.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Impossible de lire le fichier : {0}")]
    Io(#[from] std::io::Error),

    #[error("Fichier keystore invalide ou corrompu : {0}")]
    Malformed(String),

    #[error("Format JCEKS non pris en charge. Convertissez le keystore en JKS ou PKCS#12 avec keytool -importkeystore.")]
    UnsupportedJceks,

    #[error("Mot de passe du keystore incorrect.")]
    WrongStorePassword,

    #[error("Mot de passe de la clé incorrect. Renseignez le mot de passe de la clé s'il diffère de celui du keystore.")]
    WrongKeyPassword,

    #[error("Alias « {0} » introuvable dans le keystore.")]
    AliasNotFound(String),

    #[error(
        "L'entrée « {0} » est un certificat de confiance : elle ne contient pas de clé privée."
    )]
    NoPrivateKey(String),

    #[error("La clé de l'entrée n'est pas une clé RSA : Salesforce n'accepte que RS256.")]
    NotRsa,

    #[error("Certificat illisible : {0}")]
    Certificate(String),

    #[error("Aucune clé déverrouillée : sélectionnez un certificat et saisissez le mot de passe.")]
    NoUnlockedKey,

    #[error("Erreur cryptographique : {0}")]
    Crypto(String),

    #[error("{0}")]
    Invalid(String),
}

impl Serialize for AppError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;
