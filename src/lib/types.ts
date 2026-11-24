// Mirrors of the serde structs in src-tauri/src/commands.rs, cert.rs and jwt.rs.

export type KeystoreFormat = "jks" | "pkcs12";

export interface CertificateInfo {
  subject: string;
  commonName: string | null;
  issuer: string;
  serial: string;
  notBefore: number;
  notAfter: number;
  keyAlgorithm: string;
  keySize: number | null;
  sha1Fingerprint: string;
  sha256Fingerprint: string;
}

export interface EntrySummary {
  alias: string;
  hasPrivateKey: boolean;
  certificate: CertificateInfo | null;
}

export interface KeystoreInfo {
  path: string;
  fileName: string;
  format: KeystoreFormat;
  /** null until a PKCS#12 store has been opened with its password. */
  entries: EntrySummary[] | null;
}

export interface UnlockedInfo {
  alias: string;
  keySize: number;
  certificate: CertificateInfo | null;
  chainLength: number;
  keyMatchesCertificate: boolean;
}

export interface ClaimsInput {
  iss: string;
  sub: string;
  aud: string;
  lifetimeSeconds: number;
}

export interface SignedJwt {
  token: string;
  encodedHeader: string;
  encodedPayload: string;
  encodedSignature: string;
  headerJson: string;
  payloadJson: string;
  expiresAt: number;
  signatureVerified: boolean;
}

export type ExportKind = "public" | "private" | "certificate";
