import { invoke } from "@tauri-apps/api/core";
import type {
  ClaimsInput,
  ExportKind,
  KeystoreInfo,
  SignedJwt,
  UnlockedInfo,
} from "./types";

export const api = {
  inspectKeystore: (path: string, password?: string) =>
    invoke<KeystoreInfo>("inspect_keystore", { path, password: password ?? null }),

  unlockEntry: (path: string, alias: string, storePassword: string, keyPassword?: string) =>
    invoke<UnlockedInfo>("unlock_entry", {
      path,
      alias,
      storePassword,
      keyPassword: keyPassword ?? null,
    }),

  signJwt: (claims: ClaimsInput) => invoke<SignedJwt>("sign_jwt", { claims }),

  exportPem: (kind: ExportKind, destination: string) =>
    invoke<void>("export_pem", { kind, destination }),

  clearKey: () => invoke<void>("clear_key"),
};
