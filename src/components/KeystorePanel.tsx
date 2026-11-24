import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open, save } from "@tauri-apps/plugin-dialog";
import {
  Download,
  Eye,
  EyeOff,
  FileKey2,
  FolderOpen,
  Loader2,
  LockOpen,
  ShieldCheck,
  Upload,
  X,
} from "lucide-react";
import { api } from "@/lib/api";
import type { CertificateInfo, ExportKind, KeystoreInfo, UnlockedInfo } from "@/lib/types";
import { cn, errorMessage, formatDate } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Field, Section, Status } from "@/components/common";

const KEYSTORE_EXTENSIONS = ["jks", "keystore", "p12", "pfx"];
const EXPIRY_WARNING_DAYS = 30;

const EXPORTS: Record<ExportKind, { label: string; suffix: string; filter: string; extensions: string[] }> = {
  public: { label: "Clé publique", suffix: ".pub.pem", filter: "Clé publique PEM", extensions: ["pem"] },
  private: { label: "Clé privée", suffix: ".key.pem", filter: "Clé privée PEM", extensions: ["pem", "key"] },
  certificate: { label: "Certificat", suffix: ".crt", filter: "Certificat X.509", extensions: ["crt", "pem", "cer"] },
};

function validityBadge(cert: CertificateInfo) {
  const now = Date.now() / 1000;
  if (cert.notAfter < now) return <Badge variant="destructive">Expiré</Badge>;
  if (cert.notBefore > now) return <Badge variant="warning">Pas encore valide</Badge>;
  const days = Math.floor((cert.notAfter - now) / 86_400);
  if (days < EXPIRY_WARNING_DAYS) return <Badge variant="warning">Expire dans {days} j</Badge>;
  return <Badge variant="success">Valide</Badge>;
}

function CertificateDetails({ unlocked }: { unlocked: UnlockedInfo }) {
  const cert = unlocked.certificate;
  const rows: [string, string][] = cert
    ? [
        ["Sujet", cert.subject],
        ["Émetteur", cert.issuer],
        ["Validité", `${formatDate(cert.notBefore)}  →  ${formatDate(cert.notAfter)}`],
        ["Clé", `RSA ${unlocked.keySize} bits`],
        ["N° de série", cert.serial],
        ["SHA-256", cert.sha256Fingerprint],
      ]
    : [["Clé", `RSA ${unlocked.keySize} bits`]];

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2">
        <ShieldCheck className="h-4 w-4 text-primary" />
        <span className="font-medium">{cert?.commonName ?? unlocked.alias}</span>
        {cert && validityBadge(cert)}
      </div>
      <dl className="grid grid-cols-[6.5rem_1fr] gap-x-3 gap-y-1 text-xs">
        {rows.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className={cn("min-w-0 break-all", (label === "SHA-256" || label === "N° de série") && "font-mono-code")}>
              {value}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function KeystorePanel({
  unlocked,
  onUnlockedChange,
}: {
  unlocked: UnlockedInfo | null;
  onUnlockedChange: (info: UnlockedInfo | null) => void;
}) {
  const [keystore, setKeystore] = useState<KeystoreInfo | null>(null);
  const [alias, setAlias] = useState<string | null>(null);
  const [storePassword, setStorePassword] = useState("");
  const [keyPassword, setKeyPassword] = useState("");
  const [showKeyPassword, setShowKeyPassword] = useState(false);
  const [revealPassword, setRevealPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const passwordRef = useRef<HTMLInputElement>(null);

  // Any change to what would be unlocked invalidates the key held by the backend.
  const forgetKey = useCallback(() => {
    if (unlocked) {
      onUnlockedChange(null);
      void api.clearKey();
    }
    setExportMessage(null);
  }, [unlocked, onUnlockedChange]);

  const loadKeystore = useCallback(
    async (path: string) => {
      forgetKey();
      setError(null);
      setBusy(true);
      try {
        const info = await api.inspectKeystore(path);
        setKeystore(info);
        setStorePassword("");
        setKeyPassword("");
        setAlias(info.entries?.find((e) => e.hasPrivateKey)?.alias ?? null);
        setTimeout(() => passwordRef.current?.focus(), 0);
      } catch (e) {
        setKeystore(null);
        setAlias(null);
        setError(errorMessage(e));
      } finally {
        setBusy(false);
      }
    },
    [forgetKey]
  );

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        const payload = event.payload;
        if (payload.type === "enter" || payload.type === "over") {
          setDragging(true);
        } else if (payload.type === "leave") {
          setDragging(false);
        } else if (payload.type === "drop") {
          setDragging(false);
          const [first] = payload.paths;
          if (first) void loadKeystore(first);
        }
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch((e) => setError(`Glisser-déposer indisponible : ${errorMessage(e)}`));
    return () => unlisten?.();
  }, [loadKeystore]);

  async function browse() {
    const selected = await open({
      multiple: false,
      directory: false,
      filters: [
        { name: "Keystore", extensions: KEYSTORE_EXTENSIONS },
        { name: "Tous les fichiers", extensions: ["*"] },
      ],
    });
    if (typeof selected === "string") await loadKeystore(selected);
  }

  function reset() {
    forgetKey();
    setKeystore(null);
    setAlias(null);
    setStorePassword("");
    setKeyPassword("");
    setError(null);
  }

  /** PKCS#12 aliases are encrypted: the password must come before the list. */
  async function openPkcs12() {
    if (!keystore) return;
    setError(null);
    setBusy(true);
    try {
      const info = await api.inspectKeystore(keystore.path, storePassword);
      setKeystore(info);
      const firstKey = info.entries?.find((e) => e.hasPrivateKey)?.alias ?? null;
      setAlias(firstKey);
      if (info.entries?.filter((e) => e.hasPrivateKey).length === 1 && firstKey) {
        await unlock(info.path, firstKey);
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function unlock(path = keystore?.path, selectedAlias = alias) {
    if (!path || !selectedAlias) return;
    setError(null);
    setBusy(true);
    try {
      const info = await api.unlockEntry(path, selectedAlias, storePassword, showKeyPassword ? keyPassword : undefined);
      onUnlockedChange(info);
    } catch (e) {
      onUnlockedChange(null);
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    if (keystore?.entries === null) void openPkcs12();
    else void unlock();
  }

  async function exportPem(kind: ExportKind) {
    if (!unlocked) return;
    const spec = EXPORTS[kind];
    setExportMessage(null);
    try {
      const destination = await save({
        defaultPath: `${unlocked.alias}${spec.suffix}`,
        filters: [{ name: spec.filter, extensions: spec.extensions }],
      });
      if (!destination) return;
      await api.exportPem(kind, destination);
      setExportMessage(`${spec.label} enregistrée : ${destination}`);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  const needsPasswordFirst = keystore?.entries === null;

  return (
    <Section
      title="Keystore & certificat"
      actions={
        keystore && (
          <Button variant="ghost" size="icon" className="h-7 w-7" title="Fermer le keystore" onClick={reset}>
            <X className="h-4 w-4" />
          </Button>
        )
      }
      footer={
        error ? (
          <Status kind="error">{error}</Status>
        ) : unlocked ? (
          unlocked.keyMatchesCertificate ? (
            <Status kind="ok">Clé privée valide</Status>
          ) : (
            <Status kind="warning">
              La clé privée ne correspond pas au certificat de l'entrée : Salesforce rejettera la signature.
            </Status>
          )
        ) : undefined
      }
    >
      <div className="space-y-4">
        {/* Drop zone. The drop itself is caught window-wide by Tauri
            (onDragDropEvent), this box only shows where to aim. */}
        <button
          type="button"
          onClick={() => void browse()}
          className={cn(
            "flex w-full items-center gap-3 rounded-lg border-2 border-dashed px-4 py-4 text-left transition-colors",
            dragging ? "border-primary bg-primary/10" : "border-input hover:border-primary/60 hover:bg-accent/40"
          )}
        >
          {busy ? (
            <Loader2 className="h-6 w-6 shrink-0 animate-spin text-primary" />
          ) : keystore ? (
            <FileKey2 className="h-6 w-6 shrink-0 text-primary" />
          ) : (
            <Upload className="h-6 w-6 shrink-0 text-muted-foreground" />
          )}
          <div className="min-w-0 flex-1">
            {keystore ? (
              <>
                <div className="flex items-center gap-2">
                  <span className="truncate text-sm font-medium">{keystore.fileName}</span>
                  <Badge variant="secondary">{keystore.format === "jks" ? "JKS" : "PKCS#12"}</Badge>
                </div>
                <div className="truncate text-xs text-muted-foreground">{keystore.path}</div>
              </>
            ) : (
              <>
                <div className="text-sm font-medium">Déposez un keystore ici</div>
                <div className="text-xs text-muted-foreground">
                  .jks, .p12 ou .pfx — ou cliquez pour parcourir
                </div>
              </>
            )}
          </div>
          <FolderOpen className="h-4 w-4 shrink-0 text-muted-foreground" />
        </button>

        {keystore?.entries && (
          <Field label="Certificat">
            <div className="max-h-44 space-y-1 overflow-y-auto rounded-md border p-1">
              {keystore.entries.length === 0 && (
                <div className="px-2 py-1.5 text-xs text-muted-foreground">Keystore vide.</div>
              )}
              {keystore.entries.map((entry) => {
                const selected = entry.alias === alias;
                return (
                  <button
                    key={entry.alias}
                    type="button"
                    disabled={!entry.hasPrivateKey}
                    title={entry.hasPrivateKey ? undefined : "Certificat de confiance : pas de clé privée pour signer"}
                    onClick={() => {
                      if (entry.alias !== alias) forgetKey();
                      setAlias(entry.alias);
                    }}
                    className={cn(
                      "flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-sm transition-colors disabled:cursor-not-allowed disabled:opacity-50",
                      selected ? "bg-primary/10 ring-1 ring-primary/50" : "hover:bg-accent"
                    )}
                  >
                    <span
                      className={cn(
                        "h-3 w-3 shrink-0 rounded-full border",
                        selected ? "border-primary bg-primary" : "border-input"
                      )}
                    />
                    <span className="font-medium">{entry.alias}</span>
                    {entry.certificate?.commonName && entry.certificate.commonName !== entry.alias && (
                      <span className="truncate text-xs text-muted-foreground">CN={entry.certificate.commonName}</span>
                    )}
                    <span className="ml-auto flex shrink-0 items-center gap-1.5">
                      {entry.certificate && (
                        <span className="text-xs text-muted-foreground">
                          exp. {new Date(entry.certificate.notAfter * 1000).toLocaleDateString("fr-FR")}
                        </span>
                      )}
                      <Badge variant={entry.hasPrivateKey ? "outline" : "secondary"}>
                        {entry.hasPrivateKey ? "Clé privée" : "Certificat seul"}
                      </Badge>
                    </span>
                  </button>
                );
              })}
            </div>
          </Field>
        )}

        {keystore && (
          <form onSubmit={onSubmit} className="space-y-3">
            <Field
              label="Mot de passe du keystore"
              htmlFor="store-password"
              hint={needsPasswordFirst ? "Un keystore PKCS#12 doit être déverrouillé pour lister ses entrées." : undefined}
            >
              <div className="flex gap-2">
                <div className="relative flex-1">
                  <Input
                    id="store-password"
                    ref={passwordRef}
                    type={revealPassword ? "text" : "password"}
                    autoComplete="off"
                    value={storePassword}
                    onChange={(e) => {
                      forgetKey();
                      setStorePassword(e.target.value);
                    }}
                    className="pr-9"
                  />
                  <button
                    type="button"
                    onClick={() => setRevealPassword((v) => !v)}
                    className="absolute inset-y-0 right-0 grid w-9 place-items-center text-muted-foreground hover:text-foreground"
                    title={revealPassword ? "Masquer" : "Afficher"}
                  >
                    {revealPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                <Button type="submit" disabled={busy || (!needsPasswordFirst && !alias)}>
                  <LockOpen className="h-4 w-4" />
                  {needsPasswordFirst ? "Ouvrir" : "Déverrouiller"}
                </Button>
              </div>
            </Field>

            {keystore.format === "jks" && (
              <div className="space-y-2">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={showKeyPassword}
                    onChange={(e) => {
                      forgetKey();
                      setShowKeyPassword(e.target.checked);
                    }}
                    className="accent-[hsl(var(--primary))]"
                  />
                  La clé a un mot de passe différent de celui du keystore
                </label>
                {showKeyPassword && (
                  <Input
                    type="password"
                    autoComplete="off"
                    placeholder="Mot de passe de la clé"
                    value={keyPassword}
                    onChange={(e) => {
                      forgetKey();
                      setKeyPassword(e.target.value);
                    }}
                  />
                )}
              </div>
            )}
          </form>
        )}

        {unlocked && (
          <div className="space-y-3 rounded-lg border bg-muted/30 p-3">
            <CertificateDetails unlocked={unlocked} />
            <div className="flex flex-wrap gap-2">
              {(Object.keys(EXPORTS) as ExportKind[]).map((kind) => (
                <Button key={kind} variant="outline" size="sm" onClick={() => void exportPem(kind)}>
                  <Download className="h-3.5 w-3.5" />
                  {EXPORTS[kind].label}
                </Button>
              ))}
            </div>
            <p className="text-xs text-muted-foreground">
              Le certificat (.crt) est celui à charger sur l'External Client App. La clé privée est exportée
              non chiffrée (PKCS#8) : ne la versionnez pas.
            </p>
            {exportMessage && <Status kind="ok">{exportMessage}</Status>}
          </div>
        )}
      </div>
    </Section>
  );
}
