import { useEffect, useState } from "react";
import { Check, Copy, RefreshCw } from "lucide-react";
import type { SignedJwt } from "@/lib/types";
import { formatDate } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Section, Status } from "@/components/common";
import { JsonView } from "@/components/JsonView";

function useNowSeconds() {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    const id = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(id);
  }, []);
  return now;
}

function formatRemaining(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return m > 0 ? `${m} min ${String(s).padStart(2, "0")} s` : `${s} s`;
}

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // WebView without clipboard permission: fall back to the legacy path.
    const area = document.createElement("textarea");
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
}

function CopyButton({ text, title }: { text: string; title: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="ghost"
      size="icon"
      className="h-7 w-7"
      title={title}
      onClick={() => {
        void copyText(text).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        });
      }}
    >
      {copied ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
    </Button>
  );
}

export function JwtOutput({
  jwt,
  blockedReason,
  error,
  onRegenerate,
}: {
  jwt: SignedJwt | null;
  /** Why no token can be produced yet (missing key or claims). */
  blockedReason: string | null;
  error: string | null;
  onRegenerate: () => void;
}) {
  const now = useNowSeconds();
  const remaining = jwt ? jwt.expiresAt - now : 0;

  return (
    <div className="space-y-4">
      <Section
        title="JWT encodé"
        actions={
          jwt && (
            <>
              <Button variant="ghost" size="icon" className="h-7 w-7" title="Régénérer (nouvel exp)" onClick={onRegenerate}>
                <RefreshCw className="h-4 w-4" />
              </Button>
              <CopyButton text={jwt.token} title="Copier le JWT" />
            </>
          )
        }
        footer={
          error ? (
            <Status kind="error">{error}</Status>
          ) : jwt ? (
            remaining > 0 ? (
              <Status kind={remaining > 30 ? "ok" : "warning"}>
                Expire dans {formatRemaining(remaining)} ({formatDate(jwt.expiresAt)})
              </Status>
            ) : (
              <Status kind="error">Assertion expirée : régénérez-la avant de l'utiliser.</Status>
            )
          ) : undefined
        }
      >
        {jwt ? (
          <p className="font-mono-code select-text break-all text-[13px] leading-relaxed">
            <span className="text-[hsl(var(--jwt-header))]">{jwt.encodedHeader}</span>
            <span className="text-foreground">.</span>
            <span className="text-[hsl(var(--jwt-payload))]">{jwt.encodedPayload}</span>
            <span className="text-foreground">.</span>
            <span className="text-[hsl(var(--jwt-signature))]">{jwt.encodedSignature}</span>
          </p>
        ) : (
          <p className="text-sm text-muted-foreground">{blockedReason ?? "Génération en cours…"}</p>
        )}
      </Section>

      {jwt && (
        <>
          <Section
            title={
              <>
                <span className="text-[hsl(var(--jwt-header))]">Header</span> — algorithme et type
              </>
            }
            actions={<CopyButton text={jwt.headerJson} title="Copier le header" />}
            footer={<Status kind="ok">Header valide</Status>}
          >
            <JsonView json={jwt.headerJson} />
          </Section>

          <Section
            title={
              <>
                <span className="text-[hsl(var(--jwt-payload))]">Payload</span> — claims
              </>
            }
            actions={<CopyButton text={jwt.payloadJson} title="Copier le payload" />}
            footer={<Status kind="ok">Payload valide</Status>}
          >
            <JsonView json={jwt.payloadJson} />
          </Section>

          <Section
            title={
              <>
                <span className="text-[hsl(var(--jwt-signature))]">Signature</span> — RSASHA256
              </>
            }
            footer={
              jwt.signatureVerified ? (
                <Status kind="ok">Signature vérifiée avec la clé publique</Status>
              ) : (
                <Status kind="error">La signature n'a pas pu être vérifiée avec la clé publique.</Status>
              )
            }
          >
            <pre className="font-mono-code whitespace-pre-wrap text-[13px] leading-relaxed text-muted-foreground">
              {"RSASHA256(\n  base64UrlEncode(header) + \".\" +\n  base64UrlEncode(payload),\n  clé privée du certificat\n)"}
            </pre>
          </Section>
        </>
      )}
    </div>
  );
}
