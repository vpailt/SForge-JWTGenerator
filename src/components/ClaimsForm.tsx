import { Input } from "@/components/ui/input";
import { Field, Section, Status } from "@/components/common";
import { cn } from "@/lib/utils";

export type AudiencePreset = "production" | "sandbox" | "custom";

export interface ClaimsState {
  iss: string;
  sub: string;
  audPreset: AudiencePreset;
  audCustom: string;
  lifetimeSeconds: number;
}

/** Salesforce: "the expiration time of the assertion within 3 minutes". */
export const SALESFORCE_MAX_LIFETIME = 180;

export const AUDIENCES: Record<Exclude<AudiencePreset, "custom">, string> = {
  production: "https://login.salesforce.com",
  sandbox: "https://test.salesforce.com",
};

export function resolveAudience(claims: ClaimsState): string {
  return claims.audPreset === "custom" ? claims.audCustom.trim() : AUDIENCES[claims.audPreset];
}

/** What is still missing before a token can be signed, or null. */
export function missingClaims(claims: ClaimsState): string | null {
  const missing: string[] = [];
  if (!claims.iss.trim()) missing.push("le Consumer Key (iss)");
  if (!claims.sub.trim()) missing.push("le username (sub)");
  if (!resolveAudience(claims).startsWith("https://")) missing.push("une audience https:// (aud)");
  if (!Number.isInteger(claims.lifetimeSeconds) || claims.lifetimeSeconds < 1)
    missing.push("une durée de validité positive");
  return missing.length ? `Renseignez ${missing.join(", ")}.` : null;
}

const PRESET_LABELS: Record<AudiencePreset, string> = {
  production: "Production",
  sandbox: "Sandbox",
  custom: "Personnalisée",
};

export function ClaimsForm({
  value,
  onChange,
}: {
  value: ClaimsState;
  onChange: (next: ClaimsState) => void;
}) {
  const set = <K extends keyof ClaimsState>(key: K, v: ClaimsState[K]) => onChange({ ...value, [key]: v });
  const tooLong = value.lifetimeSeconds > SALESFORCE_MAX_LIFETIME;

  return (
    <Section
      title="Payload Salesforce"
      footer={
        tooLong ? (
          <Status kind="warning">
            Salesforce exige une expiration à 3 minutes maximum : un exp plus lointain sera refusé.
          </Status>
        ) : undefined
      }
    >
      <div className="space-y-4">
        <Field label="Consumer Key — iss" htmlFor="iss" hint="Client ID de l'External Client App.">
          <Input
            id="iss"
            className="font-mono-code"
            placeholder="3MVG9..."
            spellCheck={false}
            value={value.iss}
            onChange={(e) => set("iss", e.target.value)}
          />
        </Field>

        <Field label="Username — sub" htmlFor="sub" hint="Utilisateur Salesforce pré-autorisé sur l'application.">
          <Input
            id="sub"
            placeholder="integration.user@acme.com"
            spellCheck={false}
            value={value.sub}
            onChange={(e) => set("sub", e.target.value)}
          />
        </Field>

        <Field
          label="Audience — aud"
          hint={
            value.audPreset === "custom"
              ? "URL d'un site Experience Cloud, par exemple https://acme.my.site.com/partenaires."
              : "Le token est ensuite demandé sur <aud>/services/oauth2/token."
          }
        >
          <div className="flex rounded-md border p-0.5">
            {(Object.keys(PRESET_LABELS) as AudiencePreset[]).map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => set("audPreset", preset)}
                className={cn(
                  "flex-1 rounded px-3 py-1 text-xs font-medium transition-colors",
                  value.audPreset === preset
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:bg-accent hover:text-accent-foreground"
                )}
              >
                {PRESET_LABELS[preset]}
              </button>
            ))}
          </div>
          {value.audPreset === "custom" ? (
            <Input
              placeholder="https://..."
              spellCheck={false}
              value={value.audCustom}
              onChange={(e) => set("audCustom", e.target.value)}
            />
          ) : (
            <div className="font-mono-code rounded-md bg-muted px-3 py-1.5 text-xs text-muted-foreground">
              {AUDIENCES[value.audPreset]}
            </div>
          )}
        </Field>

        <Field label="Durée de validité — exp" htmlFor="lifetime" hint="En secondes à partir de la génération.">
          <Input
            id="lifetime"
            type="number"
            min={1}
            max={86400}
            className="w-32"
            value={Number.isNaN(value.lifetimeSeconds) ? "" : value.lifetimeSeconds}
            onChange={(e) => set("lifetimeSeconds", e.target.valueAsNumber)}
          />
        </Field>
      </div>
    </Section>
  );
}
