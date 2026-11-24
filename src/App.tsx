import { useEffect, useState } from "react";
import { TitleBar } from "@/components/TitleBar";
import { KeystorePanel } from "@/components/KeystorePanel";
import { ClaimsForm, missingClaims, resolveAudience, type ClaimsState } from "@/components/ClaimsForm";
import { JwtOutput } from "@/components/JwtOutput";
import { api } from "@/lib/api";
import type { SignedJwt, UnlockedInfo } from "@/lib/types";
import { errorMessage } from "@/lib/utils";
import { useTheme } from "@/lib/useTheme";

const SIGN_DEBOUNCE_MS = 250;

const INITIAL_CLAIMS: ClaimsState = {
  iss: "",
  sub: "",
  audPreset: "production",
  audCustom: "",
  lifetimeSeconds: 180,
};

export default function App() {
  const { theme, toggle } = useTheme();
  const [unlocked, setUnlocked] = useState<UnlockedInfo | null>(null);
  const [claims, setClaims] = useState<ClaimsState>(INITIAL_CLAIMS);
  const [jwt, setJwt] = useState<SignedJwt | null>(null);
  const [signError, setSignError] = useState<string | null>(null);
  // Bumped by "Régénérer" to re-sign with a fresh exp although nothing else changed.
  const [generation, setGeneration] = useState(0);

  const blockedReason = !unlocked
    ? "Déposez un keystore, choisissez le certificat et déverrouillez-le pour générer le JWT."
    : missingClaims(claims);

  // The token follows the form live, as on jwt.io.
  useEffect(() => {
    setSignError(null);
    if (blockedReason) {
      setJwt(null);
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      api
        .signJwt({
          iss: claims.iss,
          sub: claims.sub,
          aud: resolveAudience(claims),
          lifetimeSeconds: claims.lifetimeSeconds,
        })
        .then((signed) => {
          if (!cancelled) setJwt(signed);
        })
        .catch((e) => {
          if (cancelled) return;
          setJwt(null);
          setSignError(errorMessage(e));
        });
    }, SIGN_DEBOUNCE_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [unlocked, claims, generation, blockedReason]);

  return (
    <div className="flex h-full flex-col bg-chrome">
      <TitleBar theme={theme} onToggleTheme={toggle} />
      <main className="grid min-h-0 flex-1 grid-cols-2 gap-gutter p-gutter pt-0">
        <div className="panel min-h-0 overflow-y-auto">
          <div className="space-y-4 p-4">
            <KeystorePanel unlocked={unlocked} onUnlockedChange={setUnlocked} />
            <ClaimsForm value={claims} onChange={setClaims} />
          </div>
        </div>
        <div className="panel min-h-0 overflow-y-auto">
          <div className="p-4">
            <JwtOutput
              jwt={jwt}
              blockedReason={blockedReason}
              error={signError}
              onRegenerate={() => setGeneration((g) => g + 1)}
            />
          </div>
        </div>
      </main>
    </div>
  );
}
