import { useEffect, useState } from "react";
import { Copy, KeyRound, Minus, Moon, Square, Sun, X } from "lucide-react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { cn } from "@/lib/utils";
import type { Theme } from "@/lib/useTheme";

/**
 * The window is undecorated (`tauri.conf.json`), so this bar provides what the
 * OS frame would: the drag region and the three window buttons. Tauri only
 * acts on the element directly under the pointer, so every bare patch carries
 * `data-tauri-drag-region` and no control does.
 */
function WindowControls() {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    const win = getCurrentWindow();
    let unlisten: (() => void) | undefined;
    const sync = () => {
      win.isMaximized().then(setMaximized).catch(() => setMaximized(false));
    };
    sync();
    // Maximise, restore and snap all arrive as a resize.
    win
      .onResized(sync)
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => undefined);
    return () => unlisten?.();
  }, []);

  const btn =
    "grid h-full w-[46px] shrink-0 place-items-center text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground";

  return (
    <div className="flex h-full shrink-0 items-stretch">
      <button
        type="button"
        className={btn}
        title="Réduire"
        aria-label="Réduire la fenêtre"
        onClick={() => void getCurrentWindow().minimize()}
      >
        <Minus className="h-4 w-4" />
      </button>
      <button
        type="button"
        className={btn}
        title={maximized ? "Restaurer" : "Agrandir"}
        aria-label={maximized ? "Restaurer la fenêtre" : "Agrandir la fenêtre"}
        onClick={() => void getCurrentWindow().toggleMaximize()}
      >
        {maximized ? <Copy className="h-3.5 w-3.5 -scale-x-100" /> : <Square className="h-3.5 w-3.5" />}
      </button>
      <button
        type="button"
        className={cn(btn, "hover:bg-[#e81123] hover:text-white focus-visible:bg-[#e81123] focus-visible:text-white")}
        title="Fermer"
        aria-label="Fermer la fenêtre"
        onClick={() => void getCurrentWindow().close()}
      >
        <X className="h-4 w-4" />
      </button>
    </div>
  );
}

export function TitleBar({ theme, onToggleTheme }: { theme: Theme; onToggleTheme: () => void }) {
  return (
    <header data-tauri-drag-region className="relative z-30 flex h-9 shrink-0 items-stretch bg-chrome pl-3 text-sm">
      <div data-tauri-drag-region className="flex shrink-0 items-center gap-2 pr-3">
        <KeyRound data-tauri-drag-region className="h-4 w-4 shrink-0 text-primary" />
        <span data-tauri-drag-region className="select-none whitespace-nowrap text-xs font-semibold">
          SForge JWT Generator
        </span>
        <span data-tauri-drag-region className="select-none whitespace-nowrap text-xs text-muted-foreground">
          OAuth 2.0 JWT Bearer — Salesforce
        </span>
      </div>

      <div data-tauri-drag-region className="flex-1" />

      <div data-tauri-drag-region className="flex shrink-0 items-center pr-1">
        <button
          type="button"
          onClick={onToggleTheme}
          title={theme === "dark" ? "Passer en thème clair" : "Passer en thème sombre"}
          aria-label="Changer de thème"
          className="grid h-6 w-6 place-items-center rounded-full bg-accent/60 text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
        >
          {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </button>
      </div>

      <WindowControls />
    </header>
  );
}
