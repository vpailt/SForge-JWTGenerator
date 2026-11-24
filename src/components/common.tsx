import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, XCircle } from "lucide-react";
import { cn } from "@/lib/utils";

/** A titled block, styled after jwt.io's "> Title" panels. */
export function Section({
  title,
  actions,
  children,
  footer,
  className,
}: {
  title: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("rounded-xl border bg-muted/40", className)}>
      <header className="flex min-h-[2.5rem] items-center justify-between gap-2 px-4 py-2">
        <h2 className="text-sm font-medium text-muted-foreground">
          <span className="mr-1.5 font-mono-code text-xs">&gt;_</span>
          {title}
        </h2>
        {actions && <div className="flex items-center gap-1">{actions}</div>}
      </header>
      <div className="mx-1 rounded-lg border bg-card p-4 shadow-sm">{children}</div>
      {footer && <div className="px-4 py-2 text-sm">{footer}</div>}
    </section>
  );
}

export function Status({ kind, children }: { kind: "ok" | "warning" | "error"; children: ReactNode }) {
  const Icon = kind === "ok" ? CheckCircle2 : kind === "warning" ? AlertTriangle : XCircle;
  return (
    <div
      className={cn(
        "flex items-start gap-1.5 text-sm",
        kind === "ok" && "text-emerald-600 dark:text-emerald-400",
        kind === "warning" && "text-amber-600 dark:text-amber-400",
        kind === "error" && "text-destructive dark:text-red-400"
      )}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <span className="min-w-0 break-words">{children}</span>
    </div>
  );
}

export function Field({
  label,
  hint,
  htmlFor,
  children,
}: {
  label: ReactNode;
  hint?: ReactNode;
  htmlFor?: string;
  children: ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={htmlFor} className="block text-xs font-medium text-foreground">
        {label}
      </label>
      {children}
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}
