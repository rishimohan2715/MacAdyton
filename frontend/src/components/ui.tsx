/**
 * shadcn/ui-style primitives, in the house token system.
 * Kept in one file so the whole vocabulary is readable at a glance.
 */
import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { Slot } from "@radix-ui/react-slot";
import * as CheckboxPrimitive from "@radix-ui/react-checkbox";
import * as TooltipPrimitive from "@radix-ui/react-tooltip";
import { Check } from "lucide-react";
import { cn } from "../lib/utils";

/* ----------------------------- button ----------------------------- */

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-medium transition-all duration-150 disabled:pointer-events-none disabled:opacity-45 [&_svg]:pointer-events-none [&_svg]:size-4 [&_svg]:shrink-0 active:scale-[0.97] select-none",
  {
    variants: {
      variant: {
        default:
          "bg-secondary text-secondary-foreground border border-border hover:bg-accent hover:border-muted-foreground/25",
        primary:
          "bg-primary text-primary-foreground shadow-[0_1px_0_0_hsl(0_0%_100%/0.14)_inset,0_6px_20px_-8px_hsl(var(--primary)/0.9)] hover:brightness-110",
        ghost: "text-muted-foreground hover:bg-accent hover:text-foreground",
        outline: "border border-border bg-transparent hover:bg-accent",
        danger:
          "bg-danger/12 text-danger border border-danger/35 hover:bg-danger/20",
        link: "text-primary underline-offset-4 hover:underline h-auto p-0",
      },
      size: {
        default: "h-9 px-3.5",
        sm: "h-8 px-3 text-[13px]",
        lg: "h-10 px-5",
        icon: "size-9",
        iconSm: "size-7 rounded-md [&_svg]:size-3.5",
      },
    },
    defaultVariants: { variant: "default", size: "default" },
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : "button";
    return (
      <Comp ref={ref} className={cn(buttonVariants({ variant, size }), className)} {...props} />
    );
  }
);
Button.displayName = "Button";

/* ------------------------------ card ------------------------------ */

export const Card = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, ...props }, ref) => (
    <div
      ref={ref}
      className={cn(
        "relative rounded-xl border border-border bg-card text-card-foreground",
        "shadow-[0_1px_2px_hsl(240_10%_4%/0.04),0_8px_24px_-16px_hsl(240_10%_4%/0.25)]",
        className
      )}
      {...props}
    />
  )
);
Card.displayName = "Card";

/* ------------------------------ badge ----------------------------- */

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide transition-colors [&_svg]:size-3.5",
  {
    variants: {
      tone: {
        neutral: "border-border bg-secondary text-muted-foreground",
        benign: "border-ok/35 bg-ok/12 text-ok",
        suspicious: "border-warn/35 bg-warn/12 text-warn",
        malicious: "border-danger/40 bg-danger/14 text-danger",
        unknown: "border-border bg-secondary text-muted-foreground",
        info: "border-info/35 bg-info/12 text-info",
        primary: "border-primary/35 bg-primary/12 text-primary",
      },
    },
    defaultVariants: { tone: "neutral" },
  }
);

export function Badge({
  className,
  tone,
  ...props
}: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ tone }), className)} {...props} />;
}

/* ------------------------------ input ----------------------------- */

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...props }, ref) => (
    <input
      ref={ref}
      className={cn(
        "flex h-9 w-full rounded-md border border-input bg-background/60 px-3 py-1 text-sm",
        "transition-[border-color,box-shadow] placeholder:text-muted-foreground/70",
        "focus:border-ring/60 focus:outline-none focus:ring-[3px] focus:ring-ring/18",
        "disabled:cursor-not-allowed disabled:opacity-50",
        className
      )}
      {...props}
    />
  )
);
Input.displayName = "Input";

export function Field({
  label,
  hint,
  className,
  children,
}: {
  label: string;
  hint?: string;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <label className={cn("flex flex-col gap-1.5", className)}>
      <span className="text-[12px] font-medium text-muted-foreground">{label}</span>
      {children}
      {hint && <span className="text-[11px] text-muted-foreground/75">{hint}</span>}
    </label>
  );
}

/* ---------------------------- checkbox ---------------------------- */

export const Checkbox = React.forwardRef<
  React.ElementRef<typeof CheckboxPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof CheckboxPrimitive.Root>
>(({ className, ...props }, ref) => (
  <CheckboxPrimitive.Root
    ref={ref}
    className={cn(
      "peer size-[18px] shrink-0 rounded-[5px] border border-input bg-background/60 transition-all",
      "data-[state=checked]:border-primary data-[state=checked]:bg-primary data-[state=checked]:text-primary-foreground",
      "focus-visible:outline-none focus-visible:ring-[3px] focus-visible:ring-ring/25",
      "disabled:cursor-not-allowed disabled:opacity-40",
      className
    )}
    {...props}
  >
    <CheckboxPrimitive.Indicator className="flex items-center justify-center text-current">
      <Check className="size-3.5" strokeWidth={3.2} />
    </CheckboxPrimitive.Indicator>
  </CheckboxPrimitive.Root>
));
Checkbox.displayName = "Checkbox";

/* ---------------------------- tooltip ----------------------------- */

export const TooltipProvider = TooltipPrimitive.Provider;

export function Tooltip({
  content,
  side = "bottom",
  children,
}: {
  content: React.ReactNode;
  side?: "top" | "bottom" | "left" | "right";
  children: React.ReactNode;
}) {
  return (
    <TooltipPrimitive.Root>
      <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content
          side={side}
          sideOffset={6}
          className={cn(
            "z-100 overflow-hidden rounded-md border border-border bg-popover px-2.5 py-1.5",
            "text-[12px] text-popover-foreground shadow-lg",
            "data-[state=delayed-open]:animate-in data-[state=closed]:animate-out",
            "data-[state=closed]:fade-out-0 data-[state=delayed-open]:fade-in-0",
            "data-[state=delayed-open]:zoom-in-95"
          )}
        >
          {content}
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  );
}

/* ---------------------------- skeleton ---------------------------- */

export function Skeleton({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "relative overflow-hidden rounded-md bg-muted",
        "after:absolute after:inset-0 after:-translate-x-full after:animate-[shimmer_1.6s_infinite]",
        "after:bg-gradient-to-r after:from-transparent after:via-foreground/8 after:to-transparent",
        className
      )}
      {...props}
    />
  );
}

/* ---------------------------- separator --------------------------- */

export function Separator({ className }: { className?: string }) {
  return <div className={cn("h-px w-full bg-border", className)} />;
}

/* ------------------------------ kbd ------------------------------- */

export function Kbd({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <kbd
      className={cn(
        "rounded-[5px] border border-border bg-secondary px-1.5 py-0.5 font-sans text-[10px] font-semibold text-muted-foreground",
        className
      )}
    >
      {children}
    </kbd>
  );
}

/* ----------------------------- meter ------------------------------ */

export function Meter({
  value,
  tone = "primary",
  className,
}: {
  value: number;
  tone?: "primary" | "ok" | "warn" | "danger";
  className?: string;
}) {
  const bar =
    tone === "danger"
      ? "bg-danger"
      : tone === "warn"
        ? "bg-warn"
        : tone === "ok"
          ? "bg-ok"
          : "brand-gradient";
  return (
    <div className={cn("h-1.5 w-full overflow-hidden rounded-full bg-muted", className)}>
      <div
        className={cn("h-full rounded-full transition-[width] duration-700 ease-out", bar)}
        style={{ width: `${Math.min(100, Math.max(0, value))}%` }}
      />
    </div>
  );
}

/* ------------------------------ dot ------------------------------- */

export function Dot({
  tone,
  pulse,
  className,
}: {
  tone: "ok" | "warn" | "danger" | "info" | "muted" | "benign" | "suspicious" | "malicious" | "unknown" | "running";
  pulse?: boolean;
  className?: string;
}) {
  const color =
    tone === "ok" || tone === "benign"
      ? "bg-ok"
      : tone === "warn" || tone === "suspicious"
        ? "bg-warn"
        : tone === "danger" || tone === "malicious"
          ? "bg-danger"
          : tone === "info" || tone === "running"
            ? "bg-info"
            : "bg-muted-foreground/45";
  return (
    <span className={cn("relative inline-flex size-2 shrink-0", className)}>
      <span className={cn("size-2 rounded-full", color)} />
      {pulse && (
        <span className={cn("absolute inset-0 rounded-full animate-pulse-ring", color)} />
      )}
    </span>
  );
}
