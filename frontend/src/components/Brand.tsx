/**
 * MacAdyton brand.
 *
 * The mark is a delta: no container, no border, transparent behind it, filled
 * with the house lime -> sky ramp. An adyton is the sealed inner chamber of a
 * temple, and the delta is its roof line.
 */
import { useId } from "react";
import { motion } from "motion/react";
import { cn } from "../lib/utils";

export function MacAdMark({
  size = 36,
  className,
  animate = false,
}: {
  size?: number;
  className?: string;
  animate?: boolean;
}) {
  const gid = useId();
  const Svg = animate ? motion.svg : "svg";
  const anim = animate
    ? {
        initial: { scale: 0.8, opacity: 0, y: 4 },
        animate: { scale: 1, opacity: 1, y: 0 },
        transition: { type: "spring" as const, stiffness: 240, damping: 18 },
      }
    : {};

  return (
    <Svg
      {...anim}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden
      className={cn("shrink-0 overflow-visible", className)}
    >
      <defs>
        {/* Horizontal: the delta is widest across, so a diagonal ramp would
            leave the sky end on a few pixels of the apex. */}
        <linearGradient id={gid} x1="0.04" y1="0.65" x2="0.96" y2="0.35">
          <stop offset="0" stopColor="hsl(var(--mark-from))" />
          <stop offset="0.52" stopColor="hsl(var(--mark-via))" />
          <stop offset="1" stopColor="hsl(var(--mark-to))" />
        </linearGradient>
      </defs>
      {/* Stroking with the same paint as the fill rounds the three corners
          without changing the silhouette. */}
      <path
        d="M12 4.3 20.6 19.7H3.4Z"
        fill={`url(#${gid})`}
        stroke={`url(#${gid})`}
        strokeWidth="2.4"
        strokeLinejoin="round"
      />
    </Svg>
  );
}

export function BrandWordmark({ className }: { className?: string }) {
  return (
    <span className={cn("brand-gradient-text font-semibold tracking-[-0.015em]", className)}>
      MacAdyton
    </span>
  );
}

export function BrandLockup({
  size = 30,
  sub = "Private · runs on this Mac",
  className,
  animate = false,
}: {
  size?: number;
  sub?: string | null;
  className?: string;
  animate?: boolean;
}) {
  return (
    <div className={cn("flex items-center gap-2.5", className)}>
      <MacAdMark size={size} animate={animate} />
      <div className="min-w-0 leading-tight">
        <BrandWordmark className="block truncate text-[15px]" />
        {sub && <div className="truncate text-[11px] text-muted-foreground">{sub}</div>}
      </div>
    </div>
  );
}
