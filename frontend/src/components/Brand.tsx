/**
 * MacAdyton brand.
 *
 * The product is "MacAdyton"; the symbol / short form is "MacAd", set in a
 * gradient tile with a shield cut into it. An adyton is the sealed inner room
 * of a temple — the mark keeps that idea: a guarded inner space.
 */
import { cn } from "../lib/utils";
import { motion } from "motion/react";

export function MacAdMark({
  size = 36,
  className,
  animate = false,
}: {
  size?: number;
  className?: string;
  animate?: boolean;
}) {
  const Tag = animate ? motion.div : "div";
  const anim = animate
    ? {
        initial: { scale: 0.86, opacity: 0, rotate: -8 },
        animate: { scale: 1, opacity: 1, rotate: 0 },
        transition: { type: "spring" as const, stiffness: 240, damping: 18 },
      }
    : {};

  return (
    <Tag
      {...anim}
      className={cn(
        "relative grid shrink-0 place-items-center overflow-hidden brand-gradient",
        "shadow-[0_1px_0_0_hsl(0_0%_100%/0.3)_inset,0_6px_18px_-8px_hsl(var(--brand-via)/0.9)]",
        className
      )}
      style={{ width: size, height: size, borderRadius: size * 0.28 }}
      aria-hidden
    >
      {/* shield silhouette, faint, behind the letters */}
      <svg viewBox="0 0 24 24" className="absolute inset-0 size-full opacity-30" fill="none">
        <path
          d="M12 3.2l7 3v5.3c0 4.4-2.9 7.7-7 9.4-4.1-1.7-7-5-7-9.4V6.2l7-3z"
          stroke="white"
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
      </svg>
      <span
        className="relative font-extrabold leading-none text-white"
        style={{
          fontSize: size * 0.27,
          letterSpacing: "-0.035em",
          // the lime end of the ramp is light, so lift the letters off it
          textShadow: "0 1px 2px hsl(160 80% 12% / 0.55)",
        }}
      >
        MacAd
      </span>
    </Tag>
  );
}

export function BrandLockup({
  size = 36,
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
        <div className="truncate text-[15px] font-semibold tracking-[-0.015em]">
          MacAdyton
        </div>
        {sub && <div className="truncate text-[11px] text-muted-foreground">{sub}</div>}
      </div>
    </div>
  );
}
