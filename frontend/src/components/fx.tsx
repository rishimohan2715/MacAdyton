/**
 * Motion layer.
 *
 * Components in the style of magicui (BlurFade, NumberTicker, ShimmerButton,
 * BorderBeam, DotPattern, Meteors, AnimatedGradientText, TextShimmer) and
 * motion-primitives (TextEffect, AnimatedGroup, Tilt, Spotlight, InView,
 * Magnetic), written against this project's tokens.
 */
import * as React from "react";
import {
  AnimatePresence,
  motion,
  useInView,
  useMotionTemplate,
  useMotionValue,
  useSpring,
  useTransform,
  type Variants,
} from "motion/react";
import { cn } from "../lib/utils";

/* ---------------------------------------------------------------- */
/* BlurFade — magicui                                                 */
/* ---------------------------------------------------------------- */

export function BlurFade({
  children,
  className,
  delay = 0,
  duration = 0.4,
  y = 6,
  blur = "6px",
  once = true,
}: {
  children: React.ReactNode;
  className?: string;
  delay?: number;
  duration?: number;
  y?: number;
  blur?: string;
  once?: boolean;
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once, margin: "-40px" });
  return (
    <motion.div
      ref={ref}
      initial={{ opacity: 0, y, filter: `blur(${blur})` }}
      animate={inView ? { opacity: 1, y: 0, filter: "blur(0px)" } : undefined}
      exit={{ opacity: 0, y: -4, filter: `blur(${blur})` }}
      transition={{ delay, duration, ease: [0.21, 0.47, 0.32, 0.98] }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

/* ---------------------------------------------------------------- */
/* AnimatedGroup — motion-primitives                                  */
/* ---------------------------------------------------------------- */

const groupVariants: Variants = {
  hidden: {},
  visible: { transition: { staggerChildren: 0.055, delayChildren: 0.04 } },
};
const itemVariants: Variants = {
  hidden: { opacity: 0, y: 10, filter: "blur(4px)" },
  visible: {
    opacity: 1,
    y: 0,
    filter: "blur(0px)",
    transition: { type: "spring", stiffness: 260, damping: 26 },
  },
};

export function AnimatedGroup({
  children,
  className,
  as: As = "div",
}: {
  children: React.ReactNode;
  className?: string;
  as?: "div" | "ul";
}) {
  const MotionTag = As === "ul" ? motion.ul : motion.div;
  return (
    <MotionTag initial="hidden" animate="visible" variants={groupVariants} className={className}>
      {React.Children.map(children, (child, i) =>
        child == null ? null : (
          <motion.div key={i} variants={itemVariants}>
            {child}
          </motion.div>
        )
      )}
    </MotionTag>
  );
}

/* ---------------------------------------------------------------- */
/* TextEffect — motion-primitives (per-character reveal)              */
/* ---------------------------------------------------------------- */

export function TextEffect({
  children,
  className,
  per = "char",
  delay = 0,
}: {
  children: string;
  className?: string;
  per?: "char" | "word";
  delay?: number;
}) {
  const units = per === "char" ? Array.from(children) : children.split(/(\s+)/);
  return (
    <span className={cn("inline-block", className)} aria-label={children}>
      {units.map((u, i) => (
        <motion.span
          key={i}
          aria-hidden
          className="inline-block whitespace-pre"
          initial={{ opacity: 0, y: "0.35em", filter: "blur(5px)" }}
          animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
          transition={{
            delay: delay + i * (per === "char" ? 0.016 : 0.05),
            duration: 0.42,
            ease: [0.22, 1, 0.36, 1],
          }}
        >
          {u}
        </motion.span>
      ))}
    </span>
  );
}

/* ---------------------------------------------------------------- */
/* TextShimmer — magicui                                              */
/* ---------------------------------------------------------------- */

export function TextShimmer({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-block animate-shimmer bg-[length:200%_100%] bg-clip-text text-transparent",
        className
      )}
      style={{
        backgroundImage:
          "linear-gradient(90deg, hsl(var(--muted-foreground)) 0%, hsl(var(--muted-foreground)) 38%, hsl(var(--foreground)) 50%, hsl(var(--muted-foreground)) 62%, hsl(var(--muted-foreground)) 100%)",
      }}
    >
      {children}
    </span>
  );
}

/* ---------------------------------------------------------------- */
/* AnimatedGradientText — magicui                                     */
/* ---------------------------------------------------------------- */

export function AnimatedGradientText({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "animate-shimmer bg-[length:200%_auto] bg-clip-text text-transparent",
        className
      )}
      style={{
        backgroundImage:
          "linear-gradient(90deg, hsl(var(--brand-from)), hsl(var(--brand-to)), hsl(var(--brand-from)))",
      }}
    >
      {children}
    </span>
  );
}

/* ---------------------------------------------------------------- */
/* AnimatedNumber — motion-primitives / NumberTicker — magicui        */
/* ---------------------------------------------------------------- */

export function AnimatedNumber({
  value,
  decimals = 0,
  className,
}: {
  value: number;
  decimals?: number;
  className?: string;
}) {
  const spring = useSpring(0, { stiffness: 110, damping: 22, mass: 0.6 });
  const display = useTransform(spring, (v) =>
    v.toLocaleString(undefined, {
      minimumFractionDigits: decimals,
      maximumFractionDigits: decimals,
    })
  );
  React.useEffect(() => {
    spring.set(Number.isFinite(value) ? value : 0);
  }, [spring, value]);
  return <motion.span className={cn("tabular-nums", className)}>{display}</motion.span>;
}

/* ---------------------------------------------------------------- */
/* BorderBeam — magicui (rotating conic edge light)                   */
/* ---------------------------------------------------------------- */

export function BorderBeam({
  duration = 5,
  className,
}: {
  duration?: number;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "pointer-events-none absolute -inset-px overflow-hidden rounded-[inherit]",
        className
      )}
      aria-hidden
    >
      <motion.div
        className="absolute left-1/2 top-1/2 aspect-square w-[180%] -translate-x-1/2 -translate-y-1/2"
        style={{
          background:
            "conic-gradient(from 0deg, transparent 0deg, hsl(var(--brand-from)) 30deg, hsl(var(--brand-to)) 70deg, transparent 110deg)",
        }}
        animate={{ rotate: 360 }}
        transition={{ duration, repeat: Infinity, ease: "linear" }}
      />
      <div className="absolute inset-px rounded-[inherit] bg-card" />
    </div>
  );
}

/* ---------------------------------------------------------------- */
/* ShimmerButton — magicui                                            */
/* ---------------------------------------------------------------- */

export const ShimmerButton = React.forwardRef<
  HTMLButtonElement,
  React.ButtonHTMLAttributes<HTMLButtonElement>
>(({ className, children, ...props }, ref) => (
  <button
    ref={ref}
    className={cn(
      "group relative inline-flex h-9 items-center justify-center gap-2 overflow-hidden rounded-md px-4",
      "text-sm font-semibold text-white transition-all duration-150 active:scale-[0.97]",
      "brand-gradient-deep shadow-[0_1px_0_0_hsl(0_0%_100%/0.22)_inset,0_8px_24px_-10px_hsl(var(--brand-via)/0.85)]",
      "disabled:pointer-events-none disabled:opacity-45",
      "[&_svg]:size-4 [&_svg]:shrink-0",
      className
    )}
    {...props}
  >
    <span
      aria-hidden
      className="absolute inset-0 -translate-x-full bg-gradient-to-r from-transparent via-white/28 to-transparent transition-transform duration-700 group-hover:translate-x-full"
    />
    <span className="relative inline-flex items-center gap-2">{children}</span>
  </button>
));
ShimmerButton.displayName = "ShimmerButton";

/* ---------------------------------------------------------------- */
/* DotPattern — magicui                                               */
/* ---------------------------------------------------------------- */

export function DotPattern({ className }: { className?: string }) {
  const id = React.useId();
  return (
    <svg
      aria-hidden
      className={cn("pointer-events-none absolute inset-0 h-full w-full fill-foreground/[0.14]", className)}
    >
      <defs>
        <pattern id={id} width={22} height={22} patternUnits="userSpaceOnUse">
          <circle cx={1} cy={1} r={1} />
        </pattern>
      </defs>
      <rect width="100%" height="100%" fill={`url(#${id})`} />
    </svg>
  );
}

/* ---------------------------------------------------------------- */
/* Meteors — magicui                                                  */
/* ---------------------------------------------------------------- */

export function Meteors({ number = 12 }: { number?: number }) {
  const meteors = React.useMemo(
    () =>
      Array.from({ length: number }, (_, i) => ({
        left: `${Math.floor(Math.random() * 100)}%`,
        delay: `${(Math.random() * 1.4).toFixed(2)}s`,
        duration: `${(3 + Math.random() * 4).toFixed(2)}s`,
        key: i,
      })),
    [number]
  );
  return (
    <div aria-hidden className="pointer-events-none absolute inset-0 overflow-hidden">
      {meteors.map((m) => (
        <span
          key={m.key}
          className="absolute top-0 size-0.5 rotate-[215deg] animate-meteor rounded-full bg-foreground/60 shadow-[0_0_0_1px_hsl(var(--foreground)/0.08)] before:absolute before:top-1/2 before:h-px before:w-[46px] before:-translate-y-1/2 before:bg-gradient-to-r before:from-foreground/45 before:to-transparent before:content-['']"
          style={{ left: m.left, animationDelay: m.delay, animationDuration: m.duration }}
        />
      ))}
    </div>
  );
}

/* ---------------------------------------------------------------- */
/* Aurora backdrop                                                    */
/* ---------------------------------------------------------------- */

export function Aurora({ className }: { className?: string }) {
  return (
    <div aria-hidden className={cn("pointer-events-none absolute inset-0 overflow-hidden", className)}>
      <div
        className="absolute -left-1/4 -top-1/3 size-[62rem] animate-aurora rounded-full opacity-[0.22] blur-[120px]"
        style={{
          background:
            "radial-gradient(circle at 30% 30%, hsl(var(--brand-from)), transparent 62%)",
        }}
      />
      <div
        className="absolute -bottom-1/3 -right-1/4 size-[54rem] animate-aurora rounded-full opacity-[0.18] blur-[120px] [animation-delay:-5s]"
        style={{
          background: "radial-gradient(circle at 70% 70%, hsl(var(--brand-to)), transparent 62%)",
        }}
      />
    </div>
  );
}

/* ---------------------------------------------------------------- */
/* Spotlight — motion-primitives (cursor-tracking glow)               */
/* ---------------------------------------------------------------- */

export function Spotlight({
  className,
  size = 320,
  children,
}: {
  className?: string;
  size?: number;
  children: React.ReactNode;
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  const x = useMotionValue(-999);
  const y = useMotionValue(-999);
  const [on, setOn] = React.useState(false);
  const bg = useMotionTemplate`radial-gradient(${size}px circle at ${x}px ${y}px, hsl(var(--brand-from) / 0.16), transparent 72%)`;

  return (
    <div
      ref={ref}
      onMouseMove={(e) => {
        const r = ref.current?.getBoundingClientRect();
        if (!r) return;
        x.set(e.clientX - r.left);
        y.set(e.clientY - r.top);
      }}
      onMouseEnter={() => setOn(true)}
      onMouseLeave={() => setOn(false)}
      className={cn("relative", className)}
    >
      <motion.div
        aria-hidden
        className="pointer-events-none absolute inset-0 rounded-[inherit] transition-opacity duration-300"
        style={{ background: bg, opacity: on ? 1 : 0 }}
      />
      {children}
    </div>
  );
}

/* ---------------------------------------------------------------- */
/* Tilt — motion-primitives                                           */
/* ---------------------------------------------------------------- */

export function Tilt({
  children,
  className,
  max = 6,
}: {
  children: React.ReactNode;
  className?: string;
  max?: number;
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  const rx = useSpring(0, { stiffness: 260, damping: 22 });
  const ry = useSpring(0, { stiffness: 260, damping: 22 });

  return (
    <motion.div
      ref={ref}
      style={{ rotateX: rx, rotateY: ry, transformPerspective: 900 }}
      onMouseMove={(e) => {
        const r = ref.current?.getBoundingClientRect();
        if (!r) return;
        const px = (e.clientX - r.left) / r.width - 0.5;
        const py = (e.clientY - r.top) / r.height - 0.5;
        ry.set(px * max * 2);
        rx.set(-py * max * 2);
      }}
      onMouseLeave={() => {
        rx.set(0);
        ry.set(0);
      }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

/* ---------------------------------------------------------------- */
/* Magnetic — motion-primitives                                       */
/* ---------------------------------------------------------------- */

export function Magnetic({
  children,
  className,
  strength = 0.3,
}: {
  children: React.ReactNode;
  className?: string;
  strength?: number;
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  const x = useSpring(0, { stiffness: 320, damping: 20 });
  const y = useSpring(0, { stiffness: 320, damping: 20 });
  return (
    <motion.div
      ref={ref}
      style={{ x, y }}
      className={cn("inline-flex", className)}
      onMouseMove={(e) => {
        const r = ref.current?.getBoundingClientRect();
        if (!r) return;
        x.set((e.clientX - (r.left + r.width / 2)) * strength);
        y.set((e.clientY - (r.top + r.height / 2)) * strength);
      }}
      onMouseLeave={() => {
        x.set(0);
        y.set(0);
      }}
    >
      {children}
    </motion.div>
  );
}

export { AnimatePresence, motion };
