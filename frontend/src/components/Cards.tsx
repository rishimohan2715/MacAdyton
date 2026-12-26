import { useMemo, useState } from "react";
import {
  ChevronRight,
  FileText,
  FolderOpen,
  HardDrive,
  LoaderCircle,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  SlidersHorizontal,
  Sparkles,
  Square,
  Undo2,
} from "lucide-react";
import type { ChatMessage, Plan, PlanItem, ScanState, ScanStatus } from "../lib/types";
import { stepStates } from "../lib/types";
import { basename, cn, fmtElapsed, fmtSize, splitSize, vKey, type VKey } from "../lib/utils";
import { Badge, Button, Card, Checkbox, Meter } from "./ui";
import {
  AnimatedNumber,
  AnimatePresence,
  BlurFade,
  BorderBeam,
  ShimmerButton,
  TextShimmer,
  motion,
} from "./fx";
import { useNow } from "../lib/useNow";

/* ------------------------------ verdict --------------------------- */

export const VerdictIcon = {
  benign: ShieldCheck,
  suspicious: ShieldAlert,
  malicious: ShieldX,
  unknown: Shield,
} as const;

export function VerdictBadge({ verdict }: { verdict: string | null | undefined }) {
  const k = vKey(verdict);
  const I = VerdictIcon[k];
  return (
    <Badge tone={k}>
      <I />
      {k}
    </Badge>
  );
}

/* ------------------------------ stepper --------------------------- */

export function Stepper({ scan }: { scan: ScanState }) {
  const steps = stepStates(scan);
  return (
    <div className="flex gap-1.5" aria-label="Scan progress">
      {steps.map((s, i) => (
        <div key={s.label} className="flex flex-1 flex-col gap-1.5">
          <div className="h-[3px] overflow-hidden rounded-full bg-muted">
            <motion.div
              className={cn(
                "h-full rounded-full",
                s.state === "done"
                  ? "brand-gradient"
                  : s.state === "running"
                    ? "bg-primary"
                    : s.state === "skipped"
                      ? "bg-muted-foreground/30"
                      : "bg-transparent"
              )}
              initial={{ width: 0 }}
              animate={{
                width: s.state === "done" || s.state === "skipped" ? "100%" : s.state === "running" ? "62%" : "0%",
              }}
              transition={{ duration: 0.5, ease: "easeOut", delay: i * 0.04 }}
            />
          </div>
          <div
            className={cn(
              "flex items-center gap-1 text-[10.5px] font-medium tracking-wide",
              s.state === "pending" ? "text-muted-foreground/55" : "text-muted-foreground"
            )}
          >
            {s.state === "running" ? (
              <TextShimmer className="font-medium">{s.label}</TextShimmer>
            ) : (
              <span className={s.state === "done" ? "text-foreground/80" : undefined}>{s.label}</span>
            )}
            {s.state === "skipped" && <span className="opacity-60">· skipped</span>}
          </div>
        </div>
      ))}
    </div>
  );
}

/* ----------------------------- scan card -------------------------- */

export function ScanCard({
  msg,
  live,
  busy,
  onOpen,
  onStop,
  onRescan,
}: {
  msg: ChatMessage;
  live: ScanState | null;
  busy: boolean;
  onOpen: (key: number) => void;
  onStop: () => void;
  onRescan: (path: string) => void;
}) {
  const isLive = live !== null && live.key === msg.scanKey;
  const running = isLive && live!.status === "running";
  const now = useNow(running);

  const path = isLive ? live!.path : (msg.scanSnap?.path ?? "");
  const verdict = isLive ? live!.verdict : (msg.scanSnap?.verdict ?? null);
  const overview = isLive ? live!.overview : (msg.scanSnap?.overview ?? null);
  const status: ScanStatus = isLive ? live!.status : (msg.scanSnap?.status ?? "done");
  const elapsed = isLive
    ? (live!.finishedAt ?? now) - live!.startedAt
    : (msg.scanSnap?.elapsedMs ?? 0);
  const k: VKey = vKey(verdict);

  return (
    <Card className={cn("overflow-hidden p-4", running && "border-transparent")}>
      {running && <BorderBeam duration={4.5} />}
      <div className="relative flex flex-col gap-3.5">
        <div className="flex items-start gap-3">
          <div
            className={cn(
              "grid size-9 shrink-0 place-items-center rounded-lg border",
              status === "done" && k === "malicious"
                ? "border-danger/35 bg-danger/12 text-danger"
                : status === "done" && k === "suspicious"
                  ? "border-warn/35 bg-warn/12 text-warn"
                  : status === "done" && k === "benign"
                    ? "border-ok/35 bg-ok/12 text-ok"
                    : "border-border bg-secondary text-muted-foreground"
            )}
          >
            {running ? (
              <LoaderCircle className="size-4 animate-spin" />
            ) : (
              <FileText className="size-4" />
            )}
          </div>
          <div className="min-w-0 flex-1">
            <div className="truncate text-[14px] font-semibold" title={path}>
              {basename(path) || "Scanning…"}
            </div>
            <div className="mt-0.5 text-[12px] text-muted-foreground">
              {running ? (
                <TextShimmer>{`Scanning · ${fmtElapsed(elapsed)}`}</TextShimmer>
              ) : (
                `${status === "done" ? "Finished" : status} in ${fmtElapsed(elapsed)}`
              )}
            </div>
          </div>
          {status === "done" ? (
            <VerdictBadge verdict={verdict} />
          ) : (
            <Badge tone={status === "error" ? "malicious" : "neutral"}>{status}</Badge>
          )}
        </div>

        {isLive && <Stepper scan={live!} />}

        <AnimatePresence>
          {overview && (
            <motion.p
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              className="line-clamp-3 text-[13px] leading-relaxed text-muted-foreground"
            >
              {overview}
            </motion.p>
          )}
        </AnimatePresence>

        <div className="flex flex-wrap gap-2">
          {running ? (
            <Button variant="danger" size="sm" onClick={onStop}>
              <Square /> Stop
            </Button>
          ) : (
            <Button size="sm" disabled={busy || !path} onClick={() => onRescan(path)}>
              <RefreshCw /> Scan again
            </Button>
          )}
          {msg.scanKey !== undefined && (
            <Button variant="ghost" size="sm" onClick={() => onOpen(msg.scanKey!)}>
              <SlidersHorizontal /> Details
            </Button>
          )}
        </div>
      </div>
    </Card>
  );
}

/* ----------------------------- plan card -------------------------- */

function PlanRow({
  item,
  group,
  maxBytes,
  isUndo,
  idle,
  checked,
  onToggle,
}: {
  item: PlanItem;
  group: string;
  maxBytes: number;
  isUndo: boolean;
  idle: boolean;
  checked: boolean;
  onToggle: () => void;
}) {
  const [open, setOpen] = useState(false);
  const existing = item.label.endsWith("(existing folder)");
  const text = existing ? item.label.replace(" (existing folder)", "") : item.label;
  const Icon = text.endsWith("/") ? FolderOpen : group === "Caches" ? HardDrive : FileText;
  const interactive = !item.locked && !isUndo && idle;
  const size = splitSize(item.bytes);

  return (
    <div
      className={cn(
        "group flex items-start gap-3 rounded-lg px-2.5 py-2 transition-colors",
        interactive && "cursor-pointer hover:bg-accent/60",
        item.locked && "opacity-55"
      )}
      onClick={() => interactive && onToggle()}
    >
      {isUndo ? (
        <span className="w-[18px]" />
      ) : (
        <Checkbox
          className="mt-0.5"
          checked={checked}
          disabled={item.locked || !idle}
          onClick={(e) => e.stopPropagation()}
          onCheckedChange={onToggle}
          aria-label={`Select ${text}`}
        />
      )}

      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <Icon className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate text-[13px] font-medium" title={text}>
            {text}
          </span>
          {existing && (
            <Badge tone="info" className="px-1.5 py-0 text-[10px]">
              existing
            </Badge>
          )}
          {item.locked_reason && (
            <Badge tone="suspicious" className="px-1.5 py-0 text-[10px]">
              {item.locked_reason}
            </Badge>
          )}
        </div>
        <div className="mt-0.5 text-[12px] text-muted-foreground">{item.detail}</div>
        {item.bytes > 0 && (
          <Meter
            className="mt-1.5 h-1"
            value={Math.max(2, (item.bytes / maxBytes) * 100)}
            tone={checked ? "primary" : "ok"}
          />
        )}
        <AnimatePresence>
          {open && item.examples.length > 0 && (
            <motion.ul
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              className="mt-1.5 overflow-hidden text-[11.5px] text-muted-foreground"
            >
              {item.examples.map((e, k) => (
                <li key={k} className="truncate font-mono leading-relaxed">
                  {e}
                </li>
              ))}
            </motion.ul>
          )}
        </AnimatePresence>
      </div>

      <div className="flex shrink-0 items-center gap-1 pt-0.5">
        <span className="text-[12px] tabular-nums text-muted-foreground">
          <AnimatedNumber value={size.value} decimals={size.decimals} /> {size.unit}
        </span>
        {item.examples.length > 0 && (
          <button
            aria-label="Show examples"
            className="grid size-6 place-items-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            onClick={(e) => {
              e.stopPropagation();
              setOpen((o) => !o);
            }}
          >
            <ChevronRight className={cn("size-3.5 transition-transform", open && "rotate-90")} />
          </button>
        )}
      </div>
    </div>
  );
}

export function PlanCard({
  plan,
  disabled,
  onApply,
}: {
  plan: Plan;
  disabled: boolean;
  onApply: (plan: Plan, selected: string[]) => Promise<boolean>;
}) {
  const isUndo = plan.action === "undo";
  const [checked, setChecked] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(plan.items.map((i) => [i.id, i.selected && !i.locked]))
  );
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [state, setState] = useState<"idle" | "working" | "done" | "dismissed">("idle");

  const groups = useMemo(() => {
    const order: string[] = [];
    const map: Record<string, PlanItem[]> = {};
    for (const it of plan.items) {
      const g = it.group || (plan.kind === "organize" ? "Folders" : "Items");
      if (!map[g]) {
        map[g] = [];
        order.push(g);
      }
      map[g].push(it);
    }
    return order.map((name) => ({ name, items: map[name] }));
  }, [plan]);

  const maxBytes = Math.max(1, ...plan.items.map((i) => i.bytes));
  const chosen = plan.items.filter((i) => isUndo || checked[i.id]);
  const totalBytes = chosen.reduce((n, i) => n + i.bytes, 0);
  const totalCount = chosen.reduce((n, i) => n + i.count, 0);
  const selectable = plan.items.filter((i) => !i.locked);
  const idle = state === "idle";
  const total = splitSize(totalBytes);

  if (state === "dismissed") {
    return (
      <BlurFade>
        <div className="rounded-lg border border-border bg-muted/40 px-3 py-2 text-[13px] text-muted-foreground">
          Dismissed. Nothing was changed.
        </div>
      </BlurFade>
    );
  }

  const cacheBytes = chosen.filter((i) => i.group === "Caches").reduce((n, i) => n + i.bytes, 0);
  const trashCount = chosen.filter((i) => i.group === "Old files").reduce((n, i) => n + i.count, 0);
  const label = isUndo
    ? "Undo"
    : plan.kind === "clean"
      ? [
          cacheBytes > 0 ? `Clear ${fmtSize(cacheBytes)} of caches` : null,
          trashCount > 0 ? `Trash ${trashCount} file${trashCount === 1 ? "" : "s"}` : null,
        ]
          .filter(Boolean)
          .join(" + ") || "Apply"
      : `Move ${totalCount} file${totalCount === 1 ? "" : "s"}`;

  const HeadIcon = isUndo ? Undo2 : plan.kind === "clean" ? Sparkles : FolderOpen;

  return (
    <Card className="overflow-hidden">
      <div className="flex items-start gap-3 border-b border-border p-4">
        <div className="grid size-9 shrink-0 place-items-center rounded-lg border border-primary/30 bg-primary/10 text-primary">
          <HeadIcon className="size-4" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-[14px] font-semibold">{plan.title}</div>
          <div className="mt-0.5 text-[12px] text-muted-foreground">
            {isUndo ? "Restores everything it moved" : `${chosen.length} of ${plan.items.length} selected`}
          </div>
        </div>
        {!isUndo && (
          <div className="flex shrink-0 gap-1">
            <Button
              variant="ghost"
              size="sm"
              disabled={!idle}
              onClick={() => setChecked(Object.fromEntries(plan.items.map((i) => [i.id, !i.locked])))}
            >
              All
            </Button>
            <Button
              variant="ghost"
              size="sm"
              disabled={!idle}
              onClick={() => setChecked(Object.fromEntries(plan.items.map((i) => [i.id, false])))}
            >
              None
            </Button>
          </div>
        )}
      </div>

      <div className="max-h-[42vh] overflow-y-auto scrollbar-thin p-1.5">
        {groups.map((g) => {
          const isOpen = !collapsed[g.name];
          const gBytes = g.items.reduce((n, i) => n + i.bytes, 0);
          const showHead = groups.length > 1 || g.name !== "Folders";
          return (
            <div key={g.name}>
              {showHead && (
                <button
                  className="flex w-full items-center gap-1.5 rounded-md px-2.5 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground transition-colors hover:bg-accent/60"
                  onClick={() => setCollapsed((c) => ({ ...c, [g.name]: !c[g.name] }))}
                >
                  <ChevronRight className={cn("size-3.5 transition-transform", isOpen && "rotate-90")} />
                  {g.name}
                  <span className="ml-auto font-normal normal-case tracking-normal opacity-75">
                    {g.items.length} · {fmtSize(gBytes)}
                  </span>
                </button>
              )}
              <AnimatePresence initial={false}>
                {isOpen && (
                  <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: "auto" }}
                    exit={{ opacity: 0, height: 0 }}
                    className="overflow-hidden"
                  >
                    {g.items.map((i) => (
                      <PlanRow
                        key={i.id}
                        item={i}
                        group={g.name}
                        maxBytes={maxBytes}
                        isUndo={isUndo}
                        idle={idle}
                        checked={!!checked[i.id]}
                        onToggle={() => setChecked((c) => ({ ...c, [i.id]: !c[i.id] }))}
                      />
                    ))}
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          );
        })}
      </div>

      {((plan.notes ?? []).length > 0 || plan.skipped.length > 0) && (
        <div className="flex flex-col gap-1.5 border-t border-border px-4 py-3">
          {(plan.notes ?? []).map((n, idx) => (
            <div
              key={`n${idx}`}
              className="rounded-md border border-warn/30 bg-warn/8 px-2.5 py-1.5 text-[12px] text-warn"
            >
              {n}
            </div>
          ))}
          {plan.skipped.map((sk, idx) => (
            <div key={idx} className="text-[12px] text-muted-foreground">
              Skipped: {sk.label} ({sk.reason})
            </div>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2 border-t border-border bg-muted/30 px-4 py-3">
        {state === "done" ? (
          <div className="text-[13px]">
            <b>Applied.</b> <span className="text-muted-foreground">See the message below.</span>
          </div>
        ) : (
          <>
            <div className="flex-1 text-[12.5px] text-muted-foreground">
              {isUndo ? (
                "Nothing is changed until you press Undo."
              ) : (
                <>
                  <b className="text-foreground">
                    <AnimatedNumber value={totalCount} />
                  </b>{" "}
                  item{totalCount === 1 ? "" : "s"} ·{" "}
                  <b className="text-foreground">
                    <AnimatedNumber value={total.value} decimals={total.decimals} /> {total.unit}
                  </b>{" "}
                  selected
                </>
              )}
            </div>
            <Button variant="ghost" size="sm" disabled={!idle} onClick={() => setState("dismissed")}>
              Dismiss
            </Button>
            <ShimmerButton
              disabled={disabled || !idle || chosen.length === 0 || selectable.length === 0}
              onClick={async () => {
                setState("working");
                const ok = await onApply(
                  plan,
                  chosen.map((i) => i.id)
                );
                setState(ok ? "done" : "idle");
              }}
            >
              {state === "working" ? (
                <LoaderCircle className="animate-spin" />
              ) : (
                <HeadIcon />
              )}
              {state === "working" ? "Working…" : label}
            </ShimmerButton>
          </>
        )}
      </div>
    </Card>
  );
}
