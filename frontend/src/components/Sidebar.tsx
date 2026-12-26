import { useMemo, useState } from "react";
import {
  Brush,
  Clock,
  FileSearch,
  FolderOpen,
  HardDrive,
  LogOut,
  Moon,
  Plus,
  Search,
  Shield,
  Sparkles,
  Sun,
} from "lucide-react";
import type { Layout, ScanState, ScanSummary, Status } from "../lib/types";
import { basename, cn, fmtSize, splitSize, timeAgo, vKey } from "../lib/utils";
import { Button, Dot, Input, Meter, Separator } from "./ui";
import { AnimatedNumber, AnimatePresence, BlurFade, motion } from "./fx";
import { BrandLockup } from "./Brand";

export const QUICK = [
  { icon: Shield, label: "Scan newest download", prompt: "scan the newest file in my downloads" },
  { icon: Brush, label: "Free up space", prompt: "free up space" },
  { icon: FolderOpen, label: "Organize Downloads", prompt: "organize my downloads" },
  { icon: Clock, label: "Recent scans", prompt: "what did I scan recently?" },
] as const;

function SideLabel({ children }: { children: React.ReactNode }) {
  return (
    <div className="px-2 pb-1 pt-3 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground/70">
      {children}
    </div>
  );
}

export function Sidebar({
  open,
  busy,
  theme,
  layout,
  status,
  scans,
  activeScanId,
  onClose,
  onNewChat,
  onSend,
  onPrefill,
  onOpenScan,
  onEditLayout,
  onToggleTheme,
  onLogout,
}: {
  open: boolean;
  busy: boolean;
  theme: "dark" | "light";
  layout: Layout | null;
  status: Status | null;
  scans: ScanSummary[];
  activeScanId: ScanState["id"];
  onClose: () => void;
  onNewChat: () => void;
  onSend: (prompt: string) => void;
  onPrefill: (text: string) => void;
  onOpenScan: (id: number) => void;
  onEditLayout: () => void;
  onToggleTheme: () => void;
  onLogout: () => void;
}) {
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q
      ? scans.filter(
          (s) =>
            s.file_path.toLowerCase().includes(q) || (s.verdict ?? "").toLowerCase().includes(q)
        )
      : scans;
  }, [scans, query]);

  const usedPct = status
    ? Math.round(((status.disk.total - status.disk.free) / status.disk.total) * 100)
    : 0;
  const free = splitSize(status?.disk.free ?? 0);

  return (
    <aside
      className={cn(
        "fixed inset-y-0 left-0 z-50 flex w-[280px] flex-col border-r border-border bg-card/80 backdrop-blur-xl transition-transform duration-300 lg:static lg:translate-x-0 lg:bg-card/40",
        open ? "translate-x-0" : "-translate-x-full"
      )}
    >
      <div className="px-3 pb-2 pt-3.5">
        <BrandLockup />
      </div>

      <div className="px-3">
        <Button variant="primary" className="w-full justify-start" onClick={onNewChat}>
          <Plus /> New chat
        </Button>
      </div>

      <div className="px-3">
        <SideLabel>Quick actions</SideLabel>
        <div className="flex flex-col gap-0.5">
          {QUICK.slice(0, 3).map((c) => (
            <Button
              key={c.label}
              variant="ghost"
              className="w-full justify-start font-normal"
              disabled={busy}
              onClick={() => {
                onClose();
                onSend(c.prompt);
              }}
            >
              <c.icon /> {c.label}
            </Button>
          ))}
          <Button
            variant="ghost"
            className="w-full justify-start font-normal"
            onClick={() => {
              onClose();
              onPrefill("scan ");
            }}
          >
            <FileSearch /> Scan a path…
          </Button>
        </div>
      </div>

      {/* layout card */}
      <div className="mx-3 mt-3 rounded-xl border border-border bg-background/50 p-3">
        <div className="flex items-center justify-between">
          <span className="text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground/70">
            Your layout
          </span>
          <Button variant="link" className="text-[12px]" onClick={onEditLayout}>
            {layout && layout.groups.length > 0 ? "Edit" : "Set up"}
          </Button>
        </div>
        {layout && layout.groups.length > 0 ? (
          <>
            <div className="mt-2 flex flex-col gap-1">
              {layout.groups.slice(0, 4).map((g) => (
                <div
                  key={g.name}
                  title={`${g.name}: ${g.destination}`}
                  className="flex items-center gap-1.5 text-[12px]"
                >
                  <FolderOpen className="size-3.5 shrink-0 text-muted-foreground" />
                  <span className="truncate font-medium">{g.name}</span>
                  <span className="ml-auto truncate text-[11px] text-muted-foreground">
                    {g.destination.replace(/^~\//, "")}
                  </span>
                </div>
              ))}
              {layout.groups.length > 4 && (
                <div className="text-[11px] text-muted-foreground">
                  +{layout.groups.length - 4} more
                </div>
              )}
            </div>
            <Button
              size="sm"
              className="mt-2.5 w-full"
              disabled={busy}
              onClick={() => {
                onClose();
                onSend("organize my files into my groups");
              }}
            >
              <Sparkles /> Sort my files
            </Button>
          </>
        ) : (
          <p className="mt-1.5 text-[12px] leading-relaxed text-muted-foreground">
            Tell me where work, games, designs and so on should live, and I will sort files there.
          </p>
        )}
      </div>

      {/* health */}
      <div className="mx-3 mt-3 rounded-xl border border-border bg-background/50 p-3">
        <div className="flex items-center gap-1.5 text-[12px]">
          <HardDrive className="size-3.5 text-muted-foreground" />
          <span className="font-medium">
            {status ? (
              <>
                <AnimatedNumber value={free.value} decimals={free.decimals} /> {free.unit} free
              </>
            ) : (
              "Storage"
            )}
          </span>
          <span className="ml-auto text-[11px] text-muted-foreground">
            {status ? `${usedPct}% used` : ""}
          </span>
        </div>
        <Meter
          className="mt-2"
          value={usedPct}
          tone={usedPct > 95 ? "danger" : usedPct > 85 ? "warn" : "primary"}
        />
        <div className="mt-2.5 flex flex-wrap gap-1.5">
          <span
            className="inline-flex items-center gap-1.5 rounded-full border border-border bg-secondary px-2 py-0.5 text-[11px] text-muted-foreground"
            title={status ? status.ollama.model : ""}
          >
            <Dot
              tone={
                !status
                  ? "muted"
                  : status.ollama.ok
                    ? status.ollama.model_ready
                      ? "ok"
                      : "warn"
                    : "danger"
              }
              pulse={!!status?.ollama.ok && !!status?.ollama.model_ready}
            />
            {!status
              ? "Checking…"
              : !status.ollama.ok
                ? "Ollama offline"
                : status.ollama.model_ready
                  ? "Model ready"
                  : "Model missing"}
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-secondary px-2 py-0.5 text-[11px] text-muted-foreground">
            <Dot tone={!status ? "muted" : status.clamav ? "ok" : "warn"} />
            {!status ? "…" : status.clamav ? "Antivirus on" : "No antivirus"}
          </span>
        </div>
      </div>

      {/* history */}
      <div className="mt-1 px-3">
        <SideLabel>Recent scans</SideLabel>
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="h-8 pl-8 text-[13px]"
            placeholder="Search scans"
            aria-label="Search scans"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <div className="mt-1.5 min-h-0 flex-1 overflow-y-auto scrollbar-thin px-3 pb-2">
        <AnimatePresence initial={false}>
          {filtered.length === 0 ? (
            <p className="px-2 py-1.5 text-[12px] text-muted-foreground">
              {scans.length === 0 ? "No scans yet." : "No matches."}
            </p>
          ) : (
            filtered.map((s, i) => (
              <BlurFade key={s.id} delay={Math.min(i, 8) * 0.02} y={4} duration={0.28}>
                <button
                  onClick={() => onOpenScan(s.id)}
                  title={s.file_path}
                  className={cn(
                    "mb-0.5 flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors",
                    activeScanId === s.id ? "bg-accent" : "hover:bg-accent/60"
                  )}
                >
                  <Dot tone={s.verdict ? vKey(s.verdict) : "running"} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] font-medium">
                      {basename(s.file_path)}
                    </span>
                    <span className="block truncate text-[11px] text-muted-foreground">
                      {s.verdict ? s.verdict.toLowerCase() : "running"} · {timeAgo(s.started_at)}
                    </span>
                  </span>
                </button>
              </BlurFade>
            ))
          )}
        </AnimatePresence>
      </div>

      <Separator />
      <div className="flex gap-1 p-2">
        <Button
          variant="ghost"
          size="sm"
          className="flex-1 justify-start font-normal"
          onClick={onToggleTheme}
          aria-label="Toggle theme"
        >
          <motion.span
            key={theme}
            initial={{ rotate: -45, opacity: 0 }}
            animate={{ rotate: 0, opacity: 1 }}
            className="inline-flex"
          >
            {theme === "dark" ? <Sun className="size-4" /> : <Moon className="size-4" />}
          </motion.span>
          {theme === "dark" ? "Light" : "Dark"}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          className="flex-1 justify-start font-normal"
          onClick={onLogout}
        >
          <LogOut /> Log out
        </Button>
      </div>
      <div className="px-3 pb-2 text-[10.5px] text-muted-foreground/60">
        {fmtSize(status?.disk.total ?? 0)} volume · local only
      </div>
    </aside>
  );
}
