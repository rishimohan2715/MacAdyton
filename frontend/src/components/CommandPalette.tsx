import { useEffect, useMemo, useRef, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import {
  Brush,
  Clock,
  CornerDownLeft,
  FileSearch,
  FolderOpen,
  LayoutGrid,
  LogOut,
  MessageSquarePlus,
  Moon,
  Search,
  Shield,
  Sparkles,
  Sun,
} from "lucide-react";
import type { ScanSummary } from "../lib/types";
import { basename, cn, timeAgo, vKey } from "../lib/utils";
import { Dot, Kbd } from "./ui";
import { motion } from "./fx";

export interface Command {
  id: string;
  label: string;
  hint?: string;
  group: string;
  icon: React.ComponentType<{ className?: string }>;
  run: () => void;
}

export function useCommands({
  theme,
  scans,
  onSend,
  onPrefill,
  onNewChat,
  onOpenScan,
  onEditLayout,
  onToggleTheme,
  onLogout,
}: {
  theme: "dark" | "light";
  scans: ScanSummary[];
  onSend: (p: string) => void;
  onPrefill: (t: string) => void;
  onNewChat: () => void;
  onOpenScan: (id: number) => void;
  onEditLayout: () => void;
  onToggleTheme: () => void;
  onLogout: () => void;
}): Command[] {
  return useMemo(() => {
    const actions: Command[] = [
      {
        id: "scan-newest",
        label: "Scan my newest download",
        group: "Scan",
        icon: Shield,
        run: () => onSend("scan the newest file in my downloads"),
      },
      {
        id: "scan-path",
        label: "Scan a path…",
        group: "Scan",
        icon: FileSearch,
        run: () => onPrefill("scan "),
      },
      {
        id: "free-space",
        label: "Free up space",
        hint: "caches and old files",
        group: "Tidy",
        icon: Brush,
        run: () => onSend("free up space"),
      },
      {
        id: "organize",
        label: "Organize Downloads",
        group: "Tidy",
        icon: FolderOpen,
        run: () => onSend("organize my downloads"),
      },
      {
        id: "sort-groups",
        label: "Sort files into my groups",
        group: "Tidy",
        icon: Sparkles,
        run: () => onSend("organize my files into my groups"),
      },
      {
        id: "recent",
        label: "What did I scan recently?",
        group: "Tidy",
        icon: Clock,
        run: () => onSend("what did I scan recently?"),
      },
      {
        id: "new-chat",
        label: "New chat",
        group: "App",
        icon: MessageSquarePlus,
        run: onNewChat,
      },
      {
        id: "layout",
        label: "Edit your layout",
        group: "App",
        icon: LayoutGrid,
        run: onEditLayout,
      },
      {
        id: "theme",
        label: theme === "dark" ? "Switch to light theme" : "Switch to dark theme",
        group: "App",
        icon: theme === "dark" ? Sun : Moon,
        run: onToggleTheme,
      },
      { id: "logout", label: "Log out", group: "App", icon: LogOut, run: onLogout },
    ];

    const history: Command[] = scans.slice(0, 12).map((s) => ({
      id: `scan-${s.id}`,
      label: basename(s.file_path),
      hint: `${s.verdict ? s.verdict.toLowerCase() : "running"} · ${timeAgo(s.started_at)}`,
      group: "Recent scans",
      icon: Shield,
      run: () => onOpenScan(s.id),
    }));

    return [...actions, ...history];
  }, [theme, scans, onSend, onPrefill, onNewChat, onOpenScan, onEditLayout, onToggleTheme, onLogout]);
}

export function CommandPalette({
  open,
  onOpenChange,
  commands,
  scans,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  commands: Command[];
  scans: ScanSummary[];
}) {
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
    }
  }, [open]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (c) =>
        c.label.toLowerCase().includes(q) ||
        c.group.toLowerCase().includes(q) ||
        (c.hint ?? "").toLowerCase().includes(q)
    );
  }, [commands, query]);

  useEffect(() => {
    setActive((a) => Math.min(a, Math.max(0, results.length - 1)));
  }, [results.length]);

  const grouped = useMemo(() => {
    const order: string[] = [];
    const map: Record<string, { cmd: Command; index: number }[]> = {};
    results.forEach((cmd, index) => {
      if (!map[cmd.group]) {
        map[cmd.group] = [];
        order.push(cmd.group);
      }
      map[cmd.group].push({ cmd, index });
    });
    return order.map((g) => ({ group: g, items: map[g] }));
  }, [results]);

  const verdictOf = (id: string) => {
    const m = id.match(/^scan-(\d+)$/);
    if (!m) return null;
    const s = scans.find((x) => x.id === Number(m[1]));
    return s ? vKey(s.verdict) : null;
  };

  const choose = (c: Command) => {
    onOpenChange(false);
    // let the dialog unmount before the command moves focus
    requestAnimationFrame(() => c.run());
  };

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay asChild>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            className="fixed inset-0 z-80 bg-black/50 backdrop-blur-sm"
          />
        </Dialog.Overlay>
        <Dialog.Content asChild aria-label="Command palette">
          <motion.div
            initial={{ opacity: 0, scale: 0.97, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            transition={{ type: "spring", stiffness: 340, damping: 28 }}
            className="fixed left-1/2 top-[14vh] z-90 w-[min(560px,94vw)] -translate-x-1/2 overflow-hidden rounded-2xl border border-border bg-popover shadow-[0_30px_80px_-30px_hsl(240_10%_2%/0.9)]"
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((a) => (a + 1) % Math.max(1, results.length));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((a) => (a - 1 + results.length) % Math.max(1, results.length));
              } else if (e.key === "Enter") {
                e.preventDefault();
                const c = results[active];
                if (c) choose(c);
              }
            }}
          >
            <Dialog.Title className="sr-only">Command palette</Dialog.Title>
            <div className="flex items-center gap-2.5 border-b border-border px-4">
              <Search className="size-4 shrink-0 text-muted-foreground" />
              <input
                autoFocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search actions and scans…"
                className="h-12 flex-1 bg-transparent text-[14px] outline-none placeholder:text-muted-foreground/70"
              />
              <Kbd>esc</Kbd>
            </div>

            <div ref={listRef} className="max-h-[52vh] overflow-y-auto scrollbar-thin p-1.5">
              {results.length === 0 ? (
                <p className="px-3 py-6 text-center text-[13px] text-muted-foreground">
                  Nothing matches “{query}”.
                </p>
              ) : (
                grouped.map(({ group, items }) => (
                  <div key={group}>
                    <div className="px-2.5 pb-1 pt-2 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground/70">
                      {group}
                    </div>
                    {items.map(({ cmd, index }) => {
                      const v = verdictOf(cmd.id);
                      return (
                        <button
                          key={cmd.id}
                          onMouseEnter={() => setActive(index)}
                          onClick={() => choose(cmd)}
                          className={cn(
                            "flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors",
                            index === active ? "bg-accent" : "hover:bg-accent/60"
                          )}
                        >
                          {v ? (
                            <Dot tone={v} className="mx-[3px]" />
                          ) : (
                            <cmd.icon className="size-4 shrink-0 text-muted-foreground" />
                          )}
                          <span className="min-w-0 flex-1 truncate text-[13.5px]">{cmd.label}</span>
                          {cmd.hint && (
                            <span className="shrink-0 text-[11.5px] text-muted-foreground">
                              {cmd.hint}
                            </span>
                          )}
                          {index === active && (
                            <CornerDownLeft className="size-3.5 shrink-0 text-muted-foreground" />
                          )}
                        </button>
                      );
                    })}
                  </div>
                ))
              )}
            </div>

            <div className="flex items-center gap-3 border-t border-border bg-muted/30 px-4 py-2 text-[11px] text-muted-foreground">
              <span className="flex items-center gap-1">
                <Kbd>↑</Kbd>
                <Kbd>↓</Kbd> navigate
              </span>
              <span className="flex items-center gap-1">
                <Kbd>↵</Kbd> run
              </span>
              <span className="ml-auto flex items-center gap-1">
                <Kbd>/</Kbd> jump to the message box
              </span>
            </div>
          </motion.div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
