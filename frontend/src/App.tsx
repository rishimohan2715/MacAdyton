import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import {
  Brush,
  Clock,
  Command as CommandIcon,
  FileText,
  FolderOpen,
  Menu,
  PanelRight,
  SendHorizontal,
  Shield,
  Sparkles,
  Square,
  Undo2,
} from "lucide-react";
import type {
  ChatCandidate,
  ChatMessage,
  Layout,
  Pass1Result,
  Pass2Result,
  Pass3Result,
  Plan,
  ScanState,
  ScanStatus,
  ScanSummary,
  Status,
  StreamAcc,
  Tab,
  Toast,
} from "./lib/types";
import {
  API_BASE,
  THEME_KEY,
  TOKEN_KEY,
  basename,
  cn,
  consumeSSE,
  errorDetail,
  fmtDate,
  fmtSize,
  vKey,
} from "./lib/utils";
import { Badge, Button, Kbd, Tooltip, TooltipProvider } from "./components/ui";
import {
  AnimatedGradientText,
  AnimatePresence,
  Aurora,
  BlurFade,
  DotPattern,
  Magnetic,
  TextEffect,
  Tilt,
  motion,
} from "./components/fx";
import { MacAdMark } from "./components/Brand";
import { LoginScreen } from "./components/Login";
import { Sidebar } from "./components/Sidebar";
import { PlanCard, ScanCard } from "./components/Cards";
import { Inspector } from "./components/Inspector";
import { LayoutEditor } from "./components/LayoutEditor";
import { CommandPalette, useCommands } from "./components/CommandPalette";
import "./index.css";

const STARTERS = [
  {
    icon: Shield,
    title: "Scan my newest download",
    desc: "Find the latest file and run the full security check.",
    prompt: "scan the newest file in my downloads",
  },
  {
    icon: Brush,
    title: "Free up space",
    desc: "Clear rebuildable caches and old files. You review the plan first.",
    prompt: "free up space",
  },
  {
    icon: FolderOpen,
    title: "Organize Downloads",
    desc: "Group files into topic and type folders. Undo anytime.",
    prompt: "organize my downloads",
  },
  {
    icon: Sparkles,
    title: "Group my files my way",
    desc: "Tell me how you like things grouped, like work, games and designs. I'll remember it.",
    prompt:
      "I want all my work stuff in one place, all my games in one place, all my designs in one place",
  },
] as const;

const CHIPS = [
  { icon: Shield, label: "Scan newest download", prompt: "scan the newest file in my downloads" },
  { icon: Brush, label: "Free up space", prompt: "free up space" },
  { icon: FolderOpen, label: "Organize Downloads", prompt: "organize my downloads" },
  { icon: Clock, label: "Recent scans", prompt: "what did I scan recently?" },
] as const;

export default function App() {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_KEY));
  const [theme, setTheme] = useState<"dark" | "light">(() =>
    localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark"
  );
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(() => window.innerWidth > 1280);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [tab, setTab] = useState<Tab>("summary");
  const [chat, setChat] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [scan, setScan] = useState<ScanState | null>(null);
  const [pastScans, setPastScans] = useState<ScanSummary[]>([]);
  const [status, setStatus] = useState<Status | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [layout, setLayout] = useState<Layout | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const convRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const histPos = useRef(-1);
  const askCtx = useRef<string | null>(null); // the request a clarifying question belongs to
  const lastSent = useRef("");

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  const toast = useCallback((kind: Toast["kind"], text: string) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, kind, text }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4200);
  }, []);

  const logout = useCallback(() => {
    localStorage.removeItem(TOKEN_KEY);
    setToken(null);
  }, []);

  const login = useCallback(async (username: string, password: string): Promise<string | null> => {
    try {
      const body = new URLSearchParams({ username, password });
      const res = await fetch(`${API_BASE}/api/auth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => null);
        return data?.detail || `login failed (${res.status})`;
      }
      const data = (await res.json()) as { access_token: string };
      localStorage.setItem(TOKEN_KEY, data.access_token);
      setToken(data.access_token);
      return null;
    } catch {
      return "Could not reach the backend.";
    }
  }, []);

  const authFetch = useCallback(
    async (url: string, init: RequestInit = {}): Promise<Response> => {
      const headers = new Headers(init.headers);
      if (token) headers.set("Authorization", `Bearer ${token}`);
      const res = await fetch(url, { ...init, headers });
      if (res.status === 401) logout();
      return res;
    },
    [token, logout]
  );

  const loadPastScans = useCallback(async () => {
    if (!token) return;
    try {
      const res = await authFetch(`${API_BASE}/api/scans`);
      if (res.ok) setPastScans((await res.json()) as ScanSummary[]);
    } catch {
      /* backend not reachable yet */
    }
  }, [token, authFetch]);

  const loadStatus = useCallback(async () => {
    if (!token) return;
    try {
      const res = await authFetch(`${API_BASE}/api/status`);
      if (res.ok) setStatus((await res.json()) as Status);
    } catch {
      setStatus(null);
    }
  }, [token, authFetch]);

  const loadLayout = useCallback(async () => {
    if (!token) return;
    try {
      const res = await authFetch(`${API_BASE}/api/layout`);
      if (res.ok) setLayout((await res.json()) as Layout);
    } catch {
      /* backend not reachable yet */
    }
  }, [token, authFetch]);

  useEffect(() => {
    loadLayout();
  }, [loadLayout]);

  useEffect(() => {
    loadPastScans();
    loadStatus();
    const t = setInterval(loadStatus, 30000);
    return () => clearInterval(t);
  }, [loadPastScans, loadStatus]);

  useEffect(() => {
    // With no messages the starters are the whole view; scrolling would push the
    // heading off the top on short windows.
    if (chat.length === 0) return;
    convRef.current?.scrollTo({ top: convRef.current.scrollHeight, behavior: "smooth" });
  }, [chat, busy]);

  // Below `xl` the details panel is an overlay: leaving it open after a resize
  // would hide the conversation behind it, so collapse it as the window narrows.
  useEffect(() => {
    const onResize = () => {
      if (window.innerWidth <= 1280) setInspectorOpen(false);
      if (window.innerWidth >= 1024) setSidebarOpen(false);
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const addChat = useCallback((msg: ChatMessage) => setChat((p) => [...p, msg]), []);

  const finishScanMsg = useCallback(
    (key: number, acc: StreamAcc, status: ScanStatus, finishedAt: number, id: number | null) => {
      setChat((prev) =>
        prev.map((m) =>
          m.scanKey === key
            ? {
                ...m,
                scanSnap: {
                  path: acc.path ?? "",
                  verdict: acc.verdict ?? null,
                  overview: acc.overview ?? null,
                  status,
                  elapsedMs: finishedAt - (acc.startedAt ?? finishedAt),
                  id,
                },
              }
            : m
        )
      );
    },
    []
  );

  const applyEvent = useCallback(
    (event: string, payload: unknown, acc: StreamAcc) => {
      if (event === "assistant") {
        const p = payload as { text: string; ask?: boolean };
        addChat({ role: "assistant", text: p.text });
        if (p.ask) askCtx.current = lastSent.current;
        return;
      }
      if (event === "candidates") {
        const files = (payload as { files: ChatCandidate[] }).files;
        setChat((prev) => {
          const last = prev[prev.length - 1];
          if (last && last.role === "assistant" && !last.candidates && !last.plan && last.scanKey === undefined) {
            return [...prev.slice(0, -1), { ...last, candidates: files }];
          }
          return [...prev, { role: "assistant", text: "", candidates: files }];
        });
        return;
      }
      if (event === "layout") {
        setLayout(payload as Layout);
        return;
      }
      if (event === "plan") {
        const plan = payload as Plan;
        setChat((prev) => {
          const last = prev[prev.length - 1];
          if (last && last.role === "assistant" && !last.candidates && !last.plan && last.scanKey === undefined) {
            return [...prev.slice(0, -1), { ...last, plan }];
          }
          return [...prev, { role: "assistant", text: "", plan }];
        });
        return;
      }

      if (acc.scanKey === undefined) {
        const first = event === "log" ? (payload as { line: string }).line : "";
        const m = first.match(/^scan #(\d+) started for (.*)$/);
        const key = Date.now();
        acc.scanKey = key;
        acc.startedAt = Date.now();
        acc.path = m ? m[2] : (acc.path ?? "");
        setScan({
          key,
          id: m ? Number(m[1]) : null,
          path: acc.path,
          status: "running",
          startedAt: acc.startedAt,
          finishedAt: null,
          log: [],
          pass1: null,
          pass2: null,
          pass3: null,
          overview: null,
          verdict: null,
          note: null,
        });
        addChat({ role: "assistant", text: "", scanKey: key });
        // Only auto-open the details panel when there is room beside the chat; on narrow
        // windows it would cover the conversation, so the scan card's Details button opens it.
        if (window.innerWidth > 1280) setInspectorOpen(true);
        setTab("summary");
      }
      const key = acc.scanKey;
      const patch = (p: Partial<ScanState>) =>
        setScan((prev) => (prev && prev.key === key ? { ...prev, ...p } : prev));

      switch (event) {
        case "log": {
          const line = (payload as { line: string }).line;
          setScan((prev) => (prev && prev.key === key ? { ...prev, log: [...prev.log, line] } : prev));
          break;
        }
        case "pass1":
          patch({ pass1: payload as Pass1Result });
          break;
        case "pass2":
          patch({ pass2: payload as Pass2Result });
          break;
        case "pass3":
          patch({ pass3: payload as Pass3Result });
          break;
        case "overview":
          acc.overview = (payload as { text: string }).text;
          patch({ overview: acc.overview });
          break;
        case "done": {
          const d = payload as { scan_id: number; verdict: string; note?: string };
          const finishedAt = Date.now();
          acc.verdict = d.verdict;
          patch({
            status: "done",
            verdict: d.verdict,
            note: d.note || null,
            finishedAt,
            id: d.scan_id,
          });
          finishScanMsg(key, acc, "done", finishedAt, d.scan_id);
          const vk = vKey(d.verdict);
          toast(
            vk === "benign" ? "ok" : vk === "malicious" ? "error" : "info",
            `${basename(acc.path ?? "")}: ${d.verdict}`
          );
          break;
        }
        default:
          break;
      }
    },
    [addChat, finishScanMsg, toast]
  );

  const runStream = useCallback(
    async (url: string, body: unknown, knownPath?: string) => {
      if (!token || busy) return;
      setBusy(true);
      const acc: StreamAcc = { path: knownPath };
      const controller = new AbortController();
      abortRef.current = controller;
      try {
        const res = await authFetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal: controller.signal,
        });
        if (!res.ok || !res.body)
          throw new Error(errorDetail(await res.text().catch(() => ""), res.status));
        await consumeSSE(res, (event, payload) => applyEvent(event, payload, acc));
      } catch (e) {
        const aborted = (e as Error).name === "AbortError";
        const key = acc.scanKey;
        if (key !== undefined) {
          const now = Date.now();
          setScan((prev) =>
            prev && prev.key === key && prev.status === "running"
              ? { ...prev, status: aborted ? "stopped" : "error", finishedAt: now }
              : prev
          );
          finishScanMsg(key, acc, aborted ? "stopped" : "error", now, null);
        }
        if (aborted) toast("info", "Stopped.");
        else toast("error", (e as Error).message || "Request failed");
      } finally {
        abortRef.current = null;
        setBusy(false);
        loadPastScans();
        loadStatus();
        loadLayout();
      }
    },
    [token, busy, authFetch, applyEvent, finishScanMsg, toast, loadPastScans, loadStatus, loadLayout]
  );

  const stop = useCallback(() => abortRef.current?.abort(), []);

  const send = useCallback(
    (text: string) => {
      const message = text.trim();
      if (!message || busy) return;
      addChat({ role: "user", text: message });
      setInput("");
      histPos.current = -1;
      const ctx = askCtx.current;
      askCtx.current = null;
      lastSent.current = ctx ? `${ctx}. ${message}` : message;
      runStream(`${API_BASE}/api/chat`, ctx ? { message, context: ctx } : { message });
    },
    [busy, addChat, runStream]
  );

  const runScan = useCallback(
    (path: string, label?: string) => {
      if (busy) return;
      addChat({ role: "user", text: label ?? `Scan ${basename(path)}` });
      runStream(`${API_BASE}/api/scan/stream`, { file_path: path }, path);
    },
    [busy, addChat, runStream]
  );

  const applyPlan = useCallback(
    async (plan: Plan, selected: string[]): Promise<boolean> => {
      setBusy(true);
      try {
        const action = plan.action === "undo" ? "undo" : "apply";
        const res = await authFetch(`${API_BASE}/api/tidy/${plan.plan_id}/${action}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ selected_ids: selected }),
        });
        const text = await res.text();
        if (!res.ok) throw new Error(errorDetail(text, res.status));
        const data = JSON.parse(text) as {
          message: string;
          can_undo?: boolean;
          plan_id: string;
        };
        addChat({
          role: "assistant",
          text: data.message,
          undoPlanId: data.can_undo ? data.plan_id : undefined,
        });
        if (action === "undo") {
          setChat((prev) =>
            prev.map((m) => (m.undoPlanId === plan.plan_id ? { ...m, undoPlanId: undefined } : m))
          );
        }
        toast("ok", data.message.split(".")[0] + ".");
        return true;
      } catch (e) {
        toast("error", (e as Error).message || "Request failed");
        return false;
      } finally {
        setBusy(false);
        loadStatus();
      }
    },
    [authFetch, addChat, toast, loadStatus]
  );

  const openScanDetail = useCallback(
    async (id: number) => {
      try {
        const res = await authFetch(`${API_BASE}/api/scans/${id}`);
        if (!res.ok) return;
        const d = await res.json();
        setScan({
          key: Date.now(),
          id,
          path: d.file_path,
          status: "done",
          startedAt: d.started_at * 1000,
          finishedAt: (d.finished_at ?? d.started_at) * 1000,
          log: (d.raw_log || "").split("\n").filter(Boolean),
          pass1: d.pass1_json || null,
          pass2: d.pass2_json || null,
          pass3: d.pass3_json || null,
          overview: d.overview_text || null,
          verdict: d.verdict || null,
          note: null,
        });
        setTab("summary");
        setInspectorOpen(true);
        setSidebarOpen(false);
      } catch {
        toast("error", "Could not load that scan.");
      }
    },
    [authFetch, toast]
  );

  const openLive = useCallback(
    (key: number) => {
      if (scan && scan.key === key) {
        setTab("summary");
        setInspectorOpen(true);
      } else {
        const m = chat.find((x) => x.scanKey === key);
        if (m?.scanSnap?.id) openScanDetail(m.scanSnap.id);
      }
    },
    [scan, chat, openScanDetail]
  );

  const newChat = useCallback(() => {
    setChat([]);
    askCtx.current = null;
    setInput("");
    setSidebarOpen(false);
    inputRef.current?.focus();
  }, []);

  const prefill = useCallback((text: string) => {
    setInput(text);
    setSidebarOpen(false);
    inputRef.current?.focus();
  }, []);

  const commands = useCommands({
    theme,
    scans: pastScans,
    onSend: send,
    onPrefill: prefill,
    onNewChat: newChat,
    onOpenScan: openScanDetail,
    onEditLayout: () => setEditorOpen(true),
    onToggleTheme: () => setTheme((t) => (t === "dark" ? "light" : "dark")),
    onLogout: logout,
  });

  /* keyboard shortcuts */
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      const typing = !!el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA");
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      } else if (e.key === "/" && !typing) {
        e.preventDefault();
        inputRef.current?.focus();
      } else if (e.key === "Escape") {
        setSidebarOpen(false);
        if (window.innerWidth <= 1280) setInspectorOpen(false);
        inputRef.current?.blur();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const userHistory = useMemo(
    () => chat.filter((m) => m.role === "user").map((m) => m.text),
    [chat]
  );

  const onComposerKey = (e: ReactKeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      if (busy) toast("info", "Still working on the last request.");
      else send(input);
    } else if (
      e.key === "ArrowUp" &&
      userHistory.length &&
      (input === "" || histPos.current >= 0)
    ) {
      e.preventDefault();
      histPos.current = Math.min(histPos.current + 1, userHistory.length - 1);
      setInput(userHistory[userHistory.length - 1 - histPos.current]);
    } else if (e.key === "ArrowDown" && histPos.current >= 0) {
      e.preventDefault();
      histPos.current -= 1;
      setInput(histPos.current >= 0 ? userHistory[userHistory.length - 1 - histPos.current] : "");
    }
  };

  if (!token) return <LoginScreen onLogin={login} />;

  const showTyping = busy && !(scan && scan.status === "running");

  return (
    <TooltipProvider delayDuration={300}>
      <div className="relative flex h-full overflow-hidden bg-background">
        <Aurora className="opacity-70" />

        <Sidebar
          open={sidebarOpen}
          busy={busy}
          theme={theme}
          layout={layout}
          status={status}
          scans={pastScans}
          activeScanId={scan?.id ?? null}
          onClose={() => setSidebarOpen(false)}
          onNewChat={newChat}
          onSend={send}
          onPrefill={prefill}
          onOpenScan={openScanDetail}
          onEditLayout={() => setEditorOpen(true)}
          onToggleTheme={() => setTheme(theme === "dark" ? "light" : "dark")}
          onLogout={logout}
        />

        <AnimatePresence>
          {sidebarOpen && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setSidebarOpen(false)}
              className="fixed inset-0 z-40 bg-black/50 backdrop-blur-sm lg:hidden"
            />
          )}
        </AnimatePresence>

        {/* ---------------- conversation ---------------- */}
        <main className="relative flex min-w-0 flex-1 flex-col">
          <header className="flex h-13 shrink-0 items-center gap-2 border-b border-border px-3 backdrop-blur-xl">
            <Button
              variant="ghost"
              size="icon"
              className="lg:hidden"
              aria-label="Open menu"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu />
            </Button>
            <div className="flex items-center gap-2 lg:hidden">
              <MacAdMark size={24} />
            </div>
            <h1 className="hidden text-[14px] font-semibold lg:block">Assistant</h1>
            {busy && (
              <Badge tone="primary" className="ml-1">
                <span className="size-1.5 animate-pulse rounded-full bg-primary" />
                working
              </Badge>
            )}
            <div className="flex-1" />

            <Button
              variant="outline"
              size="sm"
              className="gap-2 text-muted-foreground"
              onClick={() => setPaletteOpen(true)}
            >
              <CommandIcon className="size-3.5 sm:hidden" />
              <span className="hidden sm:inline">Search</span>
              <Kbd className="hidden sm:inline-block">⌘K</Kbd>
            </Button>
            <Tooltip content="Details panel">
              <Button
                variant="ghost"
                size="icon"
                aria-label="Toggle details panel"
                aria-pressed={inspectorOpen}
                onClick={() => setInspectorOpen((o) => !o)}
                className={cn(inspectorOpen && "bg-accent text-foreground")}
              >
                <PanelRight />
              </Button>
            </Tooltip>
          </header>

          <div
            ref={convRef}
            role="log"
            aria-live="polite"
            className="min-h-0 flex-1 overflow-y-auto scrollbar-thin"
          >
            <div className="mx-auto flex w-full max-w-[780px] flex-col gap-5 px-4 py-6">
              {chat.length === 0 && (
                <div className="relative pt-6">
                  <DotPattern className="[mask-image:radial-gradient(420px_circle_at_50%_30%,white,transparent)] opacity-50" />
                  <div className="relative text-center">
                    <BlurFade duration={0.5}>
                      <MacAdMark size={56} className="mx-auto" animate />
                    </BlurFade>
                    <h2 className="mt-4 text-[26px] font-semibold tracking-[-0.025em]">
                      <TextEffect delay={0.15}>What should we scan or tidy?</TextEffect>
                    </h2>
                    <p className="mx-auto mt-2 max-w-[460px] text-balance text-[13.5px] leading-relaxed text-muted-foreground">
                      Scan files for threats, clear caches and old files, or organize a folder.{" "}
                      <AnimatedGradientText className="font-medium">
                        Anything that changes files shows you a plan first.
                      </AnimatedGradientText>
                    </p>
                  </div>

                  <div className="relative mt-7 grid gap-2.5 sm:grid-cols-2">
                    {STARTERS.map((s, i) => (
                      <BlurFade key={s.title} delay={0.1 + i * 0.07} y={10}>
                        <Tilt max={4}>
                          <button
                            disabled={busy}
                            onClick={() => send(s.prompt)}
                            className="group h-full w-full rounded-xl border border-border bg-card/70 p-3.5 text-left transition-all hover:border-primary/35 hover:bg-card disabled:opacity-50"
                          >
                            <span className="mb-2 grid size-8 place-items-center rounded-lg border border-border bg-secondary text-muted-foreground transition-colors group-hover:border-primary/35 group-hover:bg-primary/10 group-hover:text-primary">
                              <s.icon className="size-4" />
                            </span>
                            <span className="block text-[13.5px] font-semibold">{s.title}</span>
                            <span className="mt-0.5 block text-[12.5px] leading-relaxed text-muted-foreground">
                              {s.desc}
                            </span>
                          </button>
                        </Tilt>
                      </BlurFade>
                    ))}
                  </div>
                </div>
              )}

              {chat.map((m, i) =>
                m.role === "user" ? (
                  <BlurFade key={i} y={8} duration={0.3} className="flex justify-end">
                    <div className="max-w-[80%] rounded-2xl rounded-br-md brand-gradient-deep px-3.5 py-2 text-[13.5px] leading-relaxed text-white shadow-[0_6px_20px_-10px_hsl(var(--brand-via)/0.9)]">
                      {m.text}
                    </div>
                  </BlurFade>
                ) : (
                  <BlurFade key={i} y={8} duration={0.3} className="flex gap-3">
                    <span className="mt-0.5 grid size-7 shrink-0 place-items-center rounded-lg border border-border bg-secondary text-primary">
                      <Sparkles className="size-3.5" />
                    </span>
                    <div className="flex min-w-0 flex-1 flex-col gap-2.5">
                      {m.text && (
                        <div className="text-[13.5px] leading-relaxed whitespace-pre-wrap">
                          {m.text}
                        </div>
                      )}

                      {m.candidates && (
                        <div className="flex flex-col gap-1.5">
                          {m.candidates.map((c) => (
                            <button
                              key={c.path}
                              disabled={busy}
                              title={c.path}
                              onClick={() => runScan(c.path)}
                              className="group flex items-center gap-2.5 rounded-xl border border-border bg-card/70 px-3 py-2 text-left transition-all hover:border-primary/35 hover:bg-card disabled:opacity-50"
                            >
                              <FileText className="size-4 shrink-0 text-muted-foreground" />
                              <span className="min-w-0 flex-1">
                                <span className="block truncate text-[13px] font-medium">
                                  {c.name}
                                </span>
                                <span className="block truncate text-[11.5px] text-muted-foreground">
                                  {c.display} · {fmtSize(c.size)} · {fmtDate(c.mtime)}
                                </span>
                              </span>
                              <span className="shrink-0 rounded-md border border-border px-2 py-0.5 text-[11px] text-muted-foreground transition-colors group-hover:border-primary/40 group-hover:bg-primary/10 group-hover:text-primary">
                                Scan
                              </span>
                            </button>
                          ))}
                        </div>
                      )}

                      {m.plan && <PlanCard plan={m.plan} disabled={busy} onApply={applyPlan} />}

                      {m.scanKey !== undefined && (
                        <ScanCard
                          msg={m}
                          live={scan}
                          busy={busy}
                          onOpen={openLive}
                          onStop={stop}
                          onRescan={(p) => runScan(p, `Scan ${basename(p)} again`)}
                        />
                      )}

                      {m.undoPlanId && (
                        <div>
                          <Button
                            size="sm"
                            disabled={busy}
                            onClick={() =>
                              applyPlan(
                                {
                                  plan_id: m.undoPlanId!,
                                  kind: "organize",
                                  action: "undo",
                                  title: "",
                                  items: [],
                                  skipped: [],
                                },
                                []
                              )
                            }
                          >
                            <Undo2 /> Undo
                          </Button>
                        </div>
                      )}
                    </div>
                  </BlurFade>
                )
              )}

              <AnimatePresence>
                {showTyping && (
                  <motion.div
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0 }}
                    className="flex gap-3"
                  >
                    <span className="mt-0.5 grid size-7 shrink-0 place-items-center rounded-lg border border-border bg-secondary text-primary">
                      <Sparkles className="size-3.5" />
                    </span>
                    <div className="flex items-center gap-1 rounded-2xl rounded-bl-md border border-border bg-card px-3 py-2.5">
                      {[0, 1, 2].map((i) => (
                        <motion.span
                          key={i}
                          className="size-1.5 rounded-full bg-muted-foreground"
                          animate={{ opacity: [0.25, 1, 0.25], y: [0, -2, 0] }}
                          transition={{ duration: 1.1, repeat: Infinity, delay: i * 0.16 }}
                        />
                      ))}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </div>

          {/* ---------------- composer ---------------- */}
          <div className="shrink-0 border-t border-border bg-background/70 backdrop-blur-xl">
            <div className="mx-auto w-full max-w-[780px] px-4 py-3">
              {chat.length > 0 && (
                <div className="mb-2 flex flex-wrap gap-1.5">
                  {CHIPS.map((c) => (
                    <button
                      key={c.label}
                      disabled={busy}
                      onClick={() => send(c.prompt)}
                      className="inline-flex items-center gap-1.5 rounded-full border border-border bg-card/60 px-2.5 py-1 text-[12px] text-muted-foreground transition-all hover:border-primary/35 hover:bg-primary/8 hover:text-foreground disabled:opacity-45"
                    >
                      <c.icon className="size-3.5" />
                      {c.label}
                    </button>
                  ))}
                </div>
              )}

              <div className="group relative flex items-center gap-2 rounded-xl border border-border bg-card/80 p-1.5 pl-3.5 transition-all focus-within:border-ring/50 focus-within:ring-[3px] focus-within:ring-ring/15">
                <input
                  ref={inputRef}
                  value={input}
                  onChange={(e) => {
                    setInput(e.target.value);
                    histPos.current = -1;
                  }}
                  onKeyDown={onComposerKey}
                  placeholder={
                    busy ? "Working…" : "Ask me to scan a file, free up space, or organize a folder"
                  }
                  aria-label="Message"
                  className="min-w-0 flex-1 bg-transparent text-[13.5px] outline-none placeholder:text-muted-foreground/70"
                />
                {busy && abortRef.current ? (
                  <Button variant="danger" size="icon" aria-label="Stop" onClick={stop}>
                    <Square />
                  </Button>
                ) : (
                  <Magnetic strength={0.22}>
                    <Button
                      variant="primary"
                      size="icon"
                      aria-label="Send"
                      disabled={busy || !input.trim()}
                      onClick={() => send(input)}
                    >
                      <SendHorizontal />
                    </Button>
                  </Magnetic>
                )}
              </div>

              <div className="mt-1.5 flex flex-wrap items-center gap-3 px-1 text-[11px] text-muted-foreground">
                <span className="flex items-center gap-1">
                  <Kbd>⌘K</Kbd> commands
                </span>
                <span className="flex items-center gap-1">
                  <Kbd>↑</Kbd> previous message
                </span>
                <span className="flex items-center gap-1">
                  <Kbd>/</Kbd> jump to input
                </span>
              </div>
            </div>
          </div>
        </main>

        {/* ---------------- inspector ---------------- */}
        <AnimatePresence>
          {inspectorOpen && (
            <>
              <motion.div
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                onClick={() => setInspectorOpen(false)}
                className="fixed inset-0 z-40 bg-black/50 backdrop-blur-sm xl:hidden"
              />
              <Inspector
                scan={scan}
                tab={tab}
                setTab={setTab}
                busy={busy}
                onClose={() => setInspectorOpen(false)}
                onStop={stop}
                onRescan={(p) => runScan(p, `Scan ${basename(p)} again`)}
                onToast={toast}
              />
            </>
          )}
        </AnimatePresence>

        {editorOpen && (
          <LayoutEditor
            layout={layout}
            authFetch={authFetch}
            onClose={() => setEditorOpen(false)}
            onSaved={setLayout}
            onCleared={() => setLayout({ groups: [], sources: ["downloads", "desktop"] })}
            onToast={toast}
          />
        )}

        <CommandPalette
          open={paletteOpen}
          onOpenChange={setPaletteOpen}
          commands={commands}
          scans={pastScans}
        />

        {/* ---------------- toasts ---------------- */}
        <div
          aria-live="polite"
          className="pointer-events-none fixed bottom-4 right-4 z-100 flex flex-col items-end gap-2"
        >
          <AnimatePresence>
            {toasts.map((t) => (
              <motion.button
                key={t.id}
                layout
                initial={{ opacity: 0, x: 24, scale: 0.96 }}
                animate={{ opacity: 1, x: 0, scale: 1 }}
                exit={{ opacity: 0, x: 24, scale: 0.96 }}
                transition={{ type: "spring", stiffness: 380, damping: 30 }}
                onClick={() => setToasts((x) => x.filter((y) => y.id !== t.id))}
                className={cn(
                  "pointer-events-auto max-w-[340px] rounded-xl border px-3.5 py-2.5 text-left text-[13px] shadow-[0_16px_40px_-20px_hsl(240_10%_2%/0.9)] backdrop-blur-xl",
                  t.kind === "ok"
                    ? "border-ok/35 bg-ok/12 text-ok"
                    : t.kind === "error"
                      ? "border-danger/35 bg-danger/12 text-danger"
                      : "border-border bg-card/90"
                )}
              >
                {t.text}
              </motion.button>
            ))}
          </AnimatePresence>
        </div>
      </div>
    </TooltipProvider>
  );
}
