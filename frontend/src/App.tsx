import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import "./App.css";

const API_BASE = "http://127.0.0.1:8001";
const TOKEN_KEY = "scanner_token";
const THEME_KEY = "scanner_theme";

/* ------------------------------------------------------------------ */
/* types                                                               */
/* ------------------------------------------------------------------ */

type Verdict = "benign" | "suspicious" | "malicious" | string;
type VKey = "benign" | "suspicious" | "malicious" | "unknown";

interface Pass1Check {
  tool: string;
  returncode: number;
  stdout: string;
  stderr: string;
}

interface TriageSignal {
  id: string;
  severity: "high" | "medium" | "low";
  description: string;
  evidence: string[];
}

interface Triage {
  file_type: string;
  size: number;
  entropy: number;
  signature: { trust: string; authorities: string[]; team_id: string | null };
  signals: TriageSignal[];
}

interface Pass1Result {
  triage?: Triage;
  checks: Pass1Check[];
  sha256: string;
  veto: boolean;
  veto_reason: string | null;
  verdict: string | null;
}

interface Pass2Result {
  skipped?: boolean;
  reason?: string;
  verdict: Verdict;
  confidence: number;
  summary: string;
  iocs: string[];
  evidence: string[];
}

interface Pass3Result {
  skipped?: boolean;
  reason?: string;
  agrees_with_pass2: boolean;
  verdict: Verdict;
  confidence: number;
  missed_iocs: string[];
  grounded_missed_iocs: string[];
  prompt_injection_detected: boolean;
  notes: string;
}

interface ScanSummary {
  id: number;
  file_path: string;
  started_at: number;
  finished_at: number | null;
  verdict: string | null;
}

interface ChatCandidate {
  path: string;
  display: string;
  name: string;
  size: number;
  mtime: number;
}

interface PlanItem {
  id: string;
  group?: string | null;
  label: string;
  detail: string;
  bytes: number;
  count: number;
  examples: string[];
  selected: boolean;
  locked: boolean;
  locked_reason: string | null;
}

interface Plan {
  plan_id: string;
  kind: "clean" | "organize";
  action: "apply" | "undo";
  title: string;
  items: PlanItem[];
  skipped: { label: string; reason: string }[];
  notes?: string[];
}

type ScanStatus = "running" | "done" | "stopped" | "error";

interface ScanState {
  key: number;
  id: number | null;
  path: string;
  status: ScanStatus;
  startedAt: number;
  finishedAt: number | null;
  log: string[];
  pass1: Pass1Result | null;
  pass2: Pass2Result | null;
  pass3: Pass3Result | null;
  overview: string | null;
  verdict: string | null;
  note: string | null;
}

interface ScanSnap {
  path: string;
  verdict: string | null;
  overview: string | null;
  status: ScanStatus;
  elapsedMs: number;
  id: number | null;
}

interface ChatMessage {
  role: "user" | "assistant";
  text: string;
  candidates?: ChatCandidate[];
  plan?: Plan;
  undoPlanId?: string;
  scanKey?: number;
  scanSnap?: ScanSnap;
}

interface StreamAcc {
  scanKey?: number;
  startedAt?: number;
  path?: string;
  verdict?: string;
  overview?: string;
}

interface Status {
  disk: { total: number; free: number };
  ollama: { ok: boolean; model: string; model_ready: boolean };
  clamav: boolean;
}

interface LayoutGroup {
  name: string;
  description: string;
  destination: string;
}

interface Layout {
  groups: LayoutGroup[];
  sources: string[];
}

interface Toast {
  id: number;
  kind: "ok" | "error" | "info";
  text: string;
}

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

function vKey(v?: string | null): VKey {
  const k = (v ?? "").toLowerCase();
  return k === "benign" || k === "suspicious" || k === "malicious" ? k : "unknown";
}

function fmtSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
}

function fmtDate(ts: number): string {
  return new Date(ts * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

function timeAgo(ts: number): string {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 14) return `${Math.floor(s / 86400)}d ago`;
  return fmtDate(ts);
}

function fmtElapsed(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

function basename(p: string): string {
  const parts = p.split("/").filter(Boolean);
  return parts[parts.length - 1] || p;
}

function errorDetail(raw: string, status: number): string {
  try {
    const parsed = JSON.parse(raw);
    if (typeof parsed?.detail === "string") return parsed.detail;
  } catch {
    // not JSON
  }
  return raw || `request failed (${status})`;
}

async function consumeSSE(res: Response, onEvent: (event: string, payload: unknown) => void) {
  const reader = res.body!.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let sep: number;
    while ((sep = buffer.indexOf("\n\n")) !== -1) {
      const frame = buffer.slice(0, sep);
      buffer = buffer.slice(sep + 2);
      let event = "message";
      let dataStr = "";
      for (const line of frame.split("\n")) {
        if (line.startsWith("event:")) event = line.slice(6).trim();
        else if (line.startsWith("data:")) dataStr += line.slice(5).trim();
      }
      if (!dataStr) continue;
      try {
        onEvent(event, JSON.parse(dataStr));
      } catch {
        continue;
      }
    }
  }
}

function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => setNow(Date.now()), 500);
    return () => clearInterval(t);
  }, [active]);
  return now;
}

type StepState = "pending" | "running" | "done" | "skipped";

function stepStates(scan: ScanState): { label: string; state: StepState }[] {
  const finished = scan.status === "done";
  const veto = !!scan.pass1?.veto;
  const s: StepState[] = [
    scan.pass1 ? "done" : "running",
    scan.pass2?.skipped || (veto && !scan.pass2) ? "skipped" : scan.pass2 ? "done" : scan.pass1 ? "running" : "pending",
    scan.pass3?.skipped || (veto && !scan.pass3) ? "skipped" : scan.pass3 ? "done" : scan.pass2 ? "running" : "pending",
    scan.overview !== null || finished ? "done" : scan.pass3 || veto ? "running" : "pending",
  ];
  const fixed = s.map((x) => {
    if (finished && (x === "pending" || x === "running")) return "done";
    if (!finished && scan.status !== "running" && x === "running") return "pending";
    return x;
  });
  return ["Checks", "Investigator", "Verifier", "Summary"].map((label, i) => ({ label, state: fixed[i] as StepState }));
}

/* ------------------------------------------------------------------ */
/* icons                                                               */
/* ------------------------------------------------------------------ */

const ICONS = {
  shield: <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z" />,
  shieldcheck: (
    <>
      <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z" />
      <path d="M8.8 12l2.4 2.4 4-4.4" />
    </>
  ),
  shieldx: (
    <>
      <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z" />
      <path d="M9.5 9.5l5 5M14.5 9.5l-5 5" />
    </>
  ),
  alert: (
    <>
      <path d="M12 4l9.5 16.5h-19L12 4z" />
      <path d="M12 10v4.5M12 17.6v.01" />
    </>
  ),
  check: <path d="M5 12.5l4.5 4.5L19 7.5" />,
  file: (
    <>
      <path d="M7 3h7l4 4v14H7z" />
      <path d="M14 3v4h4" />
    </>
  ),
  folder: <path d="M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V7z" />,
  broom: (
    <>
      <path d="M19.5 4.5l-6.4 6.4" />
      <path d="M11.2 8.9l3.9 3.9-2.1 2.1c-1.7 1.7-4.5 3-8.5 3.4.4-4 1.7-6.8 3.4-8.5l3.3-0.9z" />
      <path d="M8.2 13.4l2.6 2.6" />
    </>
  ),
  sparkles: (
    <>
      <path d="M11 3l1.9 5.1L18 10l-5.1 1.9L11 17l-1.9-5.1L4 10l5.1-1.9L11 3z" />
      <path d="M19 15l.8 2.2 2.2.8-2.2.8L19 21l-.8-2.2-2.2-.8 2.2-.8L19 15z" />
    </>
  ),
  search: (
    <>
      <circle cx="11" cy="11" r="6.5" />
      <path d="M20 20l-4.2-4.2" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </>
  ),
  chevron: <path d="M9 6l6 6-6 6" />,
  copy: (
    <>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M5 15V6a2 2 0 012-2h9" />
    </>
  ),
  stop: <rect x="6.5" y="6.5" width="11" height="11" rx="2" />,
  send: <path d="M5 12h14M13 6l6 6-6 6" />,
  sun: (
    <>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M18.7 5.3l-1.4 1.4M6.7 17.3l-1.4 1.4" />
    </>
  ),
  moon: <path d="M20 14.5A8 8 0 019.5 4 8 8 0 1020 14.5z" />,
  logout: (
    <>
      <path d="M10 4H6a2 2 0 00-2 2v12a2 2 0 002 2h4" />
      <path d="M15 8l4 4-4 4M19 12H9" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" />,
  trash: <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13" />,
  undo: (
    <>
      <path d="M9 14L4 9l5-5" />
      <path d="M4 9h10a6 6 0 010 12h-3" />
    </>
  ),
  menu: <path d="M4 7h16M4 12h16M4 17h16" />,
  panel: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M15 4v16" />
    </>
  ),
  disk: (
    <>
      <ellipse cx="12" cy="6" rx="8" ry="3" />
      <path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6" />
    </>
  ),
  close: <path d="M6 6l12 12M18 6L6 18" />,
  edit: (
    <>
      <path d="M4 20h4L18.5 9.5l-4-4L4 16v4z" />
      <path d="M13 7l4 4" />
    </>
  ),
  refresh: (
    <>
      <path d="M20 11a8 8 0 00-14.5-4M4 4v4h4" />
      <path d="M4 13a8 8 0 0014.5 4M20 20v-4h-4" />
    </>
  ),
};
type IconName = keyof typeof ICONS;

function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
      {ICONS[name]}
    </svg>
  );
}

const V_ICON: Record<VKey, IconName> = {
  benign: "shieldcheck",
  suspicious: "alert",
  malicious: "shieldx",
  unknown: "shield",
};

/* ------------------------------------------------------------------ */
/* small components                                                    */
/* ------------------------------------------------------------------ */

function VerdictBadge({ verdict }: { verdict: string | null | undefined }) {
  const k = vKey(verdict);
  return (
    <span className={`badge ${k}`}>
      <Icon name={V_ICON[k]} />
      {k === "unknown" ? "unknown" : k}
    </span>
  );
}

function Stepper({ scan }: { scan: ScanState }) {
  return (
    <div className="stepper" aria-label="Scan progress">
      {stepStates(scan).map((s) => (
        <div className={`step ${s.state}`} key={s.label}>
          <div className="step-bar" />
          <div className="step-label">
            {s.state === "done" && <Icon name="check" />}
            {s.label}
            {s.state === "skipped" && <span className="muted"> skipped</span>}
          </div>
        </div>
      ))}
    </div>
  );
}

function CopyButton({ text, label, onCopied }: { text: string; label: string; onCopied: () => void }) {
  return (
    <button
      className="copy"
      aria-label={label}
      title={label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          onCopied();
        } catch {
          // clipboard unavailable
        }
      }}
    >
      <Icon name="copy" />
    </button>
  );
}

function ScanCard({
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

  const path = isLive ? live!.path : msg.scanSnap?.path ?? "";
  const verdict = isLive ? live!.verdict : msg.scanSnap?.verdict ?? null;
  const overview = isLive ? live!.overview : msg.scanSnap?.overview ?? null;
  const status: ScanStatus = isLive ? live!.status : msg.scanSnap?.status ?? "done";
  const elapsed = isLive ? (live!.finishedAt ?? now) - live!.startedAt : msg.scanSnap?.elapsedMs ?? 0;

  return (
    <div className="card scan-card">
      <div className="card-head">
        <span className="avatar" style={{ marginTop: 0 }}>
          <Icon name="file" />
        </span>
        <div className="grow">
          <div className="card-title" title={path}>
            {basename(path) || "Scanning…"}
          </div>
          <div className="card-sub">
            {status === "running" ? `Scanning · ${fmtElapsed(elapsed)}` : `${status === "done" ? "Finished" : status} in ${fmtElapsed(elapsed)}`}
          </div>
        </div>
        {status === "done" ? <VerdictBadge verdict={verdict} /> : <span className={`badge ${status}`}>{status}</span>}
      </div>
      {isLive && <Stepper scan={live!} />}
      {overview && <div className="clamp">{overview}</div>}
      <div className="row-actions">
        {running ? (
          <button className="btn danger" onClick={onStop}>
            <Icon name="stop" /> Stop
          </button>
        ) : (
          <button className="btn" disabled={busy || !path} onClick={() => onRescan(path)}>
            <Icon name="refresh" /> Scan again
          </button>
        )}
        {msg.scanKey !== undefined && (
          <button className="btn ghost" onClick={() => onOpen(msg.scanKey!)}>
            <Icon name="panel" /> Details
          </button>
        )}
      </div>
    </div>
  );
}

function PlanCard({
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
  const [open, setOpen] = useState<Record<string, boolean>>({});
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

  if (state === "dismissed") return <div className="notice">Dismissed. Nothing was changed.</div>;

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

  return (
    <div className="card plan">
      <div className="plan-head">
        <span className="ico">
          <Icon name={isUndo ? "undo" : plan.kind === "clean" ? "broom" : "folder"} />
        </span>
        <div className="grow" style={{ minWidth: 0, flex: 1 }}>
          <div className="card-title">{plan.title}</div>
          <div className="card-sub">
            {isUndo ? "Restores everything it moved" : `${chosen.length} of ${plan.items.length} selected`}
          </div>
        </div>
        {!isUndo && (
          <div className="plan-tools">
            <button
              className="link-btn"
              disabled={!idle}
              onClick={() => setChecked(Object.fromEntries(plan.items.map((i) => [i.id, !i.locked])))}
            >
              All
            </button>
            <button
              className="link-btn"
              disabled={!idle}
              onClick={() => setChecked(Object.fromEntries(plan.items.map((i) => [i.id, false])))}
            >
              None
            </button>
          </div>
        )}
      </div>

      <div className="plan-body">
        {groups.map((g) => {
          const isOpen = !collapsed[g.name];
          const gBytes = g.items.reduce((n, i) => n + i.bytes, 0);
          return (
            <div key={g.name}>
              {groups.length > 1 || g.name !== "Folders" ? (
                <button
                  className={`plan-group-head${isOpen ? " open" : ""}`}
                  onClick={() => setCollapsed((c) => ({ ...c, [g.name]: !c[g.name] }))}
                >
                  <Icon name="chevron" />
                  {g.name}
                  <span className="count">
                    {g.items.length} · {fmtSize(gBytes)}
                  </span>
                </button>
              ) : null}
              {isOpen &&
                g.items.map((i) => {
                  const existing = i.label.endsWith("(existing folder)");
                  const text = existing ? i.label.replace(" (existing folder)", "") : i.label;
                  const icon: IconName = text.endsWith("/") ? "folder" : g.name === "Caches" ? "disk" : "file";
                  return (
                    <div
                      className={`plan-row${i.locked ? " locked" : ""}`}
                      key={i.id}
                      style={{ cursor: i.locked || isUndo || !idle ? "default" : "pointer" }}
                      onClick={() => {
                        if (!i.locked && !isUndo && idle) setChecked((c) => ({ ...c, [i.id]: !c[i.id] }));
                      }}
                    >
                      {isUndo ? (
                        <span />
                      ) : (
                        <input
                          className="check"
                          type="checkbox"
                          aria-label={`Select ${text}`}
                          checked={!!checked[i.id]}
                          disabled={i.locked || !idle}
                          onClick={(e) => e.stopPropagation()}
                          onChange={(e) => setChecked((c) => ({ ...c, [i.id]: e.target.checked }))}
                        />
                      )}
                      <div className="plan-row-main">
                        <div className="plan-row-label">
                          <Icon name={icon} />
                          <span className="t" title={text}>
                            {text}
                          </span>
                          {existing && <span className="mini-pill">existing</span>}
                          {i.locked_reason && <span className="mini-pill warn">{i.locked_reason}</span>}
                        </div>
                        <div className="plan-row-detail">{i.detail}</div>
                        {i.bytes > 0 && (
                          <div className="plan-bar">
                            <span style={{ width: `${Math.max(2, (i.bytes / maxBytes) * 100)}%` }} />
                          </div>
                        )}
                        {open[i.id] && i.examples.length > 0 && (
                          <ul className="examples">
                            {i.examples.map((e, k) => (
                              <li key={k}>{e}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                      <div className="plan-size">
                        {fmtSize(i.bytes)}
                        {i.examples.length > 0 && (
                          <button
                            className="copy"
                            aria-label="Show examples"
                            title="Show examples"
                            onClick={(e) => {
                              e.stopPropagation();
                              setOpen((o) => ({ ...o, [i.id]: !o[i.id] }));
                            }}
                          >
                            <Icon name="chevron" />
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
            </div>
          );
        })}
      </div>

      {(plan.notes ?? []).map((n, idx) => (
        <div className="plan-note warn" key={`n${idx}`}>
          {n}
        </div>
      ))}
      {plan.skipped.map((sk, idx) => (
        <div className="plan-note" key={idx}>
          Skipped: {sk.label} ({sk.reason})
        </div>
      ))}

      <div className="plan-foot">
        {state === "done" ? (
          <div className="total">
            <b>Applied.</b> See the message below.
          </div>
        ) : (
          <>
            <div className="total">
              {isUndo ? (
                <>Nothing is changed until you press Undo.</>
              ) : (
                <>
                  <b>{totalCount}</b> item{totalCount === 1 ? "" : "s"} · <b>{fmtSize(totalBytes)}</b> selected
                </>
              )}
            </div>
            <button className="btn ghost" disabled={!idle} onClick={() => setState("dismissed")}>
              Dismiss
            </button>
            <button
              className="btn primary"
              disabled={disabled || !idle || chosen.length === 0 || selectable.length === 0}
              onClick={async () => {
                setState("working");
                const ok = await onApply(plan, chosen.map((i) => i.id));
                setState(ok ? "done" : "idle");
              }}
            >
              <Icon name={isUndo ? "undo" : plan.kind === "clean" ? "broom" : "folder"} />
              {state === "working" ? "Working…" : label}
            </button>
          </>
        )}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* inspector                                                           */
/* ------------------------------------------------------------------ */

type Tab = "summary" | "pipeline" | "log";

function PassBadge({ state, verdict }: { state: StepState; verdict?: string }) {
  if (state === "skipped") return <span className="badge skipped">skipped</span>;
  if (state === "running") return <span className="badge running">running</span>;
  if (state === "pending") return <span className="badge pending">pending</span>;
  return <VerdictBadge verdict={verdict} />;
}

function Inspector({
  scan,
  tab,
  setTab,
  busy,
  onClose,
  onStop,
  onRescan,
  onToast,
}: {
  scan: ScanState | null;
  tab: Tab;
  setTab: (t: Tab) => void;
  busy: boolean;
  onClose: () => void;
  onStop: () => void;
  onRescan: (path: string) => void;
  onToast: (kind: Toast["kind"], text: string) => void;
}) {
  const running = scan?.status === "running";
  const now = useNow(running);
  const logRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [scan?.log.length, tab]);

  const steps = scan ? stepStates(scan) : [];
  const k = vKey(scan?.verdict);
  const tri = scan?.pass1?.triage;
  const elapsed = scan ? (scan.finishedAt ?? now) - scan.startedAt : 0;
  const copied = () => onToast("info", "Copied to clipboard");

  return (
    <aside className="inspector" aria-label="Scan details">
      <div className="inspector-head">
        <h2>Scan details</h2>
        <button className="icon-btn" aria-label="Close details" onClick={onClose}>
          <Icon name="close" />
        </button>
      </div>
      <div className="tabs" role="tablist">
        {(["summary", "pipeline", "log"] as Tab[]).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} className={`tab${tab === t ? " active" : ""}`} onClick={() => setTab(t)}>
            {t === "summary" ? "Summary" : t === "pipeline" ? "Pipeline" : "Log"}
          </button>
        ))}
      </div>

      <div className="inspector-body">
        {!scan ? (
          <div className="empty">
            <div className="ico-big">
              <Icon name="shield" />
            </div>
            <b>No scan selected</b>
            <p>Ask the assistant to scan a file, or pick one from your history. Details appear here.</p>
          </div>
        ) : tab === "summary" ? (
          <>
            <div className={`verdict-hero ${scan.status === "done" ? k : "unknown"}`}>
              <div className="verdict-line">
                <div className="verdict-icon">
                  <Icon name={scan.status === "done" ? V_ICON[k] : "clock"} />
                </div>
                <div>
                  <div className="verdict-word">
                    {scan.status === "done"
                      ? k === "unknown"
                        ? "Unknown"
                        : k[0].toUpperCase() + k.slice(1)
                      : scan.status === "running"
                        ? "Scanning…"
                        : scan.status === "stopped"
                          ? "Stopped"
                          : "Scan failed"}
                  </div>
                  <div className="verdict-note">
                    {scan.status === "running" ? `${fmtElapsed(elapsed)} elapsed` : `${basename(scan.path)} · ${fmtElapsed(elapsed)}`}
                  </div>
                </div>
              </div>
              {scan.note && <div className="verdict-note">{scan.note}</div>}
              {scan.status === "running" && <Stepper scan={scan} />}
              {scan.overview ? (
                <div className="overview">{scan.overview}</div>
              ) : scan.status === "running" ? (
                <>
                  <div className="skeleton" style={{ width: "92%" }} />
                  <div className="skeleton" style={{ width: "78%" }} />
                  <div className="skeleton" style={{ width: "60%" }} />
                </>
              ) : null}
              <div className="row-actions">
                {running ? (
                  <button className="btn danger" onClick={onStop}>
                    <Icon name="stop" /> Stop scan
                  </button>
                ) : (
                  <button className="btn" disabled={busy} onClick={() => onRescan(scan.path)}>
                    <Icon name="refresh" /> Scan again
                  </button>
                )}
              </div>
            </div>

            <div>
              <h3 className="section-title">File</h3>
              <dl className="kv">
                <dt>Name</dt>
                <dd>
                  <span className="v" title={scan.path}>
                    {basename(scan.path)}
                  </span>
                  <CopyButton text={scan.path} label="Copy full path" onCopied={copied} />
                </dd>
                {tri && (
                  <>
                    <dt>Type</dt>
                    <dd>
                      <span className="v" title={tri.file_type}>
                        {tri.file_type}
                      </span>
                    </dd>
                    <dt>Size</dt>
                    <dd>
                      <span className="v">
                        {fmtSize(tri.size)} · entropy {tri.entropy}
                      </span>
                    </dd>
                    <dt>Signature</dt>
                    <dd>
                      <span className="v">
                        {tri.signature.trust.replace("_", " ")}
                        {tri.signature.authorities[0] ? ` · ${tri.signature.authorities[0]}` : ""}
                      </span>
                    </dd>
                  </>
                )}
                {scan.pass1?.sha256 && (
                  <>
                    <dt>SHA-256</dt>
                    <dd>
                      <span className="v mono" title={scan.pass1.sha256}>
                        {scan.pass1.sha256.slice(0, 20)}…
                      </span>
                      <CopyButton text={scan.pass1.sha256} label="Copy SHA-256" onCopied={copied} />
                    </dd>
                  </>
                )}
                {scan.id !== null && (
                  <>
                    <dt>Scan</dt>
                    <dd>
                      <span className="v">#{scan.id}</span>
                    </dd>
                  </>
                )}
              </dl>
            </div>

            {tri && (
              <div>
                <h3 className="section-title">Static signals</h3>
                {tri.signals.length === 0 ? (
                  <div className="notice">No suspicious patterns found in the file's contents.</div>
                ) : (
                  <div className="signals">
                    {tri.signals.map((sig) => (
                      <div className={`signal ${sig.severity}`} key={sig.id}>
                        <b>{sig.severity}</b>
                        {sig.id.replace(/_/g, " ")}
                        {sig.evidence[0] && <code>{sig.evidence[0]}</code>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        ) : tab === "pipeline" ? (
          <>
            <div className="pass">
              <h3>
                1 · Deterministic checks
                <PassBadge
                  state={steps[0]?.state ?? "pending"}
                  verdict={scan.pass1?.veto ? "malicious" : scan.pass1?.triage?.signals.some((s) => s.severity === "high") ? "suspicious" : "benign"}
                />
              </h3>
              {scan.pass1?.veto_reason && <p>{scan.pass1.veto_reason}</p>}
              <div className="checks">
                {(scan.pass1?.checks ?? []).map((c) => (
                  <span className="pill" key={c.tool} title={(c.stderr || c.stdout || "").slice(0, 300)}>
                    <span className={`dot ${c.returncode === 0 ? "ok" : c.returncode === -1 ? "" : "warn"}`} />
                    <b>{c.tool.replace("_", " ")}</b>
                    {c.returncode === -1 ? "n/a" : `rc ${c.returncode}`}
                  </span>
                ))}
              </div>
              {scan.pass1?.triage && (
                <p>
                  Signature: {scan.pass1.triage.signature.trust.replace("_", " ")} · {scan.pass1.triage.signals.length} static signal
                  {scan.pass1.triage.signals.length === 1 ? "" : "s"}
                </p>
              )}
            </div>

            <div className="pass">
              <h3>
                2 · Investigator
                <PassBadge state={steps[1]?.state ?? "pending"} verdict={scan.pass2?.verdict} />
              </h3>
              {scan.pass2?.skipped ? (
                <p>{scan.pass2.reason}</p>
              ) : scan.pass2 ? (
                <>
                  <div className="confidence">
                    confidence <div className="meter"><span style={{ width: `${scan.pass2.confidence}%` }} /></div> {scan.pass2.confidence}%
                  </div>
                  <p>{scan.pass2.summary}</p>
                  {scan.pass2.iocs?.length > 0 && (
                    <ul>
                      {scan.pass2.iocs.map((x, i) => (
                        <li key={i}>{x}</li>
                      ))}
                    </ul>
                  )}
                </>
              ) : null}
            </div>

            <div className="pass">
              <h3>
                3 · Verifier
                <PassBadge state={steps[2]?.state ?? "pending"} verdict={scan.pass3?.verdict} />
              </h3>
              {scan.pass3?.skipped ? (
                <p>{scan.pass3.reason}</p>
              ) : scan.pass3 ? (
                <>
                  <div className="confidence">
                    confidence <div className="meter"><span style={{ width: `${scan.pass3.confidence}%` }} /></div> {scan.pass3.confidence}%
                  </div>
                  <p>
                    {scan.pass3.agrees_with_pass2 ? "Agrees with the investigator." : "Disagrees with the investigator."}{" "}
                    {scan.pass3.notes}
                  </p>
                  {scan.pass3.prompt_injection_detected && <p style={{ color: "var(--red)" }}>Prompt injection detected in the file's content.</p>}
                  {scan.pass3.grounded_missed_iocs?.length > 0 && (
                    <>
                      <p>Evidence it found (affects the verdict):</p>
                      <ul>
                        {scan.pass3.grounded_missed_iocs.map((x, i) => (
                          <li key={i}>{x}</li>
                        ))}
                      </ul>
                    </>
                  )}
                  {scan.pass3.missed_iocs?.filter((x) => !scan.pass3!.grounded_missed_iocs?.includes(x)).length > 0 && (
                    <>
                      <p>Claims discarded (not found verbatim in the evidence):</p>
                      <ul>
                        {scan.pass3.missed_iocs
                          .filter((x) => !scan.pass3!.grounded_missed_iocs?.includes(x))
                          .map((x, i) => (
                            <li key={i}>{x}</li>
                          ))}
                      </ul>
                    </>
                  )}
                </>
              ) : null}
            </div>
          </>
        ) : (
          <>
            <div className="row-actions">
              <button
                className="btn"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(scan.log.join("\n"));
                    copied();
                  } catch {
                    // clipboard unavailable
                  }
                }}
              >
                <Icon name="copy" /> Copy log
              </button>
              <span className="muted" style={{ fontSize: 12 }}>
                {scan.log.length} lines{running ? " · live" : ""}
              </span>
            </div>
            <div className="terminal" ref={logRef}>
              {scan.log.length === 0 ? <div style={{ color: "#6b8f74" }}>no output yet</div> : scan.log.map((l, i) => <div className="ln" key={i}>{l}</div>)}
            </div>
          </>
        )}
      </div>
    </aside>
  );
}

/* ------------------------------------------------------------------ */
/* layout editor                                                       */
/* ------------------------------------------------------------------ */

const SOURCE_OPTIONS = [
  { key: "downloads", label: "Downloads" },
  { key: "desktop", label: "Desktop" },
  { key: "documents", label: "Documents" },
];

function LayoutEditor({
  layout,
  authFetch,
  onClose,
  onSaved,
  onCleared,
  onToast,
}: {
  layout: Layout | null;
  authFetch: (input: string, init?: RequestInit) => Promise<Response>;
  onClose: () => void;
  onSaved: (l: Layout) => void;
  onCleared: () => void;
  onToast: (kind: Toast["kind"], text: string) => void;
}) {
  const [groups, setGroups] = useState<LayoutGroup[]>(() =>
    layout && layout.groups.length ? layout.groups.map((g) => ({ ...g })) : [{ name: "", description: "", destination: "" }]
  );
  const [sources, setSources] = useState<string[]>(() => (layout?.sources?.length ? layout.sources : ["downloads", "desktop"]));
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const update = (i: number, patch: Partial<LayoutGroup>) =>
    setGroups((g) => g.map((x, k) => (k === i ? { ...x, ...patch } : x)));

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const res = await authFetch(`${API_BASE}/api/layout`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ groups: groups.filter((g) => g.name.trim()), sources }),
      });
      const text = await res.text();
      if (!res.ok) {
        setError(errorDetail(text, res.status));
        return;
      }
      onSaved(JSON.parse(text) as Layout);
      onToast("ok", "Layout saved");
      onClose();
    } catch {
      setError("Could not reach the backend.");
    } finally {
      setSaving(false);
    }
  };

  const clear = async () => {
    const res = await authFetch(`${API_BASE}/api/layout`, { method: "DELETE" });
    if (res.ok) {
      onCleared();
      onToast("info", "Layout cleared");
      onClose();
    }
  };

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal" role="dialog" aria-modal="true" aria-label="Your layout">
        <div className="modal-head">
          <div>
            <h2>Your layout</h2>
            <p className="muted">
              Say where each kind of file should live. Files are moved there from the folders below, and you always review a plan first.
            </p>
          </div>
          <button className="icon-btn" aria-label="Close" onClick={onClose}>
            <Icon name="close" />
          </button>
        </div>

        <div className="modal-body">
          {groups.map((g, i) => (
            <div className="group-row" key={i}>
              <label className="field">
                Name
                <input value={g.name} placeholder="e.g. Work" onChange={(e) => update(i, { name: e.target.value })} autoFocus={i === groups.length - 1 && !g.name} />
              </label>
              <label className="field">
                What belongs here
                <input value={g.description} placeholder="optional, helps me decide" onChange={(e) => update(i, { description: e.target.value })} />
              </label>
              <label className="field">
                Folder
                <input value={g.destination} placeholder={`~/Organized/${g.name.trim() || "Name"}`} onChange={(e) => update(i, { destination: e.target.value })} />
              </label>
              <button className="icon-btn" aria-label="Remove group" onClick={() => setGroups((x) => x.filter((_, k) => k !== i))}>
                <Icon name="trash" />
              </button>
            </div>
          ))}
          <div>
            <button className="btn" onClick={() => setGroups((g) => [...g, { name: "", description: "", destination: "" }])} disabled={groups.length >= 10}>
              <Icon name="plus" /> Add group
            </button>
          </div>

          <div>
            <h3 className="section-title">Sort files from</h3>
            <div className="source-row">
              {SOURCE_OPTIONS.map((o) => (
                <label className="source-chip" key={o.key}>
                  <input
                    className="check"
                    type="checkbox"
                    checked={sources.includes(o.key)}
                    onChange={(e) => setSources((s) => (e.target.checked ? [...s, o.key] : s.filter((x) => x !== o.key)))}
                  />
                  {o.label}
                </label>
              ))}
            </div>
          </div>
          {error && <div className="form-error">{error}</div>}
        </div>

        <div className="modal-foot">
          {layout && layout.groups.length > 0 && (
            <button className="btn danger" onClick={clear}>
              Clear layout
            </button>
          )}
          <span style={{ flex: 1 }} />
          <button className="btn ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="btn primary" onClick={save} disabled={saving || !groups.some((g) => g.name.trim())}>
            {saving ? "Saving…" : "Save"}
          </button>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* login                                                               */
/* ------------------------------------------------------------------ */

function LoginScreen({ onLogin }: { onLogin: (u: string, p: string) => Promise<string | null> }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    if (!username.trim() || !password || busy) return;
    setBusy(true);
    setError(null);
    const err = await onLogin(username.trim(), password);
    setBusy(false);
    if (err) setError(err);
  };

  return (
    <div className="login">
      <form
        className="login-card"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <div className="brand">
          <div className="brand-mark">
            <Icon name="shield" />
          </div>
          <div>
            <div className="brand-name">File Scanner</div>
            <div className="brand-sub">Private. Runs entirely on this Mac.</div>
          </div>
        </div>
        <h1>Sign in</h1>
        {error && <div className="form-error">{error}</div>}
        <label className="field">
          Username
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
        </label>
        <label className="field">
          Password
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" autoFocus />
        </label>
        <button className="btn primary" type="submit" disabled={busy || !username.trim() || !password} style={{ justifyContent: "center", padding: "10px" }}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
        <div className="notice">First run? The backend printed a generated admin password in its console.</div>
      </form>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* app                                                                 */
/* ------------------------------------------------------------------ */

const STARTERS: { icon: IconName; title: string; desc: string; prompt: string }[] = [
  { icon: "shield", title: "Scan my newest download", desc: "Find the latest file and run the full security check.", prompt: "scan the newest file in my downloads" },
  { icon: "broom", title: "Free up space", desc: "Clear rebuildable caches and old files. You review the plan first.", prompt: "free up space" },
  { icon: "folder", title: "Organize Downloads", desc: "Group files into topic and type folders. Undo anytime.", prompt: "organize my downloads" },
  {
    icon: "sparkles",
    title: "Group my files my way",
    desc: "Tell me how you like things grouped, like work, games and designs. I'll remember it.",
    prompt: "I want all my work stuff in one place, all my games in one place, all my designs in one place",
  },
];

const CHIPS: { icon: IconName; label: string; prompt: string }[] = [
  { icon: "shield", label: "Scan newest download", prompt: "scan the newest file in my downloads" },
  { icon: "broom", label: "Free up space", prompt: "free up space" },
  { icon: "folder", label: "Organize Downloads", prompt: "organize my downloads" },
  { icon: "clock", label: "Recent scans", prompt: "what did I scan recently?" },
];

export default function App() {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_KEY));
  const [theme, setTheme] = useState<"dark" | "light">(() => (localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark"));
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(() => window.innerWidth > 1180);
  const [tab, setTab] = useState<Tab>("summary");
  const [chat, setChat] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [scan, setScan] = useState<ScanState | null>(null);
  const [pastScans, setPastScans] = useState<ScanSummary[]>([]);
  const [query, setQuery] = useState("");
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
    async (input: string, init: RequestInit = {}): Promise<Response> => {
      const headers = new Headers(init.headers);
      if (token) headers.set("Authorization", `Bearer ${token}`);
      const res = await fetch(input, { ...init, headers });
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
      // backend not reachable yet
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
      // backend not reachable yet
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
    convRef.current?.scrollTo({ top: convRef.current.scrollHeight });
  }, [chat, busy]);

  const addChat = useCallback((msg: ChatMessage) => setChat((p) => [...p, msg]), []);

  const finishScanMsg = useCallback((key: number, acc: StreamAcc, status: ScanStatus, finishedAt: number, id: number | null) => {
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
  }, []);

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
        acc.path = m ? m[2] : acc.path ?? "";
        setScan({
          key, id: m ? Number(m[1]) : null, path: acc.path, status: "running", startedAt: acc.startedAt, finishedAt: null,
          log: [], pass1: null, pass2: null, pass3: null, overview: null, verdict: null, note: null,
        });
        addChat({ role: "assistant", text: "", scanKey: key });
        // Only auto-open the details panel when there is room beside the chat; on narrow
        // windows it would cover the conversation, so the scan card's Details button opens it.
        if (window.innerWidth > 1180) setInspectorOpen(true);
        setTab("summary");
      }
      const key = acc.scanKey;
      const patch = (p: Partial<ScanState>) => setScan((prev) => (prev && prev.key === key ? { ...prev, ...p } : prev));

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
          patch({ status: "done", verdict: d.verdict, note: d.note || null, finishedAt, id: d.scan_id });
          finishScanMsg(key, acc, "done", finishedAt, d.scan_id);
          const vk = vKey(d.verdict);
          toast(vk === "benign" ? "ok" : vk === "malicious" ? "error" : "info", `${basename(acc.path ?? "")}: ${d.verdict}`);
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
        if (!res.ok || !res.body) throw new Error(errorDetail(await res.text().catch(() => ""), res.status));
        await consumeSSE(res, (event, payload) => applyEvent(event, payload, acc));
      } catch (e) {
        const aborted = (e as Error).name === "AbortError";
        const key = acc.scanKey;
        if (key !== undefined) {
          const now = Date.now();
          setScan((prev) => (prev && prev.key === key && prev.status === "running" ? { ...prev, status: aborted ? "stopped" : "error", finishedAt: now } : prev));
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
        const data = JSON.parse(text) as { message: string; can_undo?: boolean; plan_id: string };
        addChat({ role: "assistant", text: data.message, undoPlanId: data.can_undo ? data.plan_id : undefined });
        if (action === "undo") {
          setChat((prev) => prev.map((m) => (m.undoPlanId === plan.plan_id ? { ...m, undoPlanId: undefined } : m)));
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
          key: Date.now(), id, path: d.file_path, status: "done",
          startedAt: d.started_at * 1000, finishedAt: (d.finished_at ?? d.started_at) * 1000,
          log: (d.raw_log || "").split("\n").filter(Boolean),
          pass1: d.pass1_json || null, pass2: d.pass2_json || null, pass3: d.pass3_json || null,
          overview: d.overview_text || null, verdict: d.verdict || null, note: null,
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

  /* keyboard shortcuts */
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      const typing = !!el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA");
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      } else if (e.key === "/" && !typing) {
        e.preventDefault();
        inputRef.current?.focus();
      } else if (e.key === "Escape") {
        setSidebarOpen(false);
        if (window.innerWidth <= 1180) setInspectorOpen(false);
        inputRef.current?.blur();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const userHistory = useMemo(() => chat.filter((m) => m.role === "user").map((m) => m.text), [chat]);

  const onComposerKey = (e: ReactKeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      if (busy) toast("info", "Still working on the last request.");
      else send(input);
    } else if (e.key === "ArrowUp" && userHistory.length && (input === "" || histPos.current >= 0)) {
      e.preventDefault();
      histPos.current = Math.min(histPos.current + 1, userHistory.length - 1);
      setInput(userHistory[userHistory.length - 1 - histPos.current]);
    } else if (e.key === "ArrowDown" && histPos.current >= 0) {
      e.preventDefault();
      histPos.current -= 1;
      setInput(histPos.current >= 0 ? userHistory[userHistory.length - 1 - histPos.current] : "");
    }
  };

  const filteredScans = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? pastScans.filter((s) => s.file_path.toLowerCase().includes(q) || (s.verdict ?? "").toLowerCase().includes(q)) : pastScans;
  }, [pastScans, query]);

  if (!token) return <LoginScreen onLogin={login} />;

  const usedPct = status ? Math.round(((status.disk.total - status.disk.free) / status.disk.total) * 100) : 0;
  const meterClass = usedPct > 95 ? "crit" : usedPct > 85 ? "warn" : "";
  const showTyping = busy && !(scan && scan.status === "running");

  return (
    <div className={`shell${inspectorOpen ? "" : " inspector-closed"}`}>
      {/* ---------------- sidebar ---------------- */}
      <aside className={`sidebar${sidebarOpen ? " open" : ""}`}>
        <div className="brand">
          <div className="brand-mark">
            <Icon name="shield" />
          </div>
          <div>
            <div className="brand-name">File Scanner</div>
            <div className="brand-sub">Private · runs on this Mac</div>
          </div>
        </div>

        <button
          className="side-btn primary"
          onClick={() => {
            setChat([]);
            askCtx.current = null;
            setInput("");
            setSidebarOpen(false);
            inputRef.current?.focus();
          }}
        >
          <Icon name="plus" /> New chat
        </button>

        <div>
          <div className="side-label">Quick actions</div>
          {CHIPS.slice(0, 3).map((c) => (
            <button
              key={c.label}
              className="side-btn"
              disabled={busy}
              onClick={() => {
                setSidebarOpen(false);
                send(c.prompt);
              }}
            >
              <Icon name={c.icon} /> {c.label}
            </button>
          ))}
          <button
            className="side-btn"
            onClick={() => {
              setInput("scan ");
              setSidebarOpen(false);
              inputRef.current?.focus();
            }}
          >
            <Icon name="file" /> Scan a path…
          </button>
        </div>

        <div className="layout-card">
          <div className="health-row">
            <span className="side-label" style={{ padding: 0 }}>
              Your layout
            </span>
            <button className="link-btn" onClick={() => setEditorOpen(true)}>
              {layout && layout.groups.length > 0 ? "Edit" : "Set up"}
            </button>
          </div>
          {layout && layout.groups.length > 0 ? (
            <>
              <div className="layout-list">
                {layout.groups.slice(0, 4).map((g) => (
                  <div className="layout-row" key={g.name} title={`${g.name}: ${g.destination}`}>
                    <Icon name="folder" />
                    <span className="layout-name">{g.name}</span>
                    <span className="layout-dest">{g.destination.replace(/^~\//, "")}</span>
                  </div>
                ))}
                {layout.groups.length > 4 && <div className="notice">+{layout.groups.length - 4} more</div>}
              </div>
              <button
                className="btn"
                disabled={busy}
                style={{ justifyContent: "center" }}
                onClick={() => {
                  setSidebarOpen(false);
                  send("organize my files into my groups");
                }}
              >
                <Icon name="sparkles" /> Sort my files
              </button>
            </>
          ) : (
            <div className="notice">Tell me where work, games, designs and so on should live, and I will sort files there.</div>
          )}
        </div>

        <div className="health">
          <div className="health-row">
            <span>
              <Icon name="disk" />
            </span>
            <span style={{ flex: 1, marginLeft: 6 }}>
              {status ? `${fmtSize(status.disk.free)} free` : "Storage"}
            </span>
            <span className="muted">{status ? `${usedPct}% used` : ""}</span>
          </div>
          <div className={`meter ${meterClass}`}>
            <span style={{ width: `${usedPct}%` }} />
          </div>
          <div className="pills">
            <span className="pill" title={status ? status.ollama.model : ""}>
              <span className={`dot ${!status ? "" : status.ollama.ok ? (status.ollama.model_ready ? "ok" : "warn") : "bad"}`} />
              {!status ? "Checking…" : !status.ollama.ok ? "Ollama offline" : status.ollama.model_ready ? "Model ready" : "Model missing"}
            </span>
            <span className="pill">
              <span className={`dot ${!status ? "" : status.clamav ? "ok" : "warn"}`} />
              {!status ? "…" : status.clamav ? "Antivirus on" : "No antivirus"}
            </span>
          </div>
        </div>

        <div className="side-label">Recent scans</div>
        <div className="search">
          <Icon name="search" />
          <input placeholder="Search scans" aria-label="Search scans" value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
        <div className="history">
          {filteredScans.length === 0 ? (
            <div className="notice" style={{ padding: "4px 8px" }}>
              {pastScans.length === 0 ? "No scans yet." : "No matches."}
            </div>
          ) : (
            filteredScans.map((s) => (
              <button
                key={s.id}
                className={`history-item${scan?.id === s.id ? " active" : ""}`}
                onClick={() => openScanDetail(s.id)}
                title={s.file_path}
              >
                <span className={`dot ${s.verdict ? vKey(s.verdict) : "running"}`} />
                <span className="history-main">
                  <div className="history-name">{basename(s.file_path)}</div>
                  <div className="history-sub">
                    {s.verdict ? s.verdict.toLowerCase() : "running"} · {timeAgo(s.started_at)}
                  </div>
                </span>
              </button>
            ))
          )}
        </div>

        <div className="side-foot">
          <button className="side-btn" onClick={() => setTheme(theme === "dark" ? "light" : "dark")} aria-label="Toggle theme">
            <Icon name={theme === "dark" ? "sun" : "moon"} /> {theme === "dark" ? "Light" : "Dark"}
          </button>
          <button className="side-btn" onClick={logout}>
            <Icon name="logout" /> Log out
          </button>
        </div>
      </aside>
      {sidebarOpen && <div className="backdrop show-sidebar" onClick={() => setSidebarOpen(false)} />}

      {/* ---------------- conversation ---------------- */}
      <main className="main">
        <div className="topbar">
          <button className="icon-btn mobile-only" aria-label="Open menu" onClick={() => setSidebarOpen(true)}>
            <Icon name="menu" />
          </button>
          <h1>Assistant</h1>
          <div className="spacer" />
          <button className="icon-btn" aria-label="Toggle details panel" aria-pressed={inspectorOpen} title="Details panel" onClick={() => setInspectorOpen((o) => !o)}>
            <Icon name="panel" />
          </button>
        </div>

        <div className="conversation" ref={convRef} role="log" aria-live="polite">
          <div className="conv-inner">
            {chat.length === 0 && (
              <div className="hero">
                <h2>What should we scan or tidy?</h2>
                <p>Scan files for threats, clear caches and old files, or organize a folder. Anything that changes files shows you a plan first.</p>
                <div className="starter-grid">
                  {STARTERS.map((s) => (
                    <button key={s.title} className="starter" disabled={busy} onClick={() => send(s.prompt)}>
                      <span className="ico">
                        <Icon name={s.icon} />
                      </span>
                      <span>
                        <b>{s.title}</b>
                        <span>{s.desc}</span>
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {chat.map((m, i) =>
              m.role === "user" ? (
                <div className="msg user" key={i}>
                  <div className="bubble">{m.text}</div>
                </div>
              ) : (
                <div className="msg assistant" key={i}>
                  <div className="avatar">
                    <Icon name="sparkles" />
                  </div>
                  <div className="body">
                    {m.text && <div className="bubble">{m.text}</div>}
                    {m.candidates && (
                      <div className="candidates">
                        {m.candidates.map((c) => (
                          <button key={c.path} className="candidate" disabled={busy} onClick={() => runScan(c.path)} title={c.path}>
                            <Icon name="file" />
                            <span className="candidate-main">
                              <div className="candidate-name">{c.name}</div>
                              <div className="candidate-meta">
                                {c.display} · {fmtSize(c.size)} · {fmtDate(c.mtime)}
                              </div>
                            </span>
                            <span className="go">Scan</span>
                          </button>
                        ))}
                      </div>
                    )}
                    {m.plan && <PlanCard plan={m.plan} disabled={busy} onApply={applyPlan} />}
                    {m.scanKey !== undefined && (
                      <ScanCard msg={m} live={scan} busy={busy} onOpen={openLive} onStop={stop} onRescan={(p) => runScan(p, `Scan ${basename(p)} again`)} />
                    )}
                    {m.undoPlanId && (
                      <div className="row-actions">
                        <button
                          className="btn"
                          disabled={busy}
                          onClick={() =>
                            applyPlan({ plan_id: m.undoPlanId!, kind: "organize", action: "undo", title: "", items: [], skipped: [] }, [])
                          }
                        >
                          <Icon name="undo" /> Undo
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              )
            )}

            {showTyping && (
              <div className="msg assistant">
                <div className="avatar">
                  <Icon name="sparkles" />
                </div>
                <div className="typing" aria-label="Working">
                  <i />
                  <i />
                  <i />
                </div>
              </div>
            )}
          </div>
        </div>

        <div className="composer-wrap">
          <div className="composer-inner">
            {chat.length > 0 && (
              <div className="chips">
                {CHIPS.map((c) => (
                  <button key={c.label} className="chip" disabled={busy} onClick={() => send(c.prompt)}>
                    <Icon name={c.icon} /> {c.label}
                  </button>
                ))}
              </div>
            )}
            <div className="composer">
              <input
                ref={inputRef}
                value={input}
                onChange={(e) => {
                  setInput(e.target.value);
                  histPos.current = -1;
                }}
                onKeyDown={onComposerKey}
                placeholder={busy ? "Working…" : "Ask me to scan a file, free up space, or organize a folder"}
                aria-label="Message"
              />
              {busy && abortRef.current ? (
                <button className="send-btn stop" aria-label="Stop" title="Stop" onClick={stop}>
                  <Icon name="stop" />
                </button>
              ) : (
                <button className="send-btn" aria-label="Send" disabled={busy || !input.trim()} onClick={() => send(input)}>
                  <Icon name="send" />
                </button>
              )}
            </div>
            <div className="hint-row">
              <span>
                <span className="kbd">⌘K</span> focus
              </span>
              <span>
                <span className="kbd">↑</span> previous message
              </span>
              <span>
                <span className="kbd">/</span> jump to input
              </span>
            </div>
          </div>
        </div>
      </main>

      {/* ---------------- inspector ---------------- */}
      {inspectorOpen && (
        <>
          <div className="backdrop show-inspector" onClick={() => setInspectorOpen(false)} />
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

      <div className="toasts" aria-live="polite">
        {toasts.map((t) => (
          <button key={t.id} className={`toast ${t.kind}`} onClick={() => setToasts((x) => x.filter((y) => y.id !== t.id))}>
            {t.text}
          </button>
        ))}
      </div>
    </div>
  );
}
