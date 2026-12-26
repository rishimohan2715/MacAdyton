import { useEffect, useRef } from "react";
import { Check, Clock, Copy, RefreshCw, Shield, Square, X } from "lucide-react";
import type { ScanState, StepState, Tab, Toast } from "../lib/types";
import { stepStates } from "../lib/types";
import { basename, cn, fmtElapsed, fmtSize, vKey } from "../lib/utils";
import { Badge, Button, Dot, Meter, Skeleton, Tooltip } from "./ui";
import { AnimatePresence, BlurFade, TextShimmer, motion } from "./fx";
import { Stepper, VerdictBadge, VerdictIcon } from "./Cards";
import { useNow } from "../lib/useNow";

function PassBadge({ state, verdict }: { state: StepState; verdict?: string }) {
  if (state === "skipped") return <Badge>skipped</Badge>;
  if (state === "running")
    return (
      <Badge tone="info">
        <TextShimmer>running</TextShimmer>
      </Badge>
    );
  if (state === "pending") return <Badge>pending</Badge>;
  return <VerdictBadge verdict={verdict} />;
}

function CopyBtn({ text, label, onCopied }: { text: string; label: string; onCopied: () => void }) {
  return (
    <Tooltip content={label}>
      <Button
        variant="ghost"
        size="iconSm"
        aria-label={label}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(text);
            onCopied();
          } catch {
            /* clipboard unavailable */
          }
        }}
      >
        <Copy />
      </Button>
    </Tooltip>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center gap-3 border-b border-border/60 py-1.5 last:border-0">
      <dt className="w-[86px] shrink-0 text-[12px] text-muted-foreground">{label}</dt>
      <dd className="flex min-w-0 flex-1 items-center gap-1">{children}</dd>
    </div>
  );
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return (
    <h3 className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-[0.1em] text-muted-foreground/70">
      {children}
    </h3>
  );
}

function Pass({
  n,
  title,
  state,
  verdict,
  children,
}: {
  n: number;
  title: string;
  state: StepState;
  verdict?: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-border bg-card p-3.5">
      <div className="mb-2 flex items-center gap-2">
        <span className="grid size-5 place-items-center rounded-md bg-secondary text-[11px] font-bold text-muted-foreground">
          {n}
        </span>
        <h3 className="flex-1 text-[13px] font-semibold">{title}</h3>
        <PassBadge state={state} verdict={verdict} />
      </div>
      <div className="flex flex-col gap-2 text-[12.5px] leading-relaxed text-muted-foreground [&_ul]:ml-4 [&_ul]:list-disc [&_ul]:space-y-0.5">
        {children}
      </div>
    </div>
  );
}

function Confidence({ value }: { value: number }) {
  return (
    <div className="flex items-center gap-2 text-[12px]">
      <span className="text-muted-foreground">confidence</span>
      <Meter className="w-20" value={value} tone={value > 70 ? "ok" : value > 40 ? "warn" : "danger"} />
      <span className="tabular-nums">{value}%</span>
    </div>
  );
}

export function Inspector({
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
  const HeroIcon = scan?.status === "done" ? VerdictIcon[k] : Clock;

  return (
    <motion.aside
      initial={{ x: 24, opacity: 0 }}
      animate={{ x: 0, opacity: 1 }}
      exit={{ x: 24, opacity: 0 }}
      transition={{ type: "spring", stiffness: 300, damping: 32 }}
      aria-label="Scan details"
      className="fixed inset-y-0 right-0 z-50 flex w-[min(400px,92vw)] flex-col border-l border-border bg-card/85 backdrop-blur-xl xl:static xl:z-auto xl:w-[388px] xl:bg-card/40"
    >
      <div className="flex items-center gap-2 border-b border-border px-4 py-3">
        <h2 className="flex-1 text-[14px] font-semibold">Scan details</h2>
        <Button variant="ghost" size="iconSm" aria-label="Close details" onClick={onClose}>
          <X />
        </Button>
      </div>

      <div className="flex gap-1 border-b border-border px-2 py-1.5" role="tablist">
        {(["summary", "pipeline", "log"] as Tab[]).map((t) => (
          <button
            key={t}
            role="tab"
            aria-selected={tab === t}
            onClick={() => setTab(t)}
            className={cn(
              "relative rounded-md px-3 py-1.5 text-[12.5px] font-medium capitalize transition-colors",
              tab === t ? "text-foreground" : "text-muted-foreground hover:text-foreground"
            )}
          >
            {tab === t && (
              <motion.span
                layoutId="inspector-tab"
                className="absolute inset-0 rounded-md bg-accent"
                transition={{ type: "spring", stiffness: 420, damping: 34 }}
              />
            )}
            <span className="relative">{t}</span>
          </button>
        ))}
      </div>

      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto scrollbar-thin p-4">
        {!scan ? (
          <div className="grid flex-1 place-items-center px-6 text-center">
            <div>
              <div className="mx-auto mb-3 grid size-12 place-items-center rounded-xl border border-border bg-secondary text-muted-foreground">
                <Shield className="size-5" />
              </div>
              <b className="text-[14px]">No scan selected</b>
              <p className="mt-1 text-[12.5px] leading-relaxed text-muted-foreground">
                Ask the assistant to scan a file, or pick one from your history. Details appear here.
              </p>
            </div>
          </div>
        ) : tab === "summary" ? (
          <>
            <BlurFade duration={0.3}>
              <div
                className={cn(
                  "relative overflow-hidden rounded-xl border p-4",
                  scan.status === "done" && k === "malicious"
                    ? "border-danger/35 bg-danger/8"
                    : scan.status === "done" && k === "suspicious"
                      ? "border-warn/35 bg-warn/8"
                      : scan.status === "done" && k === "benign"
                        ? "border-ok/35 bg-ok/8"
                        : "border-border bg-secondary/50"
                )}
              >
                <div className="flex items-center gap-3">
                  <div
                    className={cn(
                      "grid size-10 shrink-0 place-items-center rounded-xl border",
                      k === "malicious" && scan.status === "done"
                        ? "border-danger/40 bg-danger/14 text-danger"
                        : k === "suspicious" && scan.status === "done"
                          ? "border-warn/40 bg-warn/14 text-warn"
                          : k === "benign" && scan.status === "done"
                            ? "border-ok/40 bg-ok/14 text-ok"
                            : "border-border bg-card text-muted-foreground"
                    )}
                  >
                    <HeroIcon className="size-5" />
                  </div>
                  <div className="min-w-0">
                    <div className="text-[17px] font-semibold tracking-[-0.01em]">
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
                    <div className="truncate text-[12px] text-muted-foreground">
                      {scan.status === "running"
                        ? `${fmtElapsed(elapsed)} elapsed`
                        : `${basename(scan.path)} · ${fmtElapsed(elapsed)}`}
                    </div>
                  </div>
                </div>

                {scan.note && (
                  <p className="mt-2.5 text-[12.5px] text-muted-foreground">{scan.note}</p>
                )}
                {scan.status === "running" && (
                  <div className="mt-3">
                    <Stepper scan={scan} />
                  </div>
                )}
                {scan.overview ? (
                  <p className="mt-3 text-[13px] leading-relaxed">{scan.overview}</p>
                ) : scan.status === "running" ? (
                  <div className="mt-3 flex flex-col gap-1.5">
                    <Skeleton className="h-3 w-[92%]" />
                    <Skeleton className="h-3 w-[78%]" />
                    <Skeleton className="h-3 w-[60%]" />
                  </div>
                ) : null}

                <div className="mt-3.5">
                  {running ? (
                    <Button variant="danger" size="sm" onClick={onStop}>
                      <Square /> Stop scan
                    </Button>
                  ) : (
                    <Button size="sm" disabled={busy} onClick={() => onRescan(scan.path)}>
                      <RefreshCw /> Scan again
                    </Button>
                  )}
                </div>
              </div>
            </BlurFade>

            <div>
              <SectionTitle>File</SectionTitle>
              <dl className="rounded-xl border border-border bg-card px-3 py-1">
                <Row label="Name">
                  <span className="truncate text-[12.5px]" title={scan.path}>
                    {basename(scan.path)}
                  </span>
                  <CopyBtn text={scan.path} label="Copy full path" onCopied={copied} />
                </Row>
                {tri && (
                  <>
                    <Row label="Type">
                      <span className="truncate text-[12.5px]" title={tri.file_type}>
                        {tri.file_type}
                      </span>
                    </Row>
                    <Row label="Size">
                      <span className="text-[12.5px]">
                        {fmtSize(tri.size)} · entropy {tri.entropy}
                      </span>
                    </Row>
                    <Row label="Signature">
                      <span className="truncate text-[12.5px]">
                        {tri.signature.trust.replace("_", " ")}
                        {tri.signature.authorities[0] ? ` · ${tri.signature.authorities[0]}` : ""}
                      </span>
                    </Row>
                  </>
                )}
                {scan.pass1?.sha256 && (
                  <Row label="SHA-256">
                    <span className="truncate font-mono text-[12px]" title={scan.pass1.sha256}>
                      {scan.pass1.sha256.slice(0, 20)}…
                    </span>
                    <CopyBtn text={scan.pass1.sha256} label="Copy SHA-256" onCopied={copied} />
                  </Row>
                )}
                {scan.id !== null && (
                  <Row label="Scan">
                    <span className="text-[12.5px] tabular-nums">#{scan.id}</span>
                  </Row>
                )}
              </dl>
            </div>

            {tri && (
              <div>
                <SectionTitle>Static signals</SectionTitle>
                {tri.signals.length === 0 ? (
                  <p className="rounded-lg border border-border bg-muted/40 px-3 py-2 text-[12.5px] text-muted-foreground">
                    No suspicious patterns found in the file's contents.
                  </p>
                ) : (
                  <div className="flex flex-col gap-1.5">
                    {tri.signals.map((sig) => (
                      <div
                        key={sig.id}
                        className={cn(
                          "rounded-lg border px-3 py-2 text-[12.5px]",
                          sig.severity === "high"
                            ? "border-danger/30 bg-danger/8"
                            : sig.severity === "medium"
                              ? "border-warn/30 bg-warn/8"
                              : "border-border bg-muted/40"
                        )}
                      >
                        <div className="flex items-center gap-1.5">
                          <Dot
                            tone={
                              sig.severity === "high"
                                ? "danger"
                                : sig.severity === "medium"
                                  ? "warn"
                                  : "muted"
                            }
                          />
                          <b className="text-[11px] uppercase tracking-wide">{sig.severity}</b>
                          <span className="text-muted-foreground">{sig.id.replace(/_/g, " ")}</span>
                        </div>
                        {sig.evidence[0] && (
                          <code className="mt-1 block truncate rounded bg-background/70 px-1.5 py-1 font-mono text-[11px]">
                            {sig.evidence[0]}
                          </code>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        ) : tab === "pipeline" ? (
          <>
            <Pass
              n={1}
              title="Deterministic checks"
              state={steps[0]?.state ?? "pending"}
              verdict={
                scan.pass1?.veto
                  ? "malicious"
                  : scan.pass1?.triage?.signals.some((s) => s.severity === "high")
                    ? "suspicious"
                    : "benign"
              }
            >
              {scan.pass1?.veto_reason && <p>{scan.pass1.veto_reason}</p>}
              <div className="flex flex-wrap gap-1.5">
                {(scan.pass1?.checks ?? []).map((c) => (
                  <span
                    key={c.tool}
                    title={(c.stderr || c.stdout || "").slice(0, 300)}
                    className="inline-flex items-center gap-1.5 rounded-full border border-border bg-secondary px-2 py-0.5 text-[11px]"
                  >
                    <Dot
                      tone={c.returncode === 0 ? "ok" : c.returncode === -1 ? "muted" : "warn"}
                    />
                    <b className="font-medium text-foreground/85">{c.tool.replace("_", " ")}</b>
                    {c.returncode === -1 ? "n/a" : `rc ${c.returncode}`}
                  </span>
                ))}
              </div>
              {scan.pass1?.triage && (
                <p>
                  Signature: {scan.pass1.triage.signature.trust.replace("_", " ")} ·{" "}
                  {scan.pass1.triage.signals.length} static signal
                  {scan.pass1.triage.signals.length === 1 ? "" : "s"}
                </p>
              )}
            </Pass>

            <Pass
              n={2}
              title="Investigator"
              state={steps[1]?.state ?? "pending"}
              verdict={scan.pass2?.verdict}
            >
              {scan.pass2?.skipped ? (
                <p>{scan.pass2.reason}</p>
              ) : scan.pass2 ? (
                <>
                  <Confidence value={scan.pass2.confidence} />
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
            </Pass>

            <Pass
              n={3}
              title="Verifier"
              state={steps[2]?.state ?? "pending"}
              verdict={scan.pass3?.verdict}
            >
              {scan.pass3?.skipped ? (
                <p>{scan.pass3.reason}</p>
              ) : scan.pass3 ? (
                <>
                  <Confidence value={scan.pass3.confidence} />
                  <p>
                    {scan.pass3.agrees_with_pass2
                      ? "Agrees with the investigator."
                      : "Disagrees with the investigator."}{" "}
                    {scan.pass3.notes}
                  </p>
                  {scan.pass3.prompt_injection_detected && (
                    <p className="rounded-md border border-danger/30 bg-danger/8 px-2.5 py-1.5 text-danger">
                      Prompt injection detected in the file's content.
                    </p>
                  )}
                  {scan.pass3.grounded_missed_iocs?.length > 0 && (
                    <>
                      <p className="text-foreground/85">Evidence it found (affects the verdict):</p>
                      <ul>
                        {scan.pass3.grounded_missed_iocs.map((x, i) => (
                          <li key={i}>{x}</li>
                        ))}
                      </ul>
                    </>
                  )}
                  {scan.pass3.missed_iocs?.filter(
                    (x) => !scan.pass3!.grounded_missed_iocs?.includes(x)
                  ).length > 0 && (
                    <>
                      <p>Claims discarded (not found verbatim in the evidence):</p>
                      <ul className="opacity-75">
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
            </Pass>
          </>
        ) : (
          <>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(scan.log.join("\n"));
                    copied();
                  } catch {
                    /* clipboard unavailable */
                  }
                }}
              >
                <Copy /> Copy log
              </Button>
              <span className="text-[11.5px] text-muted-foreground">
                {scan.log.length} lines
                {running && (
                  <>
                    {" · "}
                    <span className="text-ok">live</span>
                  </>
                )}
              </span>
            </div>
            <div
              ref={logRef}
              className="min-h-0 flex-1 overflow-y-auto scrollbar-thin rounded-xl border border-border bg-[#07090b] p-3 font-mono text-[11.5px] leading-[1.65] text-[#9ae6b4]"
            >
              <AnimatePresence initial={false}>
                {scan.log.length === 0 ? (
                  <div className="text-[#4a6b55]">no output yet</div>
                ) : (
                  scan.log.map((l, i) => (
                    <motion.div
                      key={i}
                      initial={{ opacity: 0, x: -4 }}
                      animate={{ opacity: 1, x: 0 }}
                      transition={{ duration: 0.18 }}
                      className="whitespace-pre-wrap break-all"
                    >
                      {l}
                    </motion.div>
                  ))
                )}
              </AnimatePresence>
            </div>
          </>
        )}
      </div>
    </motion.aside>
  );
}

export { Check };
