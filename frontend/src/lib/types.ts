export type Verdict = "benign" | "suspicious" | "malicious" | string;

export interface Pass1Check {
  tool: string;
  returncode: number;
  stdout: string;
  stderr: string;
}

export interface TriageSignal {
  id: string;
  severity: "high" | "medium" | "low";
  description: string;
  evidence: string[];
}

export interface Triage {
  file_type: string;
  size: number;
  entropy: number;
  signature: { trust: string; authorities: string[]; team_id: string | null };
  signals: TriageSignal[];
}

export interface Pass1Result {
  triage?: Triage;
  checks: Pass1Check[];
  sha256: string;
  veto: boolean;
  veto_reason: string | null;
  verdict: string | null;
}

export interface Pass2Result {
  skipped?: boolean;
  reason?: string;
  verdict: Verdict;
  confidence: number;
  summary: string;
  iocs: string[];
  evidence: string[];
}

export interface Pass3Result {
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

export interface ScanSummary {
  id: number;
  file_path: string;
  started_at: number;
  finished_at: number | null;
  verdict: string | null;
}

export interface ChatCandidate {
  path: string;
  display: string;
  name: string;
  size: number;
  mtime: number;
}

export interface PlanItem {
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

export interface Plan {
  plan_id: string;
  kind: "clean" | "organize";
  action: "apply" | "undo";
  title: string;
  items: PlanItem[];
  skipped: { label: string; reason: string }[];
  notes?: string[];
}

export type ScanStatus = "running" | "done" | "stopped" | "error";

export interface ScanState {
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

export interface ScanSnap {
  path: string;
  verdict: string | null;
  overview: string | null;
  status: ScanStatus;
  elapsedMs: number;
  id: number | null;
}

export interface ChatMessage {
  role: "user" | "assistant";
  text: string;
  candidates?: ChatCandidate[];
  plan?: Plan;
  undoPlanId?: string;
  scanKey?: number;
  scanSnap?: ScanSnap;
}

export interface StreamAcc {
  scanKey?: number;
  startedAt?: number;
  path?: string;
  verdict?: string;
  overview?: string;
}

export interface Status {
  disk: { total: number; free: number };
  ollama: { ok: boolean; model: string; model_ready: boolean };
  clamav: boolean;
}

export interface LayoutGroup {
  name: string;
  description: string;
  destination: string;
}

export interface Layout {
  groups: LayoutGroup[];
  sources: string[];
}

export interface Toast {
  id: number;
  kind: "ok" | "error" | "info";
  text: string;
}

export type Tab = "summary" | "pipeline" | "log";
export type StepState = "pending" | "running" | "done" | "skipped";

export function stepStates(scan: ScanState): { label: string; state: StepState }[] {
  const finished = scan.status === "done";
  const veto = !!scan.pass1?.veto;
  const s: StepState[] = [
    scan.pass1 ? "done" : "running",
    scan.pass2?.skipped || (veto && !scan.pass2)
      ? "skipped"
      : scan.pass2
        ? "done"
        : scan.pass1
          ? "running"
          : "pending",
    scan.pass3?.skipped || (veto && !scan.pass3)
      ? "skipped"
      : scan.pass3
        ? "done"
        : scan.pass2
          ? "running"
          : "pending",
    scan.overview !== null || finished ? "done" : scan.pass3 || veto ? "running" : "pending",
  ];
  const fixed = s.map((x) => {
    if (finished && (x === "pending" || x === "running")) return "done";
    if (!finished && scan.status !== "running" && x === "running") return "pending";
    return x;
  });
  return ["Checks", "Investigator", "Verifier", "Summary"].map((label, i) => ({
    label,
    state: fixed[i] as StepState,
  }));
}
