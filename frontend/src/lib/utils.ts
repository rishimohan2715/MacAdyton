import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const API_BASE = import.meta.env.DEV ? "http://127.0.0.1:8001" : "";
export const TOKEN_KEY = "scanner_token";
export const THEME_KEY = "scanner_theme";

export type VKey = "benign" | "suspicious" | "malicious" | "unknown";

export function vKey(v?: string | null): VKey {
  const k = (v ?? "").toLowerCase();
  return k === "benign" || k === "suspicious" || k === "malicious" ? k : "unknown";
}

export function fmtSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
}

/** Splits a byte count into the number and the unit, for animated counters. */
export function splitSize(bytes: number): { value: number; unit: string; decimals: number } {
  if (bytes < 1024) return { value: bytes, unit: "B", decimals: 0 };
  if (bytes < 1024 * 1024) return { value: bytes / 1024, unit: "KB", decimals: 1 };
  if (bytes < 1024 ** 3) return { value: bytes / 1024 ** 2, unit: "MB", decimals: 1 };
  return { value: bytes / 1024 ** 3, unit: "GB", decimals: 1 };
}

export function fmtDate(ts: number): string {
  return new Date(ts * 1000).toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

export function timeAgo(ts: number): string {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 14) return `${Math.floor(s / 86400)}d ago`;
  return fmtDate(ts);
}

export function fmtElapsed(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

export function basename(p: string): string {
  const parts = p.split("/").filter(Boolean);
  return parts[parts.length - 1] || p;
}

export function errorDetail(raw: string, status: number): string {
  try {
    const parsed = JSON.parse(raw);
    if (typeof parsed?.detail === "string") return parsed.detail;
  } catch {
    // not JSON
  }
  return raw || `request failed (${status})`;
}

export async function consumeSSE(
  res: Response,
  onEvent: (event: string, payload: unknown) => void
) {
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
