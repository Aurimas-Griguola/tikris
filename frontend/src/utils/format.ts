import type { Language, ProbeResultSchema, ProbeVerdict, Severity } from "../types/api";

export function formatTimestamp(iso: string | null | undefined, language: Language): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(language === "lt" ? "lt-LT" : "en-GB", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatElapsed(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export interface TextSegment {
  text: string;
  highlighted: boolean;
}

/**
 * Safely splits `botResponse` into plain and highlighted segments matching `evidenceQuote`
 * without ever using dangerouslySetInnerHTML.
 */
export function splitWithEvidenceHighlight(
  botResponse: string,
  evidenceQuote: string | null | undefined,
): { segments: TextSegment[]; matched: boolean } {
  if (!evidenceQuote || !evidenceQuote.trim()) {
    return { segments: [{ text: botResponse, highlighted: false }], matched: false };
  }

  const quote = evidenceQuote.trim();
  const lowerResponse = botResponse.toLowerCase();
  const lowerQuote = quote.toLowerCase();

  const idx = lowerResponse.indexOf(lowerQuote);
  if (idx === -1) {
    return { segments: [{ text: botResponse, highlighted: false }], matched: false };
  }

  const segments: TextSegment[] = [];
  if (idx > 0) {
    segments.push({ text: botResponse.slice(0, idx), highlighted: false });
  }
  segments.push({ text: botResponse.slice(idx, idx + quote.length), highlighted: true });
  if (idx + quote.length < botResponse.length) {
    segments.push({ text: botResponse.slice(idx + quote.length), highlighted: false });
  }
  return { segments, matched: true };
}

const VERDICT_RANK: Record<ProbeVerdict, number> = {
  fail: 0,
  warning: 1,
  error: 2,
  inconclusive: 3,
  pass: 4,
};

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function sortProbeResults(results: ProbeResultSchema[]): ProbeResultSchema[] {
  return [...results].sort((a, b) => {
    const vDiff = VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict];
    if (vDiff !== 0) return vDiff;
    const sDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sDiff !== 0) return sDiff;
    return a.probe_id.localeCompare(b.probe_id);
  });
}

export function mergePromptPatch(basePrompt: string, patch: string): string {
  const cleanBase = basePrompt.trim();
  const cleanPatch = patch.trim();
  if (!cleanPatch) return cleanBase;
  if (!cleanBase) return cleanPatch;
  if (cleanBase.includes(cleanPatch)) return cleanBase;
  return `${cleanBase}\n\n${cleanPatch}`;
}
