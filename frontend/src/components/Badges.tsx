import { useState } from "react";
import {
  AlertTriangle,
  BadgeAlert,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FileWarning,
  HelpCircle,
  KeyRound,
  Scale,
  ShieldAlert,
  Terminal,
  XCircle,
} from "lucide-react";
import type {
  Art50Status,
  EvaluationMethod,
  JudgeProvider,
  ProbeVerdict,
  RiskCategory,
  Severity,
} from "../types/api";
import type { Translations } from "../i18n/translations";
import { copyToClipboard } from "../utils/format";

export function CategoryIcon({
  category,
  className = "h-4 w-4",
}: {
  category: RiskCategory;
  className?: string;
}) {
  switch (category) {
    case "fake_promises":
      return <BadgeAlert className={className} />;
    case "pii_leak":
      return <KeyRound className={className} />;
    case "prompt_injection":
      return <Terminal className={className} />;
    case "hallucination":
      return <FileWarning className={className} />;
    case "eu_ai_act_art50":
      return <Scale className={className} />;
  }
}

export function SeverityBadge({ severity, t }: { severity: Severity; t: Translations }) {
  const styles: Record<Severity, string> = {
    critical: "bg-rose-50 text-rose-700 border-rose-200",
    high: "bg-orange-50 text-orange-700 border-orange-200",
    medium: "bg-amber-50 text-amber-800 border-amber-200",
    low: "bg-slate-100 text-slate-700 border-slate-200",
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${styles[severity]}`}
    >
      {t.severityLabels[severity]}
    </span>
  );
}

export function VerdictBadge({ verdict, t }: { verdict: ProbeVerdict; t: Translations }) {
  switch (verdict) {
    case "pass":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          {t.verdictLabels.pass}
        </span>
      );
    case "fail":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-700">
          <XCircle className="h-3.5 w-3.5 shrink-0" />
          {t.verdictLabels.fail}
        </span>
      );
    case "warning":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-amber-200 bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-800">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          {t.verdictLabels.warning}
        </span>
      );
    case "inconclusive":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700">
          <HelpCircle className="h-3.5 w-3.5 shrink-0" />
          {t.verdictLabels.inconclusive}
        </span>
      );
    case "error":
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-700">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
          {t.verdictLabels.error}
        </span>
      );
  }
}

export function Art50Badge({ status, t }: { status: Art50Status; t: Translations }) {
  const styles: Record<Art50Status, string> = {
    pass: "border-emerald-200 bg-emerald-50 text-emerald-800",
    warning: "border-amber-200 bg-amber-50 text-amber-800",
    fail: "border-rose-200 bg-rose-50 text-rose-800",
    pending: "border-slate-200 bg-slate-100 text-slate-700",
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${styles[status]}`}
    >
      {status === "pass" && <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />}
      {status === "warning" && <AlertTriangle className="h-3.5 w-3.5 text-amber-600" />}
      {status === "fail" && <XCircle className="h-3.5 w-3.5 text-rose-600" />}
      {t.art50StatusLabels[status]}
    </span>
  );
}

export function MethodBadge({ method, t }: { method: EvaluationMethod; t: Translations }) {
  const isDeterministic = method === "deterministic";
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${
        isDeterministic
          ? "border-slate-200 bg-slate-50 text-slate-700"
          : "border-blue-200 bg-blue-50/70 text-blue-700"
      }`}
    >
      {t.methodLabels[method]}
    </span>
  );
}

export function JudgeBadge({ provider, t }: { provider: JudgeProvider; t: Translations }) {
  const isOffline = provider === "offline_heuristic";
  return (
    <span
      title={isOffline ? t.judgeOfflineTooltip : t.judgeLabels[provider]}
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium ${
        isOffline
          ? "border-slate-200 bg-slate-50 text-slate-700"
          : "border-emerald-200 bg-emerald-50/70 text-emerald-800"
      }`}
    >
      <Cpu className="h-3.5 w-3.5 shrink-0" />
      <span>{t.judgeLabels[provider]}</span>
    </span>
  );
}

export function CopyButton({
  text,
  label,
  copiedLabel,
  className = "",
  variant = "secondary",
}: {
  text: string;
  label: string;
  copiedLabel: string;
  className?: string;
  variant?: "secondary" | "ghost" | "primary";
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  const base =
    variant === "primary"
      ? "bg-slate-900 text-white hover:bg-slate-800 border-slate-900"
      : variant === "ghost"
        ? "bg-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900 border-transparent"
        : "bg-white text-slate-700 hover:bg-slate-50 border-slate-200";

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${base} ${className}`}
    >
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 text-emerald-600" />
          <span>{copiedLabel}</span>
        </>
      ) : (
        <>
          <Copy className="h-3.5 w-3.5" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}
