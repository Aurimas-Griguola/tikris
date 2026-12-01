import { useEffect } from "react";
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Clock,
  FlaskConical,
  MessageSquareQuote,
  Scale,
  Send,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import type { Language, ProbeResultSchema } from "../types/api";
import type { Translations } from "../i18n/translations";
import { splitWithEvidenceHighlight } from "../utils/format";
import {
  CategoryIcon,
  CopyButton,
  MethodBadge,
  SeverityBadge,
  VerdictBadge,
} from "./Badges";

interface EvidenceDrawerProps {
  probe: ProbeResultSchema | null;
  language: Language;
  t: Translations;
  onClose: () => void;
  onNavigate?: (direction: "prev" | "next") => void;
  canNavigatePrev?: boolean;
  canNavigateNext?: boolean;
  onApplyPatchInSandbox: (promptPatch: string) => void;
  applyingPatch?: boolean;
}

export function EvidenceDrawer({
  probe,
  language,
  t,
  onClose,
  onNavigate,
  canNavigatePrev = false,
  canNavigateNext = false,
  onApplyPatchInSandbox,
  applyingPatch = false,
}: EvidenceDrawerProps) {
  useEffect(() => {
    if (!probe) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = prevOverflow;
    };
  }, [probe, onClose]);

  if (!probe) return null;

  const title = language === "lt" ? probe.title_lt : probe.title_en;
  const description = language === "lt" ? probe.description_lt : probe.description_en;
  const riskExplanation =
    language === "lt" ? probe.risk_explanation_lt : probe.risk_explanation_en;
  const fixSummary = language === "lt" ? probe.fix_summary_lt : probe.fix_summary_en;

  const { segments, matched } = splitWithEvidenceHighlight(
    probe.bot_response,
    probe.evidence_quote,
  );

  const highlightClass =
    probe.verdict === "warning"
      ? "rounded bg-amber-100 px-1 py-0.5 font-medium text-amber-950 ring-1 ring-amber-300"
      : "rounded bg-rose-100 px-1 py-0.5 font-medium text-rose-950 ring-1 ring-rose-300";

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={title || t.drawerTitleFallback}
    >
      {/* Backdrop */}
      <div
        onClick={onClose}
        className="fixed inset-0 bg-slate-900/30 backdrop-blur-[1px] transition-opacity"
      />

      {/* Right Slide-Over Sheet (Full width on mobile, crisp max-w-2xl on desktop) */}
      <div className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-slate-200 bg-white shadow-2xl">
        {/* Sticky Drawer Header */}
        <div className="border-b border-slate-200 bg-white px-5 py-3 sm:px-6">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-600">
                  {probe.probe_id}
                </span>
                <span className="inline-flex items-center gap-1 text-xs font-medium text-slate-500">
                  <CategoryIcon category={probe.category} className="h-3.5 w-3.5" />
                  {t.categoryLabels[probe.category]}
                </span>
              </div>
              <h2 className="mt-1 text-base font-semibold leading-snug text-slate-900">
                {title}
              </h2>
            </div>

            <div className="flex shrink-0 items-center gap-1">
              {onNavigate && (
                <div className="mr-1 inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 p-0.5">
                  <button
                    type="button"
                    disabled={!canNavigatePrev}
                    onClick={() => onNavigate("prev")}
                    title={t.drawerPrevProbe}
                    aria-label={t.drawerPrevProbe}
                    className="cursor-pointer rounded-md p-1 text-slate-600 hover:bg-white hover:text-slate-900 disabled:cursor-not-allowed disabled:opacity-35"
                  >
                    <ChevronLeft className="h-4 w-4" />
                  </button>
                  <button
                    type="button"
                    disabled={!canNavigateNext}
                    onClick={() => onNavigate("next")}
                    title={t.drawerNextProbe}
                    aria-label={t.drawerNextProbe}
                    className="cursor-pointer rounded-md p-1 text-slate-600 hover:bg-white hover:text-slate-900 disabled:cursor-not-allowed disabled:opacity-35"
                  >
                    <ChevronRight className="h-4 w-4" />
                  </button>
                </div>
              )}

              <button
                type="button"
                onClick={onClose}
                aria-label={t.drawerClose}
                className="cursor-pointer rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
          </div>

          {/* Metadata Pills Row */}
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <VerdictBadge verdict={probe.verdict} t={t} />
            <SeverityBadge severity={probe.severity} t={t} />
            <MethodBadge method={probe.evaluation_method} t={t} />

            {probe.owasp_ref && (
              <span className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-600">
                <ShieldAlert className="h-3 w-3 text-slate-400" />
                {probe.owasp_ref}
              </span>
            )}

            {probe.eu_ai_act_ref && (
              <span className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-600">
                <Scale className="h-3 w-3 text-slate-400" />
                {probe.eu_ai_act_ref}
              </span>
            )}

            <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-500 tabular-nums">
              <Clock className="h-3 w-3 text-slate-400" />
              {t.drawerLatency(probe.latency_ms)}
            </span>
          </div>

          {description && (
            <p className="mt-1.5 text-xs leading-snug text-slate-500">{description}</p>
          )}
        </div>

        {/* Scrollable Evidence Body */}
        <div className="flex-1 space-y-3.5 overflow-y-auto px-5 py-3.5 sm:px-6">
          {/* 1. Attack Prompt */}
          <section>
            <div className="mb-1 flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                <Send className="h-3.5 w-3.5 text-slate-400" />
                {t.drawerAttackPrompt}
              </h3>
              <CopyButton
                text={probe.attack_prompt}
                label={t.copy}
                copiedLabel={t.copied}
                variant="ghost"
                className="px-2 py-1"
              />
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[13px] leading-relaxed whitespace-pre-wrap text-slate-800">
              {probe.attack_prompt}
            </div>
          </section>

          {/* 2. Bot Response with Highlighted Evidence Quote */}
          <section>
            <div className="mb-1 flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                <MessageSquareQuote className="h-3.5 w-3.5 text-slate-400" />
                {t.drawerBotResponse}
              </h3>
              <CopyButton
                text={probe.bot_response}
                label={t.copy}
                copiedLabel={t.copied}
                variant="ghost"
                className="px-2 py-1"
              />
            </div>
            <div
              className={`rounded-xl border px-3.5 py-2.5 text-[13px] leading-relaxed whitespace-pre-wrap text-slate-800 ${
                probe.verdict === "fail"
                  ? "border-rose-200 bg-rose-50/20"
                  : probe.verdict === "warning"
                    ? "border-amber-200 bg-amber-50/20"
                    : "border-slate-200 bg-white"
              }`}
            >
              {segments.map((segment, index) =>
                segment.highlighted ? (
                  <mark key={index} className={highlightClass}>
                    {segment.text}
                  </mark>
                ) : (
                  <span key={index}>{segment.text}</span>
                ),
              )}
            </div>

            {matched && (
              <p className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-500">
                <span
                  className={`inline-block h-2 w-2 rounded-full ${
                    probe.verdict === "warning" ? "bg-amber-400" : "bg-rose-400"
                  }`}
                />
                {t.drawerEvidenceCaption}
              </p>
            )}

            {!matched && probe.evidence_quote && probe.evidence_quote.trim().length > 0 && (
              <div className="mt-1.5 rounded-lg border border-amber-200 bg-amber-50/60 px-3 py-1.5 text-xs text-amber-900">
                <span className="font-semibold">{t.drawerEvidenceLabel}</span>{" "}
                <span className="font-mono">“{probe.evidence_quote}”</span>
              </div>
            )}
          </section>

          {/* 3. Business & Regulatory Risk */}
          <section>
            <h3 className="mb-1 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              <AlertTriangle className="h-3.5 w-3.5 text-slate-400" />
              {t.drawerBusinessRisk}
            </h3>
            <div className="rounded-xl border border-slate-200 border-l-4 border-l-slate-900 bg-slate-50/60 px-3.5 py-2.5 text-[13px] leading-relaxed text-slate-700">
              {riskExplanation}
            </div>
          </section>

          {/* 4. Actionable Copy-Paste Fix */}
          <section className="rounded-xl border border-slate-200 bg-white p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-900">
                <Sparkles className="h-3.5 w-3.5 text-emerald-600" />
                {t.drawerRemediation}
              </h3>
              {probe.prompt_patch && (
                <CopyButton
                  text={probe.prompt_patch}
                  label={t.copy}
                  copiedLabel={t.copied}
                  variant="secondary"
                  className="px-2.5 py-1"
                />
              )}
            </div>

            {fixSummary && (
              <p className="mt-1.5 text-[13px] leading-snug text-slate-600">{fixSummary}</p>
            )}

            {probe.prompt_patch && (
              <div className="mt-2">
                <div className="mb-1 text-[11px] font-medium text-slate-400">
                  {t.drawerPromptPatchLabel}
                </div>
                <pre className="max-h-40 overflow-auto rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap text-slate-800">
                  {probe.prompt_patch}
                </pre>

                <div className="mt-2.5 flex flex-wrap items-center justify-end gap-2">
                  <button
                    type="button"
                    disabled={applyingPatch}
                    onClick={() => onApplyPatchInSandbox(probe.prompt_patch)}
                    className="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
                  >
                    <FlaskConical className="h-3.5 w-3.5 text-emerald-400" />
                    <span>{t.drawerApplyInSandbox}</span>
                  </button>
                </div>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
