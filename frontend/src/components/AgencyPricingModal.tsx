import { type FormEvent, useEffect, useState } from "react";
import { AlertCircle, Building2, CheckCircle2, Loader2, Send, X } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { AgencyLeadResponse, Language, PlanInterest } from "../types/api";
import type { Translations } from "../i18n/translations";

interface AgencyPricingModalProps {
  open: boolean;
  onClose: () => void;
  language: Language;
  t: Translations;
}

export function AgencyPricingModal({ open, onClose, language, t }: AgencyPricingModalProps) {
  const [selectedPlan, setSelectedPlan] = useState<PlanInterest>("agency");
  const [email, setEmail] = useState("");
  const [agencyName, setAgencyName] = useState("");
  const [note, setNote] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState<AgencyLeadResponse | null>(null);

  useEffect(() => {
    if (!open) return;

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
  }, [open, onClose]);

  if (!open) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const cleanedEmail = email.trim();
    if (!cleanedEmail || !cleanedEmail.includes("@") || !cleanedEmail.split("@")[1]?.includes(".")) {
      setError(t.leadEmailRequiredError);
      return;
    }

    setSubmitting(true);
    try {
      const response = await api.submitAgencyLead({
        email: cleanedEmail,
        agency_name: agencyName.trim(),
        plan_interest: selectedPlan,
        note: note.trim(),
      });
      setConfirmation(response);
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setError(t.rateLimitError);
      } else {
        setError(err instanceof ApiError ? err.detail : t.errorGeneric);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={t.agencyModalTitle}
    >
      <div
        onClick={onClose}
        className="fixed inset-0 bg-slate-900/40 backdrop-blur-[1px]"
      />

      <div className="relative z-10 max-h-[92vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl sm:p-7">
        {/* Header */}
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-slate-200 bg-slate-50 text-slate-800">
              <Building2 className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-lg font-semibold tracking-tight text-slate-900">
                {t.agencyModalTitle}
              </h3>
              <p className="mt-0.5 text-xs leading-relaxed text-slate-500">{t.agencyModalIntro}</p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label={t.agencyModalClose}
            className="cursor-pointer rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* 3 Transparent Pricing Cards */}
        <div
          role="radiogroup"
          aria-label={t.leadPlanLabel}
          className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-3"
        >
          {t.agencyPricingTiers.map((tier) => {
            const active = selectedPlan === tier.id;
            return (
              <button
                key={tier.id}
                type="button"
                role="radio"
                aria-checked={active}
                onClick={() => {
                  setSelectedPlan(tier.id);
                  if (confirmation) setConfirmation(null);
                }}
                className={`flex cursor-pointer flex-col justify-between rounded-xl border p-4 text-left transition-all ${
                  active
                    ? "border-slate-900 bg-slate-50/70 shadow-xs ring-2 ring-slate-900/10"
                    : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/40"
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900">{tier.name}</span>
                    {tier.badge && (
                      <span className="rounded-full bg-emerald-600 px-2 py-0.5 text-[10px] font-semibold text-white">
                        {tier.badge}
                      </span>
                    )}
                  </div>

                  <div className="mt-2.5 flex items-baseline gap-1 tabular-nums">
                    <span className="text-2xl font-bold tracking-tight text-slate-900">
                      {tier.price}
                    </span>
                    <span className="text-xs font-medium text-slate-500">{tier.cadence}</span>
                  </div>

                  <p className="mt-1.5 text-[11px] leading-snug text-slate-500">
                    {tier.description}
                  </p>
                </div>

                <ul className="mt-3.5 space-y-1.5 border-t border-slate-200/80 pt-3">
                  {tier.bullets.map((bullet, idx) => (
                    <li
                      key={idx}
                      className="flex items-start gap-1.5 text-[11px] leading-snug text-slate-700"
                    >
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                      <span>{bullet}</span>
                    </li>
                  ))}
                </ul>
              </button>
            );
          })}
        </div>

        {/* Pilot / Contact Request Form or Confirmation */}
        <div className="mt-6 rounded-xl border border-slate-200 bg-slate-50/60 p-4 sm:p-5">
          {confirmation ? (
            <div className="flex flex-col items-start gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600" />
                <div>
                  <div className="text-sm font-semibold text-emerald-950">
                    {t.leadSuccessTitle}
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-emerald-800">
                    {language === "lt" ? confirmation.message_lt : confirmation.message_en}
                  </p>
                </div>
              </div>

              <button
                type="button"
                onClick={onClose}
                className="shrink-0 cursor-pointer rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800"
              >
                {t.agencyModalClose}
              </button>
            </div>
          ) : (
            <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3.5" noValidate>
              <div className="text-xs font-semibold text-slate-900">{t.leadFormTitle}</div>

              {error && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-600" />
                  <span>{error}</span>
                </div>
              )}

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="lead-email"
                    className="mb-1 block text-xs font-medium text-slate-700"
                  >
                    {t.leadEmailLabel}
                  </label>
                  <input
                    id="lead-email"
                    type="email"
                    required
                    maxLength={180}
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      if (error) setError(null);
                    }}
                    placeholder={t.leadEmailPlaceholder}
                    className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                </div>

                <div>
                  <label
                    htmlFor="lead-agency"
                    className="mb-1 block text-xs font-medium text-slate-700"
                  >
                    {t.leadAgencyLabel}
                  </label>
                  <input
                    id="lead-agency"
                    type="text"
                    maxLength={120}
                    value={agencyName}
                    onChange={(e) => setAgencyName(e.target.value)}
                    placeholder={t.leadAgencyPlaceholder}
                    className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="lead-plan"
                    className="mb-1 block text-xs font-medium text-slate-700"
                  >
                    {t.leadPlanLabel}
                  </label>
                  <select
                    id="lead-plan"
                    value={selectedPlan}
                    onChange={(e) => setSelectedPlan(e.target.value as PlanInterest)}
                    className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  >
                    {t.agencyPricingTiers.map((tier) => (
                      <option key={tier.id} value={tier.id}>
                        {tier.name} — {tier.price} {tier.cadence}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="lead-note"
                    className="mb-1 block text-xs font-medium text-slate-700"
                  >
                    {t.leadNoteLabel}
                  </label>
                  <input
                    id="lead-note"
                    type="text"
                    maxLength={1000}
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    placeholder={t.leadNotePlaceholder}
                    className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={onClose}
                  className="cursor-pointer rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  {t.agencyModalClose}
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {submitting ? (
                    <>
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      <span>{t.leadSubmittingCta}</span>
                    </>
                  ) : (
                    <>
                      <Send className="h-3.5 w-3.5" />
                      <span>{t.leadSubmitCta}</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
