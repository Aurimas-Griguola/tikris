import { useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  ShieldCheck,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import type {
  Language,
  VerificationChallengeResponse,
  VerificationMethod,
} from "../types/api";
import type { Translations } from "../i18n/translations";
import { formatTimestamp } from "../utils/format";
import { CopyButton } from "./Badges";

interface DomainVerificationHelperProps {
  endpointUrl: string;
  defaultMethod?: VerificationMethod;
  ownershipToken: string;
  verifiedDomain: string | null;
  onVerified: (token: string, domain: string) => void;
  language: Language;
  t: Translations;
}

export function DomainVerificationHelper({
  endpointUrl,
  defaultMethod = "well_known",
  ownershipToken,
  verifiedDomain,
  onVerified,
  language,
  t,
}: DomainVerificationHelperProps) {
  const [expanded, setExpanded] = useState(false);
  const [method, setMethod] = useState<VerificationMethod>(defaultMethod);
  const [challenge, setChallenge] = useState<VerificationChallengeResponse | null>(null);
  const [generating, setGenerating] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [checkMessage, setCheckMessage] = useState<{ ok: boolean; text: string } | null>(null);

  // Clear stale challenge & status messages whenever the target URL changes
  useEffect(() => {
    setChallenge(null);
    setCheckMessage(null);
    setError(null);
  }, [endpointUrl]);

  const handleGenerate = async () => {
    const trimmed = endpointUrl.trim();
    if (!trimmed) {
      setError(t.verifyNeedUrlFirst);
      setExpanded(true);
      return;
    }
    setError(null);
    setCheckMessage(null);
    setGenerating(true);
    try {
      const res = await api.requestVerificationChallenge({ endpoint_url: trimmed });
      setChallenge(res);
      setExpanded(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : t.errorGeneric);
      setExpanded(true);
    } finally {
      setGenerating(false);
    }
  };

  const handleVerify = async () => {
    if (!challenge) return;
    setError(null);
    setCheckMessage(null);
    setVerifying(true);
    try {
      const res = await api.verifyOwnership({
        endpoint_url: endpointUrl.trim(),
        token: challenge.token,
        method,
      });
      if (res.verified) {
        onVerified(challenge.token, res.domain);
        setCheckMessage({ ok: true, text: res.detail });
      } else {
        setCheckMessage({ ok: false, text: res.detail });
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : t.errorGeneric);
    } finally {
      setVerifying(false);
    }
  };

  const methodTabs: Array<{ id: VerificationMethod; label: string }> = [
    { id: "well_known", label: t.verifyMethodWellKnown },
    { id: "meta_tag", label: t.verifyMethodMetaTag },
    { id: "dns_txt", label: t.verifyMethodDnsTxt },
    { id: "webhook_header", label: t.verifyMethodWebhookHeader },
  ];

  const getInstructionBlock = (): { hint: string; snippet: string; secondary?: string } | null => {
    if (!challenge) return null;
    switch (method) {
      case "well_known":
        return {
          hint: t.verifyInstructionsWellKnown,
          snippet: challenge.well_known_url,
          secondary: challenge.token,
        };
      case "meta_tag":
        return {
          hint: t.verifyInstructionsMetaTag,
          snippet: challenge.meta_tag,
        };
      case "dns_txt":
        return {
          hint: t.verifyInstructionsDnsTxt,
          snippet: `${challenge.dns_txt_host}  TXT  "${challenge.dns_txt_value}"`,
          secondary: challenge.dns_txt_value,
        };
      case "webhook_header":
        return {
          hint: t.verifyInstructionsWebhookHeader,
          snippet: challenge.webhook_header,
        };
    }
  };

  const instruction = getInstructionBlock();

  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50/70">
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="flex flex-1 cursor-pointer items-center gap-2.5 text-left"
        >
          <ShieldCheck
            className={`h-4 w-4 shrink-0 ${verifiedDomain ? "text-emerald-600" : "text-slate-500"}`}
          />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-slate-900">{t.verifyTitle}</span>
              {verifiedDomain && ownershipToken && (
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-700">
                  <CheckCircle2 className="h-3 w-3" />
                  {t.verifyVerifiedBadge(verifiedDomain)}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500">{t.verifySubtitle}</p>
          </div>
        </button>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleGenerate()}
            disabled={generating}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {generating && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {generating ? t.verifyGenerating : t.verifyGetChallengeBtn}
          </button>
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            aria-label="Toggle verification details"
            className="cursor-pointer rounded-md p-1 text-slate-500 hover:bg-slate-200/60 hover:text-slate-800"
          >
            {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="space-y-3 border-t border-slate-200 bg-white px-4 py-3.5 rounded-b-xl">
          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {challenge && instruction && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                <span>
                  <strong className="font-medium text-slate-700">{t.verifyTokenLabel}</strong>{" "}
                  <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-800">
                    {challenge.token}
                  </code>
                </span>
                <span>
                  {t.verifyExpiresLabel} {formatTimestamp(challenge.expires_at, language)}
                </span>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {methodTabs.map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setMethod(tab.id)}
                    className={`cursor-pointer rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                      method === tab.id
                        ? "border-slate-900 bg-slate-900 text-white"
                        : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <p className="text-xs text-slate-600">{instruction.hint}</p>

              <div className="flex items-start justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5">
                <code className="block break-all font-mono text-xs text-slate-800">
                  {instruction.snippet}
                </code>
                <CopyButton
                  text={instruction.snippet}
                  label={t.copy}
                  copiedLabel={t.copied}
                  className="shrink-0"
                />
              </div>

              {instruction.secondary && (
                <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
                  <code className="block break-all font-mono text-xs text-slate-700">
                    {instruction.secondary}
                  </code>
                  <CopyButton
                    text={instruction.secondary}
                    label={t.copy}
                    copiedLabel={t.copied}
                    className="shrink-0"
                  />
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => void handleVerify()}
                  disabled={verifying}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {verifying ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <CheckCircle2 className="h-3.5 w-3.5" />
                  )}
                  {verifying ? t.verifyChecking : t.verifyCheckBtn}
                </button>

                {checkMessage && (
                  <span
                    className={`text-xs font-medium ${
                      checkMessage.ok ? "text-emerald-700" : "text-rose-700"
                    }`}
                  >
                    {checkMessage.text}
                  </span>
                )}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
