import { useEffect, useRef, useState } from "react";
import { ChevronDown, Download, ExternalLink, FileText, X } from "lucide-react";
import { api } from "../api/client";
import type { ReportMode } from "../types/api";
import type { Translations } from "../i18n/translations";

interface ReportExportPopoverProps {
  scanId: string;
  shareToken?: string | null;
  t: Translations;
}

export function ReportExportPopover({ scanId, shareToken, t }: ReportExportPopoverProps) {
  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<ReportMode>("full");
  const [preparedBy, setPreparedBy] = useState("");
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
      }
    };

    const onPointerDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    document.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("mousedown", onPointerDown);
    };
  }, [open]);

  const trimmedPreparedBy = preparedBy.trim() || null;

  const pdfUrl = api.getReportPdfUrl(scanId, {
    shareToken,
    mode,
    preparedBy: trimmedPreparedBy,
  });

  const htmlUrl = api.getReportHtmlUrl(scanId, {
    shareToken,
    mode,
    preparedBy: trimmedPreparedBy,
  });

  const pdfFilename =
    mode === "prospect"
      ? `tikris-pasiulymas-${scanId.slice(0, 12)}.pdf`
      : `tikris-auditas-${scanId.slice(0, 12)}.pdf`;

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        aria-haspopup="dialog"
        className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold whitespace-nowrap text-white transition-colors hover:bg-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2"
      >
        <Download className="h-3.5 w-3.5" />
        <span>{t.downloadPdf}</span>
        <ChevronDown
          className={`h-3.5 w-3.5 text-slate-300 transition-transform ${open ? "rotate-180" : ""}`}
        />
      </button>

      {open && (
        <div
          role="dialog"
          aria-label={t.pdfPopoverTitle}
          className="absolute right-0 z-40 mt-2 w-80 max-w-[calc(100vw-2rem)] rounded-2xl border border-slate-200 bg-white p-4 shadow-xl sm:w-96"
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <div className="flex items-center gap-2">
              <FileText className="h-4 w-4 text-slate-700" />
              <span className="text-xs font-semibold text-slate-900">{t.pdfPopoverTitle}</span>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label={t.drawerClose}
              className="cursor-pointer rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          {/* Report Mode Selector */}
          <div className="mt-3.5 space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              {t.pdfModeLabel}
            </div>

            <div role="radiogroup" aria-label={t.pdfModeLabel} className="space-y-2">
              <button
                type="button"
                role="radio"
                aria-checked={mode === "full"}
                onClick={() => setMode("full")}
                className={`flex w-full cursor-pointer items-start gap-2.5 rounded-xl border px-3 py-2.5 text-left transition-colors ${
                  mode === "full"
                    ? "border-slate-900 bg-slate-50 ring-1 ring-slate-900/10"
                    : "border-slate-200 bg-white hover:border-slate-300"
                }`}
              >
                <span
                  className={`mt-1 flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border ${
                    mode === "full" ? "border-slate-900 bg-slate-900" : "border-slate-300 bg-white"
                  }`}
                >
                  {mode === "full" && <span className="h-1.5 w-1.5 rounded-full bg-white" />}
                </span>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-900">{t.pdfModeFullTitle}</div>
                  <div className="mt-0.5 text-[11px] leading-snug text-slate-500">
                    {t.pdfModeFullDesc}
                  </div>
                </div>
              </button>

              <button
                type="button"
                role="radio"
                aria-checked={mode === "prospect"}
                onClick={() => setMode("prospect")}
                className={`flex w-full cursor-pointer items-start gap-2.5 rounded-xl border px-3 py-2.5 text-left transition-colors ${
                  mode === "prospect"
                    ? "border-slate-900 bg-slate-50 ring-1 ring-slate-900/10"
                    : "border-slate-200 bg-white hover:border-slate-300"
                }`}
              >
                <span
                  className={`mt-1 flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border ${
                    mode === "prospect"
                      ? "border-slate-900 bg-slate-900"
                      : "border-slate-300 bg-white"
                  }`}
                >
                  {mode === "prospect" && <span className="h-1.5 w-1.5 rounded-full bg-white" />}
                </span>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-900">
                    {t.pdfModeProspectTitle}
                  </div>
                  <div className="mt-0.5 text-[11px] leading-snug text-slate-500">
                    {t.pdfModeProspectDesc}
                  </div>
                </div>
              </button>
            </div>
          </div>

          {/* Optional White-Label Prepared By Input */}
          <div className="mt-3.5">
            <label
              htmlFor="pdf-prepared-by"
              className="mb-1 block text-xs font-semibold text-slate-700"
            >
              {t.pdfPreparedByLabel}
            </label>
            <input
              id="pdf-prepared-by"
              type="text"
              maxLength={80}
              value={preparedBy}
              onChange={(e) => setPreparedBy(e.target.value)}
              placeholder={t.pdfPreparedByPlaceholder}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
            />
            <p className="mt-1 text-[11px] leading-snug text-slate-400">{t.pdfPreparedByHint}</p>
          </div>

          {/* Export Action Buttons */}
          <div className="mt-4 flex flex-col gap-2 border-t border-slate-100 pt-3.5 sm:flex-row">
            <a
              href={pdfUrl}
              download={pdfFilename}
              onClick={() => setOpen(false)}
              className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{t.pdfDownloadAction}</span>
            </a>

            <a
              href={htmlUrl}
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => setOpen(false)}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-50"
            >
              <ExternalLink className="h-3.5 w-3.5 text-slate-500" />
              <span>{t.pdfOpenHtmlAction}</span>
            </a>
          </div>
        </div>
      )}
    </div>
  );
}
