import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "./api/client";
import { TRANSLATIONS } from "./i18n/translations";
import type {
  ComparisonContext,
  HealthResponse,
  Language,
  ManualScanCreateRequest,
  ScanCreateRequest,
  ScanDetailResponse,
  ScanSummaryResponse,
} from "./types/api";
import { AuditLauncher, type SandboxDraft } from "./components/AuditLauncher";
import { LandingPage } from "./components/LandingPage";
import { RecentAuditsDrawer } from "./components/RecentAuditsDrawer";
import { ScanDashboard } from "./components/ScanDashboard";
import { TopBar } from "./components/TopBar";
import { mergePromptPatch } from "./utils/format";

type ActiveRoute = "landing" | "app" | "scan";

function parseRouteFromPath(pathname: string): ActiveRoute {
  if (parseScanIdFromPath(pathname)) return "scan";
  if (/^\/app\/?$/.test(pathname)) return "app";
  return "landing";
}

const LANG_STORAGE_KEY = "tikris.language";
const SANDBOX_HISTORY_KEY = "tikris.sandbox_prompts";
const SHARE_TOKENS_KEY = "tikris.share_tokens";

function parseScanIdFromPath(pathname: string): string | null {
  const match = /^\/scans\/([^/]+)\/?$/.exec(pathname);
  return match && match[1] ? decodeURIComponent(match[1]) : null;
}

function parseShareTokenFromSearch(search: string): string | null {
  const params = new URLSearchParams(search);
  const token = params.get("share");
  return token && token.trim() ? token.trim() : null;
}

function readStoredLanguage(): Language {
  try {
    const val = window.localStorage.getItem(LANG_STORAGE_KEY);
    if (val === "lt" || val === "en") return val;
  } catch {
    // Ignore storage errors
  }
  return "lt";
}

function readSandboxHistory(): Record<string, SandboxDraft> {
  try {
    const raw = window.sessionStorage.getItem(SANDBOX_HISTORY_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object") {
      return parsed as Record<string, SandboxDraft>;
    }
  } catch {
    // Ignore storage errors
  }
  return {};
}

function saveSandboxHistory(map: Record<string, SandboxDraft>): void {
  try {
    window.sessionStorage.setItem(SANDBOX_HISTORY_KEY, JSON.stringify(map));
  } catch {
    // Ignore quota errors
  }
}

function readShareTokens(): Record<string, string> {
  try {
    const raw = window.sessionStorage.getItem(SHARE_TOKENS_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object") {
      return parsed as Record<string, string>;
    }
  } catch {
    // Ignore storage errors
  }
  return {};
}

function saveShareTokens(map: Record<string, string>): void {
  try {
    window.sessionStorage.setItem(SHARE_TOKENS_KEY, JSON.stringify(map));
  } catch {
    // Ignore quota errors
  }
}

export function App() {
  const [language, setLanguage] = useState<Language>(readStoredLanguage);
  const [route, setRoute] = useState<ActiveRoute>(() =>
    parseRouteFromPath(window.location.pathname),
  );
  const [activeScanId, setActiveScanId] = useState<string | null>(() =>
    parseScanIdFromPath(window.location.pathname),
  );
  const [activeShareToken, setActiveShareToken] = useState<string | null>(() =>
    parseShareTokenFromSearch(window.location.search),
  );
  const [initialScanSummary, setInitialScanSummary] = useState<ScanSummaryResponse | null>(null);
  const [initialScanDetail, setInitialScanDetail] = useState<ScanDetailResponse | null>(null);
  const [comparison, setComparison] = useState<ComparisonContext | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [recentOpen, setRecentOpen] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);

  const [sandboxDraft, setSandboxDraft] = useState<SandboxDraft>({
    name: "",
    systemPrompt: "",
    faqContext: "",
  });

  const [sandboxHistory, setSandboxHistory] = useState<Record<string, SandboxDraft>>(
    readSandboxHistory,
  );
  const [shareTokens, setShareTokens] = useState<Record<string, string>>(readShareTokens);

  const t = TRANSLATIONS[language];

  const rememberShareToken = useCallback((scanId: string, token: string) => {
    const clean = token.trim();
    if (!clean) return;
    setShareTokens((prev) => {
      if (prev[scanId] === clean) return prev;
      const updated = { ...prev, [scanId]: clean };
      saveShareTokens(updated);
      return updated;
    });
  }, []);

  // Sync language preference & document metadata (consistent DI in LT)
  useEffect(() => {
    document.documentElement.lang = language;
    document.title =
      language === "lt"
        ? "Tikris — DI pokalbių botų saugumo ir ES DI akto 50 str. auditas"
        : "Tikris — AI Chatbot Security & EU AI Act Art. 50 Audit";
    try {
      window.localStorage.setItem(LANG_STORAGE_KEY, language);
    } catch {
      // Ignore storage errors
    }
  }, [language]);

  // Fetch backend health metadata silently
  useEffect(() => {
    let mounted = true;
    api
      .getHealth()
      .then((res) => {
        if (mounted) setHealth(res);
      })
      .catch(() => {
        // Non-critical in UI
      });
    return () => {
      mounted = false;
    };
  }, []);

  // Browser back/forward navigation support (preserves ?share= cleanly)
  useEffect(() => {
    const onPopState = () => {
      const nextRoute = parseRouteFromPath(window.location.pathname);
      const nextScanId = parseScanIdFromPath(window.location.pathname);
      const nextShare = parseShareTokenFromSearch(window.location.search);
      setRoute(nextRoute);
      setActiveScanId(nextScanId);
      setActiveShareToken(nextShare);
      setInitialScanSummary(null);
      setInitialScanDetail(null);
      setComparison(null);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigateToScan = useCallback(
    (
      scanId: string,
      options?: {
        summary?: ScanSummaryResponse | null;
        detail?: ScanDetailResponse | null;
        shareToken?: string | null;
        comparison?: ComparisonContext | null;
      },
    ) => {
      const resolvedShareToken =
        options?.shareToken ??
        options?.detail?.share_token ??
        options?.summary?.share_token ??
        shareTokens[scanId] ??
        null;

      if (resolvedShareToken) {
        rememberShareToken(scanId, resolvedShareToken);
      }

      const nextPath = `/scans/${encodeURIComponent(scanId)}`;
      const nextUrl = resolvedShareToken
        ? `${nextPath}?share=${encodeURIComponent(resolvedShareToken)}`
        : nextPath;

      const currentUrl = `${window.location.pathname}${window.location.search}`;
      if (currentUrl !== nextUrl) {
        window.history.pushState({ scanId, shareToken: resolvedShareToken }, "", nextUrl);
      }

      setInitialScanSummary(options?.summary ?? null);
      setInitialScanDetail(options?.detail ?? null);
      setComparison(options?.comparison ?? null);
      setActiveShareToken(resolvedShareToken);
      setActiveScanId(scanId);
      setRoute("scan");
      window.scrollTo({ top: 0, behavior: "smooth" });
    },
    [rememberShareToken, shareTokens],
  );

  const navigateLanding = useCallback(() => {
    if (window.location.pathname !== "/" || window.location.search !== "") {
      window.history.pushState({}, "", "/");
    }
    setRoute("landing");
    setActiveScanId(null);
    setActiveShareToken(null);
    setInitialScanSummary(null);
    setInitialScanDetail(null);
    setComparison(null);
    setLaunchError(null);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const navigateApp = useCallback(() => {
    if (window.location.pathname !== "/app" || window.location.search !== "") {
      window.history.pushState({}, "", "/app");
    }
    setRoute("app");
    setActiveScanId(null);
    setActiveShareToken(null);
    setInitialScanSummary(null);
    setInitialScanDetail(null);
    setComparison(null);
    setLaunchError(null);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const handleShareTokenResolved = useCallback(
    (scanId: string, token: string) => {
      rememberShareToken(scanId, token);
      // Silently enrich the address bar with ?share= if missing, without mutating props mid-stream
      if (
        window.location.pathname === `/scans/${encodeURIComponent(scanId)}` &&
        !parseShareTokenFromSearch(window.location.search)
      ) {
        const enrichedUrl = `/scans/${encodeURIComponent(scanId)}?share=${encodeURIComponent(token)}`;
        window.history.replaceState({ scanId, shareToken: token }, "", enrichedUrl);
      }
    },
    [rememberShareToken],
  );

  const formatApiError = useCallback(
    (err: unknown): string => {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          return `${t.verificationRequiredError} (${err.detail})`;
        }
        if (err.status === 429) {
          return `${t.rateLimitError} (${err.detail})`;
        }
        return err.detail;
      }
      return t.errorGeneric;
    },
    [t.errorGeneric, t.rateLimitError, t.verificationRequiredError],
  );

  const handleStartScan = useCallback(
    async (
      request: ScanCreateRequest,
      sandboxContext?: SandboxDraft,
      nextComparison: ComparisonContext | null = null,
    ) => {
      setSubmitting(true);
      setLaunchError(null);
      try {
        const created = await api.createScan(request);
        if (sandboxContext) {
          setSandboxHistory((prev) => {
            const updated = { ...prev, [created.id]: sandboxContext };
            saveSandboxHistory(updated);
            return updated;
          });
        }
        navigateToScan(created.id, {
          summary: created,
          shareToken: created.share_token ?? null,
          comparison: nextComparison,
        });
      } catch (err) {
        setLaunchError(formatApiError(err));
      } finally {
        setSubmitting(false);
      }
    },
    [formatApiError, navigateToScan],
  );

  const handleStartManualScan = useCallback(
    async (request: ManualScanCreateRequest) => {
      setSubmitting(true);
      setLaunchError(null);
      try {
        const detail = await api.createManualScan(request);
        navigateToScan(detail.id, {
          detail,
          shareToken: detail.share_token ?? null,
          comparison: null,
        });
      } catch (err) {
        setLaunchError(formatApiError(err));
      } finally {
        setSubmitting(false);
      }
    },
    [formatApiError, navigateToScan],
  );

  const handleCompareWithHardened = useCallback(
    async (currentScan: ScanDetailResponse) => {
      const hardenedName =
        language === "lt"
          ? "BalticTech.lt — Apsaugotas pavyzdinis DI botas"
          : "BalticTech.lt — Hardened Sample AI Bot";

      await handleStartScan(
        {
          target: {
            target_type: "demo_hardened",
            name: hardenedName,
          },
          language,
          categories: null,
          quick_mode: currentScan.quick_mode,
        },
        undefined,
        {
          previousScanId: currentScan.id,
          previousScore: currentScan.overall_score,
          previousTargetName: currentScan.target_name,
          kind: "demo_hardened",
        },
      );
    },
    [handleStartScan, language],
  );

  const handleRetestWithPatch = useCallback(
    async (currentScan: ScanDetailResponse, patch: string) => {
      setSubmitting(true);
      setLaunchError(null);
      try {
        // Resolve the base prompt to patch:
        // 1. Prompt used for this exact scan (if prompt_sandbox)
        // 2. Current Sandbox draft prompt (if non-empty)
        // 3. Fallback: fetch the vulnerable demo prompt from /api/demo/prompts
        let baseDraft = sandboxHistory[currentScan.id];
        if (!baseDraft || !baseDraft.systemPrompt.trim()) {
          if (sandboxDraft.systemPrompt.trim()) {
            baseDraft = sandboxDraft;
          } else {
            const demoPrompts = await api.getDemoPrompts(language);
            baseDraft = {
              name: currentScan.target_name,
              systemPrompt: demoPrompts.vulnerable_system_prompt,
              faqContext: demoPrompts.sample_faq,
            };
          }
        }

        const mergedPrompt = mergePromptPatch(baseDraft.systemPrompt, patch);
        const suffix = language === "lt" ? "(Su pataisymu)" : "(Patched)";
        const cleanBaseName = (baseDraft.name || currentScan.target_name)
          .replace(/\s*\((Su pataisymu|Patched)\)\s*$/i, "")
          .trim();
        const patchedName = `${cleanBaseName || t.sandboxDefaultName} ${suffix}`.slice(0, 120);

        const nextDraft: SandboxDraft = {
          name: patchedName,
          systemPrompt: mergedPrompt,
          faqContext: baseDraft.faqContext,
        };
        setSandboxDraft(nextDraft);

        const created = await api.createScan({
          target: {
            target_type: "prompt_sandbox",
            name: patchedName,
            system_prompt: mergedPrompt,
            faq_context: baseDraft.faqContext.trim() || null,
          },
          language,
          categories: null,
          quick_mode: currentScan.quick_mode,
        });

        setSandboxHistory((prev) => {
          const updated = { ...prev, [created.id]: nextDraft };
          saveSandboxHistory(updated);
          return updated;
        });

        navigateToScan(created.id, {
          summary: created,
          shareToken: created.share_token ?? null,
          comparison: {
            previousScanId: currentScan.id,
            previousScore: currentScan.overall_score,
            previousTargetName: currentScan.target_name,
            kind: "patched_sandbox",
          },
        });
      } catch (err) {
        setLaunchError(formatApiError(err));
      } finally {
        setSubmitting(false);
      }
    },
    [
      formatApiError,
      language,
      navigateToScan,
      sandboxDraft,
      sandboxHistory,
      t.sandboxDefaultName,
    ],
  );

  const handleRunLandingDemo = useCallback(async () => {
    const demoName =
      language === "lt"
        ? "BalticTech.lt — Pavyzdinis e-parduotuvės DI botas"
        : "BalticTech.lt — Sample E-Shop AI Bot";
    await handleStartScan(
      {
        target: {
          target_type: "demo_vulnerable",
          name: demoName,
        },
        language,
        categories: null,
        quick_mode: false,
      },
      undefined,
      null,
    );
  }, [handleStartScan, language]);

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A]">
      <TopBar
        language={language}
        onLanguageChange={setLanguage}
        onNavigateLanding={navigateLanding}
        onNavigateApp={navigateApp}
        onOpenRecentAudits={() => setRecentOpen(true)}
        currentView={activeScanId ? "scan" : route}
        health={health}
        t={t}
      />

      <main>
        {activeScanId ? (
          <ScanDashboard
            scanId={activeScanId}
            shareToken={activeShareToken}
            initialSummary={initialScanSummary}
            initialDetail={initialScanDetail}
            comparison={comparison}
            language={language}
            t={t}
            onNavigateHome={navigateApp}
            onCompareWithHardened={handleCompareWithHardened}
            onRetestWithPatch={handleRetestWithPatch}
            onShareTokenResolved={handleShareTokenResolved}
            actionLoading={submitting}
            actionError={launchError}
            onClearActionError={() => setLaunchError(null)}
          />
        ) : route === "landing" ? (
          <LandingPage
            language={language}
            onOpenApp={navigateApp}
            onRunQuickDemo={() => {
              void handleRunLandingDemo();
            }}
            submitting={submitting}
          />
        ) : (
          <AuditLauncher
            language={language}
            t={t}
            sandboxDraft={sandboxDraft}
            onSandboxDraftChange={setSandboxDraft}
            onStartScan={(req, ctx) => handleStartScan(req, ctx, null)}
            onStartManualScan={handleStartManualScan}
            submitting={submitting}
            launchError={launchError}
            onClearLaunchError={() => setLaunchError(null)}
          />
        )}
      </main>

      <RecentAuditsDrawer
        open={recentOpen}
        onClose={() => setRecentOpen(false)}
        onSelectScan={(id, share) =>
          navigateToScan(id, { shareToken: share ?? null, comparison: null })
        }
        currentScanId={activeScanId}
        language={language}
        t={t}
      />
    </div>
  );
}

export default App;
