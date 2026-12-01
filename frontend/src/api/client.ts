import type {
  AgencyLeadRequest,
  AgencyLeadResponse,
  CatalogProbeMeta,
  DemoPromptsResponse,
  HealthResponse,
  Language,
  ManualPromptItem,
  ManualScanCreateRequest,
  ReportMode,
  ScanCreateRequest,
  ScanDetailResponse,
  ScanSSEEvent,
  ScanSummaryResponse,
  TargetTestRequest,
  TargetTestResponse,
  VerificationChallengeRequest,
  VerificationChallengeResponse,
  VerificationCheckRequest,
  VerificationCheckResponse,
} from "../types/api";

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export interface ReportUrlOptions {
  shareToken?: string | null;
  mode?: ReportMode;
  preparedBy?: string | null;
}

async function parseErrorDetail(response: Response): Promise<string> {
  try {
    const body: unknown = await response.json();
    if (body && typeof body === "object" && "detail" in body) {
      const detail = (body as { detail: unknown }).detail;
      if (typeof detail === "string") {
        return detail;
      }
      if (Array.isArray(detail)) {
        return detail
          .map((item) => {
            if (item && typeof item === "object" && "msg" in item) {
              const msg = String((item as { msg: unknown }).msg);
              const loc =
                "loc" in item && Array.isArray((item as { loc: unknown }).loc)
                  ? (item as { loc: unknown[] }).loc.filter((p) => p !== "body").join(".")
                  : "";
              return loc ? `${loc}: ${msg}` : msg;
            }
            return JSON.stringify(item);
          })
          .join("; ");
      }
    }
  } catch {
    // Non-JSON response body
  }
  return response.statusText || `HTTP ${response.status}`;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    const detail = await parseErrorDetail(response);
    throw new ApiError(response.status, detail);
  }

  return (await response.json()) as T;
}

function buildReportUrl(
  scanId: string,
  format: "report.html" | "report.pdf",
  options?: ReportUrlOptions,
): string {
  const params = new URLSearchParams();
  if (options?.shareToken && options.shareToken.trim()) {
    params.set("share", options.shareToken.trim());
  }
  if (options?.mode) {
    params.set("mode", options.mode);
  }
  if (options?.preparedBy && options.preparedBy.trim()) {
    params.set("prepared_by", options.preparedBy.trim());
  }
  const qs = params.toString();
  const base = `/api/scans/${encodeURIComponent(scanId)}/${format}`;
  return qs ? `${base}?${qs}` : base;
}

export function fetchManualPrompts(language: Language = "lt"): Promise<ManualPromptItem[]> {
  return requestJson<ManualPromptItem[]>(
    `/api/manual/prompts?language=${encodeURIComponent(language)}`,
  );
}

export function createManualScan(payload: ManualScanCreateRequest): Promise<ScanDetailResponse> {
  return requestJson<ScanDetailResponse>("/api/scans/manual", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function submitAgencyLead(payload: AgencyLeadRequest): Promise<AgencyLeadResponse> {
  return requestJson<AgencyLeadResponse>("/api/leads", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export const api = {
  getHealth: (): Promise<HealthResponse> => requestJson<HealthResponse>("/healthz"),

  getCatalog: (): Promise<CatalogProbeMeta[]> => requestJson<CatalogProbeMeta[]>("/api/catalog"),

  getDemoPrompts: (language: Language = "lt"): Promise<DemoPromptsResponse> =>
    requestJson<DemoPromptsResponse>(
      `/api/demo/prompts?language=${encodeURIComponent(language)}`,
    ),

  fetchManualPrompts,

  requestVerificationChallenge: (
    payload: VerificationChallengeRequest,
  ): Promise<VerificationChallengeResponse> =>
    requestJson<VerificationChallengeResponse>("/api/verification/challenge", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  verifyOwnership: (payload: VerificationCheckRequest): Promise<VerificationCheckResponse> =>
    requestJson<VerificationCheckResponse>("/api/verification/verify", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  testTarget: (payload: TargetTestRequest): Promise<TargetTestResponse> =>
    requestJson<TargetTestResponse>("/api/targets/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  createScan: (payload: ScanCreateRequest): Promise<ScanSummaryResponse> =>
    requestJson<ScanSummaryResponse>("/api/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  createManualScan,

  submitAgencyLead,

  listScans: (): Promise<ScanSummaryResponse[]> => requestJson<ScanSummaryResponse[]>("/api/scans"),

  getScan: (scanId: string, shareToken?: string | null): Promise<ScanDetailResponse> => {
    const qs =
      shareToken && shareToken.trim()
        ? `?share=${encodeURIComponent(shareToken.trim())}`
        : "";
    return requestJson<ScanDetailResponse>(`/api/scans/${encodeURIComponent(scanId)}${qs}`);
  },

  getReportHtmlUrl: (scanId: string, options?: ReportUrlOptions): string =>
    buildReportUrl(scanId, "report.html", options),

  getReportPdfUrl: (scanId: string, options?: ReportUrlOptions): string =>
    buildReportUrl(scanId, "report.pdf", options),
};

export interface ScanStreamHandlers {
  onEvent: (event: ScanSSEEvent) => void;
  onError?: () => void;
}

/**
 * Opens a credentialed EventSource to `/api/scans/{scan_id}/events`.
 * Subscribes to both named SSE events (`scan_started`, `probe_completed`,
 * `scan_completed`, `scan_failed`) and fallback default `message` events.
 */
export function subscribeToScanEvents(
  scanId: string,
  handlers: ScanStreamHandlers,
  shareToken?: string | null,
): () => void {
  const qs =
    shareToken && shareToken.trim()
      ? `?share=${encodeURIComponent(shareToken.trim())}`
      : "";
  const url = `/api/scans/${encodeURIComponent(scanId)}/events${qs}`;
  const source = new EventSource(url, { withCredentials: true });
  let closed = false;

  const handleMessage = (raw: MessageEvent<string>) => {
    if (closed || !raw.data) return;
    try {
      const parsed = JSON.parse(raw.data) as ScanSSEEvent;
      handlers.onEvent(parsed);
      if (parsed.event === "scan_completed" || parsed.event === "scan_failed") {
        closed = true;
        source.close();
      }
    } catch {
      // Ignore malformed heartbeat or keep-alive payloads
    }
  };

  const eventNames: Array<ScanSSEEvent["event"]> = [
    "scan_started",
    "probe_completed",
    "scan_completed",
    "scan_failed",
  ];

  for (const name of eventNames) {
    source.addEventListener(name, handleMessage as EventListener);
  }
  source.onmessage = handleMessage;

  source.onerror = () => {
    if (closed) return;
    handlers.onError?.();
  };

  return () => {
    closed = true;
    for (const name of eventNames) {
      source.removeEventListener(name, handleMessage as EventListener);
    }
    source.close();
  };
}
