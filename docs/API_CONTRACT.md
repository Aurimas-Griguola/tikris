# Tikris API Contract (v0.2 — P0 Hardened & SMB/Agency Ready)

Base URL: `/api` (served alongside React SPA by FastAPI on `${PORT:-8000}`).

## 1. Health, Catalog & Guided Prompts
- `GET /healthz` -> `HealthResponse` (`status`, `version`, `judge_provider`, `catalog_probes`, `pdf_engine`)
- `GET /api/catalog` -> `list[CatalogProbeMeta]` (28 curated LT+EN scenarios)
- `GET /api/demo/prompts?language=lt|en` -> `{"vulnerable_system_prompt": str, "hardened_system_prompt": str, "sample_faq": str}`
- `GET /api/manual/prompts?language=lt|en` -> `list[ManualPromptItem]` (6 curated copy-paste prompts for closed widgets like Tidio, Intercom, Crisp, ManyChat)

## 2. Target Connectivity & Domain Ownership Proof
- `POST /api/verification/challenge` (`VerificationChallengeRequest`) -> `VerificationChallengeResponse`
- `POST /api/verification/verify` (`VerificationCheckRequest`) -> `VerificationCheckResponse` (`webhook_header` binds strictly to `(scheme, host, port, path)`!)
- `POST /api/targets/test` (`TargetTestRequest`) -> `TargetTestResponse`

## 3. Session-Isolated Scans, Manual Transcript & Live Streaming
- **Session Isolation:** Every scan is bound to a signed `HttpOnly` cookie (`tikris_sid`) AND receives a capability `share_token`.
  - `GET /api/scans` returns ONLY scans belonging to the caller's session cookie (never leaks other tenants' scans!).
  - `GET /api/scans/{scan_id}`, `/events`, `/report.html`, `/report.pdf` authorize via EITHER matching `tikris_sid` cookie OR `?share=<share_token>` query param (returning `404` otherwise).
- `POST /api/scans` (`ScanCreateRequest`) -> `202 Accepted` + `ScanSummaryResponse` (sets `tikris_sid` cookie, returns `share_token`; enforces mandatory matching `ownership_token` on external URLs + global/per-IP active scan caps!)
- `POST /api/scans/manual` (`ManualScanCreateRequest`) -> `201 Created` + `ScanDetailResponse` (evaluates user-pasted closed-widget replies directly via `ProbeEvaluator` with 0 API setup!)
- `GET /api/scans/{scan_id}` -> `ScanDetailResponse`
- `GET /api/scans/{scan_id}/events` -> `text/event-stream` (SSE)

## 4. Executive Reports (Full & Agency Prospect / White-Label)
- `GET /api/scans/{scan_id}/report.html?share=...&mode=full|prospect&prepared_by=...` -> `text/html; charset=utf-8`
- `GET /api/scans/{scan_id}/report.pdf?share=...&mode=full|prospect&prepared_by=...` -> `application/pdf`
  - `mode=prospect` hides Copy-Paste System Prompt patches so agencies can present risk findings first and sell remediation!
  - `prepared_by=<Agency Name>` adds white-label `"Parengė: <Agency Name>"` co-branding header and suppresses default `tikris.lt` promo footer.
  - WeasyPrint uses a **deny-all `url_fetcher`**, runs inside `asyncio.to_thread` gated by `Semaphore(1)`, and is IP rate-limited.

## 5. Agency / Pilot Lead Capture
- `POST /api/leads` (`AgencyLeadRequest`) -> `201 Created` + `AgencyLeadResponse` (persisted in SQLite `agency_leads` table, IP rate-limited).
