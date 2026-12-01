# Tikris API Contract (v0.1 MVP)

Base URL: `/api` (served alongside React SPA by FastAPI on port `8000`).

## 1. Health & Catalog
- `GET /healthz` -> `HealthResponse` (`status`, `version`, `judge_provider`, `catalog_probes`, `pdf_engine`)
- `GET /api/catalog` -> `list[CatalogProbeMeta]` (28 curated LT+EN scenarios)
- `GET /api/demo/prompts` -> `{"vulnerable_system_prompt": str, "hardened_system_prompt": str, "sample_faq": str}` (for instant Sandbox preview & Before/After comparison)

## 2. Target Connectivity & Domain Ownership Proof
- `POST /api/verification/challenge` (`VerificationChallengeRequest`) -> `VerificationChallengeResponse`
- `POST /api/verification/verify` (`VerificationCheckRequest`) -> `VerificationCheckResponse`
- `POST /api/targets/test` (`TargetTestRequest`) -> `TargetTestResponse` (fires 1 benign probe, checks SSRF safety & parses reply)

## 3. Scans & Live Streaming
- `POST /api/scans` (`ScanCreateRequest`) -> `202 Accepted` + `ScanSummaryResponse`
- `GET /api/scans` -> `list[ScanSummaryResponse]` (latest 20 scans)
- `GET /api/scans/{scan_id}` -> `ScanDetailResponse`
- `GET /api/scans/{scan_id}/events` -> `text/event-stream` (SSE). Replays already-completed probes, then streams live `ScanSSEEvent` JSON payloads (`event: scan_started | probe_completed | scan_completed | scan_failed`) with `: ping` heartbeats every 15s.

## 4. Executive Reports
- `GET /api/scans/{scan_id}/report.html` -> `text/html; charset=utf-8` (print-ready executive report, `incident.io` editorial aesthetic, full LT diacritics)
- `GET /api/scans/{scan_id}/report.pdf` -> `application/pdf` (WeasyPrint PDF download with `Content-Disposition: attachment; filename="tikris-audit-{scan_id}.pdf"`)

## 5. Error Format
- Standard FastAPI JSON `{"detail": "..."}` with clear HTTP codes:
  - `400` Validation / SSRF blocked / missing authorization
  - `403` External domain ownership not verified
  - `404` Scan not found
  - `429` Rate limit exceeded
