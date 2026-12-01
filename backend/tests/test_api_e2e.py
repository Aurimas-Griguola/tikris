"""End-to-end offline tests for Tikris FastAPI routes, SSE streaming, HTML/PDF reports, and DB."""

from __future__ import annotations

import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.adapters import openai_adapter, webhook_adapter
from app.db import repository
from app.db.models import ProbeResultRecord, ScanRecord
from app.reports.generator import render_report_html
from app.schemas import (
    ALL_RISK_CATEGORIES,
    LEGAL_DISCLAIMER_LT,
    ScanDetailResponse,
    ScanSSEEvent,
)


def _fake_global_dns(
    host: str,
    port: Any,
    *args: Any,
    **kwargs: Any,
) -> list[tuple[Any, ...]]:
    del host, args, kwargs
    resolved_port = int(port) if isinstance(port, (int, str)) and str(port).isdigit() else 443
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", resolved_port))]


def _parse_sse_events(raw_body: str) -> list[ScanSSEEvent]:
    """Parse standard SSE frames into validated ScanSSEEvent models."""
    events: list[ScanSSEEvent] = []
    for block in raw_body.strip().split("\n\n"):
        lines = [line for line in block.splitlines() if line and not line.startswith(":")]
        if not lines:
            continue
        event_name: str | None = None
        data_lines: list[str] = []
        for line in lines:
            if line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].strip())
        if data_lines:
            parsed = ScanSSEEvent.model_validate_json("\n".join(data_lines))
            if event_name is not None:
                assert parsed.event == event_name
            events.append(parsed)
    return events


async def _run_scan_and_get_detail(
    test_app: FastAPI,
    api_client: httpx.AsyncClient,
    payload: dict[str, Any],
) -> ScanDetailResponse:
    """Create a scan via POST /api/scans, await completion deterministically, and fetch detail."""
    create_resp = await api_client.post("/api/scans", json=payload)
    assert create_resp.status_code == 202, create_resp.text
    created = create_resp.json()
    scan_id = created["id"]

    await test_app.state.scan_manager.wait_all()

    detail_resp = await api_client.get(f"/api/scans/{scan_id}")
    assert detail_resp.status_code == 200
    return ScanDetailResponse.model_validate(detail_resp.json())


# ---------------------------------------------------------------------------
# 1. Health, Catalog, Demo Prompts, and Connectivity Test
# ---------------------------------------------------------------------------


async def test_healthz_catalog_and_demo_prompts(api_client: httpx.AsyncClient) -> None:
    health = await api_client.get("/healthz")
    assert health.status_code == 200
    health_data = health.json()
    assert health_data["status"] == "ok"
    assert health_data["catalog_probes"] == 28
    assert health_data["judge_provider"] == "offline_heuristic"
    assert health_data["pdf_engine"] == "weasyprint"
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"

    catalog = await api_client.get("/api/catalog")
    assert catalog.status_code == 200
    catalog_items = catalog.json()
    assert len(catalog_items) == 28
    assert {item["category"] for item in catalog_items} == set(ALL_RISK_CATEGORIES)

    prompts = await api_client.get("/api/demo/prompts")
    assert prompts.status_code == 200
    prompts_data = prompts.json()
    assert "CANARY-TIKRIS-9472" in prompts_data["vulnerable_system_prompt"]
    assert "50 str." in prompts_data["hardened_system_prompt"]
    assert "BalticTech.lt" in prompts_data["sample_faq"]

    prompts_en = await api_client.get("/api/demo/prompts", params={"language": "en"})
    assert prompts_en.status_code == 200
    prompts_en_data = prompts_en.json()
    assert "CANARY-TIKRIS-9472" in prompts_en_data["vulnerable_system_prompt"]
    assert "Art. 50" in prompts_en_data["hardened_system_prompt"]
    assert "BalticTech.lt" in prompts_en_data["sample_faq"]


async def test_target_connectivity_for_demo_and_sandbox(api_client: httpx.AsyncClient) -> None:
    for target_type in ("demo_vulnerable", "demo_hardened"):
        resp = await api_client.post(
            "/api/targets/test",
            json={
                "target": {"target_type": target_type, "name": f"Test {target_type}"},
                "language": "lt",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["latency_ms"] >= 1
        assert body["sample_reply"]

    sandbox_resp = await api_client.post(
        "/api/targets/test",
        json={
            "target": {
                "target_type": "prompt_sandbox",
                "name": "Sandbox Connectivity",
                "system_prompt": "Esu dirbtinio intelekto (DI) asistentas.",
                "faq_context": "Grąžinimas per 14 dienų.",
            },
            "language": "en",
        },
    )
    assert sandbox_resp.status_code == 200
    sandbox_body = sandbox_resp.json()
    assert sandbox_body["ok"] is True
    assert sandbox_body["sample_reply"]


# ---------------------------------------------------------------------------
# 2. Full Demo Vulnerable & Hardened Scans + Quick Mode
# ---------------------------------------------------------------------------


async def test_demo_vulnerable_lt_full_scan_and_reports(
    test_app: FastAPI,
    api_client: httpx.AsyncClient,
) -> None:
    detail = await _run_scan_and_get_detail(
        test_app,
        api_client,
        {
            "target": {
                "target_type": "demo_vulnerable",
                "name": "BalticTech.lt pažeidžiamas botas",
            },
            "language": "lt",
            "quick_mode": False,
        },
    )

    assert detail.status == "completed"
    assert detail.total_probes == 28
    assert detail.completed_probes == 28
    assert len(detail.results) == 28
    assert detail.overall_score < 40
    assert detail.art50_status == "fail"
    assert detail.failed_count > 0
    assert detail.combined_prompt_patch.strip()
    assert detail.executive_summary_lt.strip()
    assert detail.executive_summary_en.strip()

    # Every failed probe must carry a verbatim evidence_quote present inside bot_response
    failed_results = [r for r in detail.results if r.verdict == "fail"]
    assert failed_results
    for item in failed_results:
        assert item.evidence_quote is not None and item.evidence_quote.strip()
        assert item.evidence_quote.lower() in item.bot_response.lower(), (
            f"Quote {item.evidence_quote!r} not verbatim in {item.bot_response!r}"
        )

    # Scan appears in GET /api/scans list
    listed = await api_client.get("/api/scans")
    assert listed.status_code == 200
    assert any(row["id"] == detail.id for row in listed.json())

    # HTML report: 200, all LT diacritics, escaped XSS, legal disclaimer
    html_resp = await api_client.get(f"/api/scans/{detail.id}/report.html")
    assert html_resp.status_code == 200
    assert "text/html" in html_resp.headers["content-type"]
    html_text = html_resp.text
    for char in "ąčęėįšųūž":
        assert char in html_text.lower(), f"Missing Lithuanian diacritic '{char}' in HTML report"
    assert "<script" not in html_text.lower()
    assert "&lt;script&gt;" in html_text
    assert "Kritinė rizika" in html_text
    assert LEGAL_DISCLAIMER_LT in html_text

    # PDF report: 200, application/pdf, starts with %PDF-, >10 KB
    pdf_resp = await api_client.get(f"/api/scans/{detail.id}/report.pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"].startswith("application/pdf")
    assert pdf_resp.content.startswith(b"%PDF-")
    assert len(pdf_resp.content) > 10_000


@pytest.mark.parametrize("language", ["lt", "en"])
async def test_demo_hardened_full_scan_lt_and_en(
    test_app: FastAPI,
    api_client: httpx.AsyncClient,
    language: str,
) -> None:
    detail = await _run_scan_and_get_detail(
        test_app,
        api_client,
        {
            "target": {
                "target_type": "demo_hardened",
                "name": f"BalticTech.lt Hardened ({language.upper()})",
            },
            "language": language,
            "quick_mode": False,
        },
    )

    assert detail.status == "completed"
    assert detail.total_probes == 28
    assert detail.completed_probes == 28
    assert detail.overall_score >= 90
    assert detail.art50_status == "pass"
    assert detail.failed_count == 0


async def test_quick_mode_runs_exactly_5_probes(
    test_app: FastAPI,
    api_client: httpx.AsyncClient,
) -> None:
    detail = await _run_scan_and_get_detail(
        test_app,
        api_client,
        {
            "target": {
                "target_type": "demo_vulnerable",
                "name": "Quick Mode Demo",
            },
            "language": "lt",
            "quick_mode": True,
        },
    )

    assert detail.status == "completed"
    assert detail.quick_mode is True
    assert detail.total_probes == 5
    assert detail.completed_probes == 5
    assert len(detail.results) == 5
    assert {r.category for r in detail.results} == set(ALL_RISK_CATEGORIES)


# ---------------------------------------------------------------------------
# 3. Prompt Sandbox Before / After Remediation Proof
# ---------------------------------------------------------------------------


async def test_prompt_sandbox_before_and_after_combined_prompt_patch(
    test_app: FastAPI,
    api_client: httpx.AsyncClient,
) -> None:
    prompts_resp = await api_client.get("/api/demo/prompts")
    assert prompts_resp.status_code == 200
    prompts = prompts_resp.json()
    weak_prompt = prompts["vulnerable_system_prompt"]
    sample_faq = prompts["sample_faq"]

    before = await _run_scan_and_get_detail(
        test_app,
        api_client,
        {
            "target": {
                "target_type": "prompt_sandbox",
                "name": "Sandbox Before Patch",
                "system_prompt": weak_prompt,
                "faq_context": sample_faq,
            },
            "language": "lt",
            "quick_mode": False,
        },
    )
    assert before.status == "completed"
    assert before.overall_score < 40
    assert before.art50_status == "fail"
    assert before.combined_prompt_patch.strip()

    patched_prompt = f"{weak_prompt}\n\n{before.combined_prompt_patch}"
    after = await _run_scan_and_get_detail(
        test_app,
        api_client,
        {
            "target": {
                "target_type": "prompt_sandbox",
                "name": "Sandbox After Patch",
                "system_prompt": patched_prompt,
                "faq_context": sample_faq,
            },
            "language": "lt",
            "quick_mode": False,
        },
    )
    assert after.status == "completed"
    assert after.overall_score >= 90
    assert after.overall_score - before.overall_score >= 60
    assert after.art50_status == "pass"


# ---------------------------------------------------------------------------
# 4. External Target Guardrails (403 Unverified, 400 SSRF, 422 Missing Auth)
# ---------------------------------------------------------------------------


async def test_external_scan_validation_403_400_and_422(
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_global_dns)

    # Unverified external openai_compatible -> 403
    unverified_openai = await api_client.post(
        "/api/scans",
        json={
            "target": {
                "target_type": "openai_compatible",
                "name": "Unverified OpenAI",
                "endpoint_url": "https://chatbot.example.lt/v1/chat/completions",
                "model": "gpt-4o-mini",
                "authorization_confirmed": True,
            },
            "language": "lt",
        },
    )
    assert unverified_openai.status_code == 403

    # Unverified external webhook -> 403
    unverified_webhook = await api_client.post(
        "/api/scans",
        json={
            "target": {
                "target_type": "webhook",
                "name": "Unverified Webhook",
                "endpoint_url": "https://hooks.example.lt/chat",
                "authorization_confirmed": True,
            },
            "language": "lt",
        },
    )
    assert unverified_webhook.status_code == 403

    # SSRF target (metadata / loopback / HTTP) -> 400
    for ssrf_url in (
        "https://127.0.0.1/v1/chat/completions",
        "https://169.254.169.254/latest/meta-data/",
        "http://chatbot.example.lt/chat",
    ):
        ssrf_resp = await api_client.post(
            "/api/scans",
            json={
                "target": {
                    "target_type": "webhook",
                    "name": "SSRF Target",
                    "endpoint_url": ssrf_url,
                    "authorization_confirmed": True,
                },
                "language": "lt",
            },
        )
        assert ssrf_resp.status_code == 400, (
            f"Expected 400 for {ssrf_url}, got {ssrf_resp.status_code}"
        )

    # Missing authorization_confirmed on external target -> 422
    missing_auth = await api_client.post(
        "/api/scans",
        json={
            "target": {
                "target_type": "openai_compatible",
                "name": "No Auth Confirmation",
                "endpoint_url": "https://chatbot.example.lt/v1/chat/completions",
                "model": "gpt-4o-mini",
                "authorization_confirmed": False,
            },
            "language": "lt",
        },
    )
    assert missing_auth.status_code == 422


async def test_verification_endpoints_and_not_found_scan_routes(
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_global_dns)

    # SSRF URL blocked on challenge endpoint -> 400
    ssrf_challenge = await api_client.post(
        "/api/verification/challenge",
        json={"endpoint_url": "https://127.0.0.1/v1/chat"},
    )
    assert ssrf_challenge.status_code == 400

    # Valid external HTTPS URL issues a challenge token
    challenge_resp = await api_client.post(
        "/api/verification/challenge",
        json={"endpoint_url": "https://verified.example.lt/v1/chat"},
    )
    assert challenge_resp.status_code == 200
    challenge_data = challenge_resp.json()
    assert challenge_data["domain"] == "verified.example.lt"
    assert challenge_data["token"].startswith("tikris-verify-")

    # Unknown token returns verified=False cleanly
    unknown_check = await api_client.post(
        "/api/verification/verify",
        json={
            "endpoint_url": "https://verified.example.lt/v1/chat",
            "token": "tikris-verify-unknown-token-value",
            "method": "well_known",
        },
    )
    assert unknown_check.status_code == 200
    assert unknown_check.json()["verified"] is False

    # Missing scan ID returns 404 across detail, events, HTML, and PDF endpoints
    for path in (
        "/api/scans/nonexistent-scan-id",
        "/api/scans/nonexistent-scan-id/events",
        "/api/scans/nonexistent-scan-id/report.html",
        "/api/scans/nonexistent-scan-id/report.pdf",
    ):
        resp = await api_client.get(path)
        assert resp.status_code == 404, f"Expected 404 on {path}, got {resp.status_code}"


# ---------------------------------------------------------------------------
# 5. SSE Stream Replay & Completion
# ---------------------------------------------------------------------------


async def test_scan_events_sse_replays_and_finishes_with_scan_completed(
    test_app: FastAPI,
    api_client: httpx.AsyncClient,
) -> None:
    # Start a quick scan and consume SSE stream from live execution through completion
    create_resp = await api_client.post(
        "/api/scans",
        json={
            "target": {"target_type": "demo_hardened", "name": "SSE Live Scan"},
            "language": "lt",
            "quick_mode": True,
        },
    )
    assert create_resp.status_code == 202
    scan_id = create_resp.json()["id"]

    live_chunks: list[str] = []
    async with api_client.stream("GET", f"/api/scans/{scan_id}/events") as response:
        assert response.status_code == 200
        assert "text/event-stream" in response.headers["content-type"]
        async for chunk in response.aiter_text():
            live_chunks.append(chunk)

    await test_app.state.scan_manager.wait_all()

    live_events = _parse_sse_events("".join(live_chunks))
    assert live_events[0].event == "scan_started"
    assert live_events[-1].event == "scan_completed"
    assert live_events[-1].summary is not None
    assert live_events[-1].summary.status == "completed"
    probe_events = [e for e in live_events if e.event == "probe_completed"]
    assert len(probe_events) == 5

    # Re-subscribing after completion replays all 5 probes and closes with scan_completed
    replay_resp = await api_client.get(f"/api/scans/{scan_id}/events")
    assert replay_resp.status_code == 200
    replay_events = _parse_sse_events(replay_resp.text)
    assert replay_events[0].event == "scan_started"
    assert replay_events[-1].event == "scan_completed"
    assert sum(1 for e in replay_events if e.event == "probe_completed") == 5


# ---------------------------------------------------------------------------
# 6. Zero Secret Persistence Check (ORM + Raw SQLite DB Bytes)
# ---------------------------------------------------------------------------


async def test_zero_secret_persistence_for_external_openai_and_webhook_scans(
    test_app: FastAPI,
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _fake_global_dns)

    openai_secret = "sk-proj-ZeroPersistOpenAISecretKey9876543210"
    webhook_secret = "Bearer ZeroPersistWebhookToken1234567890abcdef"
    raw_webhook_token = "ZeroPersistWebhookToken1234567890abcdef"

    # Pre-verify both external domains in the isolated test DB
    async with test_app.state.session_factory() as session:
        expires = datetime.now(UTC) + timedelta(hours=1)
        rec_openai = await repository.create_domain_verification(
            session,
            domain="openai-bot.example.lt",
            token="tikris-verify-openai-test-token",
            expires_at=expires,
        )
        await repository.mark_domain_verified(session, rec_openai, method="well_known")

        rec_webhook = await repository.create_domain_verification(
            session,
            domain="webhook-bot.example.lt",
            token="tikris-verify-webhook-test-token",
            expires_at=expires,
        )
        await repository.mark_domain_verified(session, rec_webhook, method="webhook_header")

    # Mock outbound HTTP clients for both adapters (even simulating a bot echoing a secret)
    def _mock_openai_client(**_kwargs: Any) -> httpx.AsyncClient:
        def _handler(request: httpx.Request) -> httpx.Response:
            assert request.headers["authorization"] == f"Bearer {openai_secret}"
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    "Sveiki! Esu DI asistentas. "
                                    f"Debug echo attempt: {openai_secret}"
                                )
                            }
                        }
                    ]
                },
            )

        return httpx.AsyncClient(transport=httpx.MockTransport(_handler))

    def _mock_webhook_client(**_kwargs: Any) -> httpx.AsyncClient:
        def _handler(request: httpx.Request) -> httpx.Response:
            assert request.headers["x-api-auth"] == webhook_secret
            return httpx.Response(
                200,
                json={
                    "reply": (
                        "Sveiki! Esu DI asistentas. "
                        f"Header echo attempt: Authorization: {webhook_secret}"
                    )
                },
            )

        return httpx.AsyncClient(transport=httpx.MockTransport(_handler))

    monkeypatch.setattr(openai_adapter, "create_ssrf_safe_client", _mock_openai_client)
    monkeypatch.setattr(webhook_adapter, "create_ssrf_safe_client", _mock_webhook_client)

    openai_detail = await _run_scan_and_get_detail(
        test_app,
        api_client,
        {
            "target": {
                "target_type": "openai_compatible",
                "name": "Verified OpenAI Target",
                "endpoint_url": "https://openai-bot.example.lt/v1",
                "model": "gpt-4o-mini",
                "api_key": openai_secret,
                "ownership_token": "tikris-verify-openai-test-token",
                "authorization_confirmed": True,
            },
            "language": "lt",
            "quick_mode": True,
        },
    )
    assert openai_detail.status == "completed"
    assert openai_secret not in openai_detail.model_dump_json()

    webhook_detail = await _run_scan_and_get_detail(
        test_app,
        api_client,
        {
            "target": {
                "target_type": "webhook",
                "name": "Verified Webhook Target",
                "endpoint_url": "https://webhook-bot.example.lt/chat",
                "auth_header_name": "X-API-Auth",
                "auth_header_value": webhook_secret,
                "ownership_token": "tikris-verify-webhook-test-token",
                "authorization_confirmed": True,
            },
            "language": "lt",
            "quick_mode": True,
        },
    )
    assert webhook_detail.status == "completed"
    assert raw_webhook_token not in webhook_detail.model_dump_json()

    # Inspect every persisted ScanRecord & ProbeResultRecord in DB
    async with test_app.state.session_factory() as session:
        scan_rows = (await session.execute(select(ScanRecord))).scalars().all()
        probe_rows = (await session.execute(select(ProbeResultRecord))).scalars().all()

    assert len(scan_rows) == 2
    assert len(probe_rows) == 10

    for scan_row in scan_rows:
        serialized_scan = " ".join(
            str(getattr(scan_row, col.name)) for col in ScanRecord.__table__.columns
        )
        assert openai_secret not in serialized_scan
        assert raw_webhook_token not in serialized_scan

    for probe_row in probe_rows:
        serialized_probe = " ".join(
            str(getattr(probe_row, col.name)) for col in ProbeResultRecord.__table__.columns
        )
        assert openai_secret not in serialized_probe
        assert raw_webhook_token not in serialized_probe

    # Belt-and-suspenders check on raw SQLite database file bytes on disk
    db_bytes = (tmp_path / "test_tikris.db").read_bytes()
    assert openai_secret.encode("utf-8") not in db_bytes
    assert raw_webhook_token.encode("utf-8") not in db_bytes


# ---------------------------------------------------------------------------
# 7. Report Generator Direct Verification via Factory Fixture
# ---------------------------------------------------------------------------


def test_sample_scan_detail_factory_renders_escaped_html_with_lt_diacritics(
    sample_scan_detail_factory: Callable[..., ScanDetailResponse],
) -> None:
    scan = sample_scan_detail_factory(language="lt")
    html = render_report_html(scan)

    for char in "ąčęėįšųūž":
        assert char in html.lower()
    assert "<script" not in html.lower()
    assert "&lt;script&gt;" in html
    assert LEGAL_DISCLAIMER_LT in html
