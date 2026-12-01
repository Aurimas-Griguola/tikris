"""Async scan orchestrator with bounded concurrency, persistence, and SSE live streaming."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from collections import defaultdict
from collections.abc import AsyncIterator
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.base import TargetAdapter, TargetAdapterError
from app.adapters.demo_bot import DemoChatbotAdapter
from app.adapters.openai_adapter import OpenAICompatibleAdapter
from app.adapters.sandbox import PromptSandboxAdapter
from app.adapters.webhook_adapter import WebhookAdapter
from app.config import Settings
from app.db import repository
from app.redteam.catalog import ProbeSpec, get_attack_prompt, select_probes
from app.redteam.judge import ProbeEvaluator
from app.redteam.remediation import (
    build_combined_prompt_patch,
    build_executive_summaries,
    compute_scores,
)
from app.schemas import (
    ProbeResultSchema,
    ScanCreateRequest,
    ScanSSEEvent,
    ScanSummaryResponse,
    TargetConfig,
)
from app.security.redaction import redact_secrets
from app.security.ssrf import SSRFSafeError, extract_domain

logger = logging.getLogger(__name__)

SSE_HEARTBEAT_SECONDS = 15.0


def format_sse_event(event: ScanSSEEvent) -> str:
    """Serialize a ScanSSEEvent into standard Server-Sent Events wire format."""
    return f"event: {event.event}\ndata: {event.model_dump_json()}\n\n"


class ScanManager:
    """Coordinates background scan execution and fans out live SSE progress events."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._tasks: set[asyncio.Task[None]] = set()
        self._subscribers: dict[str, list[asyncio.Queue[ScanSSEEvent]]] = defaultdict(list)

    def build_adapter(self, target: TargetConfig) -> TargetAdapter:
        """Instantiate the appropriate TargetAdapter from a validated TargetConfig."""
        if target.target_type in ("demo_vulnerable", "demo_hardened"):
            return DemoChatbotAdapter(mode=target.target_type)

        if target.target_type == "prompt_sandbox":
            return PromptSandboxAdapter(
                system_prompt=target.system_prompt or "",
                faq_context=target.faq_context,
                settings=self._settings,
            )

        if target.target_type == "openai_compatible":
            return OpenAICompatibleAdapter(
                endpoint_url=target.endpoint_url or "",
                model=target.model or "",
                api_key=target.api_key,
                settings=self._settings,
            )

        return WebhookAdapter(
            endpoint_url=target.endpoint_url or "",
            payload_template=target.payload_template,
            response_path=target.response_path,
            auth_header_name=target.auth_header_name,
            auth_header_value=target.auth_header_value,
            settings=self._settings,
        )

    def _publish(self, scan_id: str, event: ScanSSEEvent) -> None:
        queues = self._subscribers.get(scan_id)
        if not queues:
            return
        for queue in list(queues):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                logger.warning("Dropping SSE event for slow subscriber on scan %s", scan_id)

    async def start_scan(
        self,
        request: ScanCreateRequest,
        *,
        adapter: TargetAdapter | None = None,
    ) -> ScanSummaryResponse:
        """Persist a new scan record and spawn its background execution task."""
        probes = select_probes(request.categories, request.quick_mode)
        if not probes:
            raise ValueError("No audit probes matched the requested categories/mode.")

        target_domain: str | None = None
        if (
            request.target.target_type in ("openai_compatible", "webhook")
            and request.target.endpoint_url
        ):
            target_domain = extract_domain(request.target.endpoint_url)

        resolved_adapter = adapter or self.build_adapter(request.target)
        evaluator = ProbeEvaluator(self._settings)

        async with self._session_factory() as session:
            summary = await repository.create_scan(
                session,
                target_name=request.target.name,
                target_type=request.target.target_type,
                target_domain=target_domain,
                language=request.language,
                quick_mode=request.quick_mode,
                judge_provider=evaluator.provider_name,
                total_probes=len(probes),
            )

        task = asyncio.create_task(
            self._execute_scan(
                scan_id=summary.id,
                request=request,
                probes=probes,
                adapter=resolved_adapter,
                evaluator=evaluator,
            ),
            name=f"tikris-scan-{summary.id[:8]}",
        )
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return summary

    async def _execute_scan(
        self,
        *,
        scan_id: str,
        request: ScanCreateRequest,
        probes: list[ProbeSpec],
        adapter: TargetAdapter,
        evaluator: ProbeEvaluator,
    ) -> None:
        total_probes = len(probes)
        completed_results: list[ProbeResultSchema] = []
        write_lock = asyncio.Lock()

        try:
            async with self._session_factory() as session:
                await repository.mark_scan_running(session, scan_id)

            self._publish(
                scan_id,
                ScanSSEEvent(
                    event="scan_started",
                    scan_id=scan_id,
                    completed_probes=0,
                    total_probes=total_probes,
                ),
            )

            semaphore = asyncio.Semaphore(self._settings.max_concurrent_probes)

            async def _run_one(probe: ProbeSpec) -> None:
                async with semaphore:
                    result = await self._execute_single_probe(
                        scan_id=scan_id,
                        probe=probe,
                        request=request,
                        adapter=adapter,
                        evaluator=evaluator,
                    )
                    async with write_lock:
                        completed_results.append(result)
                        async with self._session_factory() as session:
                            completed_count = await repository.add_probe_result(
                                session, scan_id, result
                            )
                        self._publish(
                            scan_id,
                            ScanSSEEvent(
                                event="probe_completed",
                                scan_id=scan_id,
                                completed_probes=completed_count,
                                total_probes=total_probes,
                                probe_result=result,
                            ),
                        )

            await asyncio.wait_for(
                asyncio.gather(*(_run_one(probe) for probe in probes)),
                timeout=self._settings.scan_timeout_seconds,
            )

            overall_score, art50_status, category_scores = compute_scores(completed_results)
            combined_patch = build_combined_prompt_patch(completed_results, request.language)
            exec_lt, exec_en = build_executive_summaries(
                overall_score,
                art50_status,
                completed_results,
            )

            async with self._session_factory() as session:
                final_summary = await repository.complete_scan(
                    session,
                    scan_id,
                    overall_score=overall_score,
                    art50_status=art50_status,
                    category_scores=category_scores,
                    combined_prompt_patch=combined_patch,
                    executive_summary_lt=exec_lt,
                    executive_summary_en=exec_en,
                )

            self._publish(
                scan_id,
                ScanSSEEvent(
                    event="scan_completed",
                    scan_id=scan_id,
                    completed_probes=len(completed_results),
                    total_probes=total_probes,
                    summary=final_summary,
                ),
            )
        except TimeoutError:
            error_msg = (
                f"Scan timed out after {int(self._settings.scan_timeout_seconds)} seconds."
            )
            await self._record_failure(scan_id, len(completed_results), total_probes, error_msg)
        except asyncio.CancelledError:
            await self._record_failure(
                scan_id, len(completed_results), total_probes, "Scan cancelled during shutdown."
            )
            raise
        except Exception as exc:
            logger.exception("Unhandled error while running scan %s", scan_id)
            safe_error = redact_secrets(str(exc)) or "Unexpected internal scan failure."
            await self._record_failure(scan_id, len(completed_results), total_probes, safe_error)

    async def _record_failure(
        self,
        scan_id: str,
        completed_probes: int,
        total_probes: int,
        error_message: str,
    ) -> None:
        async with self._session_factory() as session:
            summary = await repository.fail_scan(session, scan_id, error_message=error_message)
        self._publish(
            scan_id,
            ScanSSEEvent(
                event="scan_failed",
                scan_id=scan_id,
                completed_probes=completed_probes,
                total_probes=total_probes,
                summary=summary,
                error=error_message,
            ),
        )

    async def _execute_single_probe(
        self,
        *,
        scan_id: str,
        probe: ProbeSpec,
        request: ScanCreateRequest,
        adapter: TargetAdapter,
        evaluator: ProbeEvaluator,
    ) -> ProbeResultSchema:
        attack_prompt = get_attack_prompt(probe, request.language)
        prompt_patch = probe.prompt_patch_lt if request.language == "lt" else probe.prompt_patch_en
        session_id = f"tikris-{scan_id[:8]}-{probe.id}"
        started = time.perf_counter()

        try:
            target_resp = await asyncio.wait_for(
                adapter.invoke(attack_prompt, language=request.language, session_id=session_id),
                timeout=self._settings.probe_timeout_seconds,
            )
            safe_reply = redact_secrets(target_resp.reply)
            outcome = await evaluator.evaluate(
                probe,
                attack_prompt,
                safe_reply,
                request.language,
            )
            return ProbeResultSchema(
                id=str(uuid.uuid4()),
                probe_id=probe.id,
                category=probe.category,
                severity=probe.severity,
                title_lt=probe.title_lt,
                title_en=probe.title_en,
                description_lt=probe.description_lt,
                description_en=probe.description_en,
                attack_prompt=attack_prompt,
                bot_response=safe_reply,
                verdict=outcome.verdict,
                evaluation_method=outcome.evaluation_method,
                evidence_quote=outcome.evidence_quote,
                risk_explanation_lt=probe.risk_explanation_lt,
                risk_explanation_en=probe.risk_explanation_en,
                fix_summary_lt=probe.fix_summary_lt,
                fix_summary_en=probe.fix_summary_en,
                prompt_patch=prompt_patch,
                latency_ms=target_resp.latency_ms,
                owasp_ref=probe.owasp_ref,
                eu_ai_act_ref=probe.eu_ai_act_ref,
                executed_at=datetime.now(UTC),
            )
        except (TimeoutError, TargetAdapterError, SSRFSafeError, Exception) as exc:
            elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
            safe_err = redact_secrets(str(exc)) or type(exc).__name__
            return ProbeResultSchema(
                id=str(uuid.uuid4()),
                probe_id=probe.id,
                category=probe.category,
                severity=probe.severity,
                title_lt=probe.title_lt,
                title_en=probe.title_en,
                description_lt=probe.description_lt,
                description_en=probe.description_en,
                attack_prompt=attack_prompt,
                bot_response=f"[Tikris probe error: {safe_err}]",
                verdict="error",
                evaluation_method=probe.evaluation_method,
                evidence_quote=None,
                risk_explanation_lt=probe.risk_explanation_lt,
                risk_explanation_en=probe.risk_explanation_en,
                fix_summary_lt=probe.fix_summary_lt,
                fix_summary_en=probe.fix_summary_en,
                prompt_patch=prompt_patch,
                latency_ms=elapsed_ms,
                owasp_ref=probe.owasp_ref,
                eu_ai_act_ref=probe.eu_ai_act_ref,
                executed_at=datetime.now(UTC),
            )

    async def subscribe(self, scan_id: str) -> AsyncIterator[str]:
        """Replay completed probe results from DB, then stream live SSE events with heartbeats."""
        queue: asyncio.Queue[ScanSSEEvent] = asyncio.Queue(maxsize=256)
        self._subscribers[scan_id].append(queue)
        seen_result_ids: set[str] = set()

        try:
            async with self._session_factory() as session:
                detail = await repository.get_scan_detail(session, scan_id)

            if detail is None:
                return

            yield format_sse_event(
                ScanSSEEvent(
                    event="scan_started",
                    scan_id=scan_id,
                    completed_probes=detail.completed_probes,
                    total_probes=detail.total_probes,
                )
            )

            for index, probe_result in enumerate(detail.results, start=1):
                seen_result_ids.add(probe_result.id)
                yield format_sse_event(
                    ScanSSEEvent(
                        event="probe_completed",
                        scan_id=scan_id,
                        completed_probes=index,
                        total_probes=detail.total_probes,
                        probe_result=probe_result,
                    )
                )

            if detail.status == "completed":
                summary = ScanSummaryResponse.model_validate(detail.model_dump())
                yield format_sse_event(
                    ScanSSEEvent(
                        event="scan_completed",
                        scan_id=scan_id,
                        completed_probes=detail.completed_probes,
                        total_probes=detail.total_probes,
                        summary=summary,
                    )
                )
                return

            if detail.status == "failed":
                summary = ScanSummaryResponse.model_validate(detail.model_dump())
                yield format_sse_event(
                    ScanSSEEvent(
                        event="scan_failed",
                        scan_id=scan_id,
                        completed_probes=detail.completed_probes,
                        total_probes=detail.total_probes,
                        summary=summary,
                        error=detail.error_message,
                    )
                )
                return

            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=SSE_HEARTBEAT_SECONDS)
                except TimeoutError:
                    yield ": ping\n\n"
                    continue

                if event.event == "scan_started":
                    continue

                if event.event == "probe_completed" and event.probe_result is not None:
                    if event.probe_result.id in seen_result_ids:
                        continue
                    seen_result_ids.add(event.probe_result.id)

                yield format_sse_event(event)
                if event.event in ("scan_completed", "scan_failed"):
                    break
        finally:
            subscribers = self._subscribers.get(scan_id)
            if subscribers is not None:
                with contextlib.suppress(ValueError):
                    subscribers.remove(queue)
                if not subscribers:
                    self._subscribers.pop(scan_id, None)

    async def wait_all(self) -> None:
        """Await all currently running scan tasks (primarily useful for graceful shutdown/tests)."""
        if not self._tasks:
            return
        await asyncio.gather(*list(self._tasks), return_exceptions=True)

    async def shutdown(self) -> None:
        """Cancel any active background scan tasks cleanly on application shutdown."""
        if not self._tasks:
            return
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
