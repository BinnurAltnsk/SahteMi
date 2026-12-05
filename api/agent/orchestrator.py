"""OpenAI-uyumlu (DeepSeek / OpenAI) tool-calling dolandırıcılık analiz ajanı."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from typing import Any

from openai import AsyncOpenAI
from sqlalchemy.ext.asyncio import AsyncSession

from api.agent.prompts import SYSTEM_PROMPT
from api.agent.tools import TOOL_DEFINITIONS, AgentToolExecutor
from api.core.config import get_settings
from api.db.session import get_session_factory
from api.schemas.analyze import AnalyzeResponse, Channel, RiskLevel, SignalItem
from api.tools.rdap import check_domains_rdap
from api.tools.rules import (
    _build_summary,
    _combine_weights,
    _score_to_level,
    analyze_with_rules,
)
from api.tools.url_intel import check_urls_in_db

logger = logging.getLogger(__name__)

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)
_HIGH_RISK_SIGNALS = {"known_malicious_url", "known_malicious_host", "brand_impersonation"}


@dataclass
class AgentRunResult:
    response: AnalyzeResponse
    used_llm: bool
    tool_calls_made: list[str]


def parse_agent_json(content: str) -> dict[str, Any] | None:
    """LLM çıktısından (ham JSON veya ```json kod bloğu) karar sözlüğünü ayıklar."""
    if not content:
        return None
    cleaned = content.strip()
    match = _JSON_BLOCK_RE.search(cleaned)
    candidate = match.group(1) if match else cleaned

    if not candidate.startswith("{"):
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start == -1 or end == -1 or end <= start:
            return None
        candidate = candidate[start : end + 1]

    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _apply_safety_guardrail(
    llm_level: RiskLevel,
    llm_score: float,
    llm_summary: str,
    signals: list[SignalItem],
    extracted_urls: list[str],
) -> AnalyzeResponse:
    """Kesin yüksek riskli araç bulgularının LLM tarafından 'safe'e düşürülmesini engeller."""
    det_score = _combine_weights(signals)
    det_level = _score_to_level(det_score)
    has_hard_threat = any(sig.name in _HIGH_RISK_SIGNALS for sig in signals)

    final_score = round(min(1.0, max(0.0, llm_score)), 3)
    final_level = llm_level

    if (has_hard_threat or det_score >= 0.75) and final_level == RiskLevel.SAFE:
        final_level = det_level
        final_score = max(final_score, det_score)
        if not llm_summary.strip():
            llm_summary = _build_summary(final_level, signals)

    return AnalyzeResponse(
        risk_level=final_level,
        risk_score=final_score,
        summary=llm_summary.strip() or _build_summary(final_level, signals),
        signals=signals,
        extracted_urls=extracted_urls,
    )


async def run_deterministic_analysis(
    text: str,
    *,
    channel: Channel = Channel.OTHER,
    session: AsyncSession | None = None,
    enable_rdap: bool | None = None,
    rdap_timeout: float | None = None,
) -> AnalyzeResponse:
    """LLM olmadan kurallar + alan adı + DB tehdit istihbaratı + RDAP birleşimi."""
    settings = get_settings()
    use_rdap = settings.enable_rdap_lookup if enable_rdap is None else enable_rdap
    timeout = settings.rdap_timeout_seconds if rdap_timeout is None else rdap_timeout

    result = analyze_with_rules(text, channel=channel)
    if not result.extracted_urls:
        return result

    async def _db_lookup() -> list[SignalItem]:
        try:
            if session is not None:
                return await check_urls_in_db(result.extracted_urls, session)
            factory = get_session_factory()
            async with factory() as own_session:
                return await check_urls_in_db(result.extracted_urls, own_session)
        except Exception:  # noqa: BLE001
            return []

    async def _rdap_lookup() -> list[SignalItem]:
        if not use_rdap:
            return []
        try:
            return await check_domains_rdap(result.extracted_urls, timeout=timeout)
        except Exception:  # noqa: BLE001
            return []

    intel_signals, rdap_signals = await asyncio.gather(_db_lookup(), _rdap_lookup())
    extra_signals = [*intel_signals, *rdap_signals]
    if not extra_signals:
        return result

    merged_signals = [*extra_signals, *result.signals]
    score = _combine_weights(merged_signals)
    level = _score_to_level(score)
    summary = _build_summary(level, merged_signals)
    return AnalyzeResponse(
        risk_level=level,
        risk_score=score,
        summary=summary,
        signals=merged_signals,
        extracted_urls=result.extracted_urls,
    )


class ScamAnalysisAgent:
    """Tool-calling tabanlı Türkçe dolandırıcılık analiz ajanı."""

    def __init__(
        self,
        *,
        client: AsyncOpenAI | Any | None = None,
        model: str | None = None,
        max_steps: int = 4,
        timeout: float | None = None,
    ) -> None:
        settings = get_settings()
        self.model = model or settings.llm_model
        self.max_steps = max_steps
        self.timeout = settings.llm_timeout_seconds if timeout is None else timeout
        self._client = client

    def _get_client(self) -> AsyncOpenAI | Any | None:
        if self._client is not None:
            return self._client
        settings = get_settings()
        if not settings.llm_api_key.strip():
            return None
        return AsyncOpenAI(
            api_key=settings.llm_api_key.strip(),
            base_url=settings.llm_base_url.strip() or None,
            timeout=self.timeout,
        )

    async def analyze(
        self,
        text: str,
        *,
        channel: Channel = Channel.OTHER,
        session: AsyncSession | None = None,
        enable_rdap: bool | None = None,
    ) -> AgentRunResult:
        """Mesajı LLM + araç döngüsüyle analiz eder; hata/anahtar yokluğunda deterministik döner."""
        client = self._get_client()
        if client is None:
            fallback = await run_deterministic_analysis(
                text,
                channel=channel,
                session=session,
                enable_rdap=enable_rdap,
            )
            return AgentRunResult(response=fallback, used_llm=False, tool_calls_made=[])

        executor = AgentToolExecutor(session=session, enable_rdap=enable_rdap)
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": f"Kanal: {channel.value}\nMesaj:\n{text}",
            },
        ]

        try:
            for _ in range(self.max_steps):
                completion = await client.chat.completions.create(
                    model=self.model,
                    messages=messages,
                    tools=TOOL_DEFINITIONS,
                    tool_choice="auto",
                    temperature=0.1,
                )
                choice = completion.choices[0].message
                tool_calls = getattr(choice, "tool_calls", None) or []

                if tool_calls:
                    messages.append(
                        {
                            "role": "assistant",
                            "content": choice.content or "",
                            "tool_calls": [
                                {
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.function.name,
                                        "arguments": tc.function.arguments,
                                    },
                                }
                                for tc in tool_calls
                            ],
                        }
                    )
                    for tc in tool_calls:
                        tool_output = await executor.execute(
                            tc.function.name,
                            tc.function.arguments or "{}",
                        )
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc.id,
                                "content": tool_output,
                            }
                        )
                    continue

                parsed = parse_agent_json(choice.content or "")
                if parsed is None:
                    break

                raw_level = str(parsed.get("risk_level", "")).lower().strip()
                if raw_level not in {lvl.value for lvl in RiskLevel}:
                    break

                raw_score = parsed.get("risk_score")
                if not isinstance(raw_score, (int, float)):
                    raw_score = _combine_weights(executor.collected_signals)

                summary = str(parsed.get("summary", "")).strip()
                response = _apply_safety_guardrail(
                    llm_level=RiskLevel(raw_level),
                    llm_score=float(raw_score),
                    llm_summary=summary,
                    signals=executor.collected_signals,
                    extracted_urls=executor.extracted_urls,
                )
                return AgentRunResult(
                    response=response,
                    used_llm=True,
                    tool_calls_made=executor.tool_calls_made,
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("LLM analiz ajanı başarısız, deterministik moda dönülüyor: %s", exc)

        fallback = await run_deterministic_analysis(
            text,
            channel=channel,
            session=session,
            enable_rdap=enable_rdap,
        )
        return AgentRunResult(
            response=fallback,
            used_llm=False,
            tool_calls_made=executor.tool_calls_made,
        )
