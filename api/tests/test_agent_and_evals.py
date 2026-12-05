import json
from types import SimpleNamespace

import pytest

from api.agent.orchestrator import ScamAnalysisAgent, parse_agent_json
from api.schemas.analyze import Channel, RiskLevel
from evals.runner import run_evals


class _FakeCompletions:
    def __init__(self, responses: list[object]) -> None:
        self._responses = list(responses)
        self.calls = 0

    async def create(self, **_kwargs):
        resp = self._responses[self.calls]
        self.calls += 1
        if isinstance(resp, Exception):
            raise resp
        return resp


def _make_fake_client(responses: list[object]) -> SimpleNamespace:
    return SimpleNamespace(
        chat=SimpleNamespace(completions=_FakeCompletions(responses)),
    )


def _tool_call_response(call_id: str, name: str, arguments: dict) -> SimpleNamespace:
    tc = SimpleNamespace(
        id=call_id,
        function=SimpleNamespace(name=name, arguments=json.dumps(arguments, ensure_ascii=False)),
    )
    msg = SimpleNamespace(content="", tool_calls=[tc])
    return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


def _final_json_response(payload: dict) -> SimpleNamespace:
    msg = SimpleNamespace(content=json.dumps(payload, ensure_ascii=False), tool_calls=[])
    return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


def test_parse_agent_json_variants() -> None:
    assert parse_agent_json('{"risk_level": "scam", "risk_score": 0.9}') == {
        "risk_level": "scam",
        "risk_score": 0.9,
    }
    fenced = 'Sonuç:\n```json\n{"risk_level": "safe", "risk_score": 0.05}\n```'
    assert parse_agent_json(fenced) == {"risk_level": "safe", "risk_score": 0.05}
    assert parse_agent_json("geçersiz metin") is None


@pytest.mark.asyncio
async def test_agent_tool_calling_loop_executes_real_tools() -> None:
    text = "PTT kargonuz teslim edilemedi: https://ptt-teslimat-bilgi.xyz/odeme"
    fake_client = _make_fake_client(
        [
            _tool_call_response(
                "call_1",
                "analyze_text_rules",
                {"text": text, "channel": "sms"},
            ),
            _tool_call_response(
                "call_2",
                "inspect_domain",
                {"url": "https://ptt-teslimat-bilgi.xyz/odeme"},
            ),
            _final_json_response(
                {
                    "risk_level": "scam",
                    "risk_score": 0.94,
                    "summary": (
                        "Bu mesaj PTT adını taklit eden sahte bir .xyz alan adına "
                        "yönlendiriyor. Bağlantıya tıklamayın."
                    ),
                }
            ),
        ]
    )

    agent = ScamAnalysisAgent(client=fake_client, model="deepseek-chat")
    result = await agent.analyze(text, channel=Channel.SMS, enable_rdap=False)

    assert result.used_llm is True
    assert result.tool_calls_made == ["analyze_text_rules", "inspect_domain"]
    assert result.response.risk_level == RiskLevel.SCAM
    assert result.response.risk_score == 0.94
    assert "PTT" in result.response.summary
    assert "https://ptt-teslimat-bilgi.xyz/odeme" in result.response.extracted_urls
    assert any(s.name == "brand_impersonation" for s in result.response.signals)


@pytest.mark.asyncio
async def test_agent_guardrail_prevents_downgrading_hard_threat_to_safe() -> None:
    text = "Ziraat hesabınız bloke oldu: https://ziraat-guvenlik-onay.xyz"
    fake_client = _make_fake_client(
        [
            _tool_call_response(
                "call_1",
                "analyze_text_rules",
                {"text": text, "channel": "sms"},
            ),
            # Hatalı LLM yanıtı: brand_impersonation olmasına rağmen safe diyor
            _final_json_response(
                {
                    "risk_level": "safe",
                    "risk_score": 0.1,
                    "summary": "Sorun görünmüyor.",
                }
            ),
        ]
    )

    agent = ScamAnalysisAgent(client=fake_client, model="deepseek-chat")
    result = await agent.analyze(text, channel=Channel.SMS, enable_rdap=False)

    assert result.used_llm is True
    assert result.response.risk_level == RiskLevel.SCAM
    assert result.response.risk_score >= 0.75


@pytest.mark.asyncio
async def test_agent_falls_back_to_deterministic_on_llm_error() -> None:
    fake_client = _make_fake_client([RuntimeError("LLM servisi erişilemez")])
    agent = ScamAnalysisAgent(client=fake_client, model="deepseek-chat")

    result = await agent.analyze(
        "Anne telefonum bozuldu yeni numaram bu, acil 5000 TL göndermen lazım IBAN atayım mı?",
        channel=Channel.WHATSAPP,
        enable_rdap=False,
    )

    assert result.used_llm is False
    assert result.response.risk_level == RiskLevel.SCAM


@pytest.mark.asyncio
async def test_evals_runner_deterministic_benchmark() -> None:
    summary = await run_evals(mode="deterministic", enable_rdap=False)
    assert summary.total == 16
    assert summary.level_accuracy >= 0.93
    assert summary.explanation_grounding_rate >= 0.93
    assert summary.false_positive_rate == 0.0
    assert summary.false_negative_rate == 0.0
