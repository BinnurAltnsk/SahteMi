"""SahteMi ajan ve kural motoru değerlendirme (eval) çalıştırıcısı.

Kullanım:
    python -m evals.runner --mode deterministic
    python -m evals.runner --mode agent
"""

from __future__ import annotations

import argparse
import asyncio
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from api.agent.orchestrator import ScamAnalysisAgent, run_deterministic_analysis
from api.schemas.analyze import Channel

DEFAULT_CASES_PATH = Path(__file__).resolve().parent / "cases.json"


@dataclass
class CaseEvalResult:
    case_id: str
    category: str
    expected_levels: list[str]
    predicted_level: str
    risk_score: float
    level_passed: bool
    explanation_grounded: bool
    tool_coverage_passed: bool
    used_llm: bool
    tools_called: list[str]


@dataclass
class EvalSummary:
    mode: str
    total: int
    level_accuracy: float
    explanation_grounding_rate: float
    tool_coverage_rate: float
    false_positive_rate: float
    false_negative_rate: float
    results: list[CaseEvalResult]


def load_eval_cases(path: Path = DEFAULT_CASES_PATH) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))


async def run_evals(
    *,
    mode: str = "deterministic",
    cases_path: Path = DEFAULT_CASES_PATH,
    enable_rdap: bool = False,
) -> EvalSummary:
    cases = load_eval_cases(cases_path)
    agent = ScamAnalysisAgent() if mode == "agent" else None
    results: list[CaseEvalResult] = []

    safe_total = 0
    safe_fp = 0
    scam_total = 0
    scam_fn = 0

    for case in cases:
        channel = Channel(case.get("channel", "other"))
        text = str(case["text"])
        expected_levels = list(case["expected_risk_levels"])
        expected_tools = list(case.get("expected_tools", []))
        keywords_any = [kw.lower() for kw in case.get("required_keywords_any", [])]

        if agent is not None:
            run_res = await agent.analyze(text, channel=channel, enable_rdap=enable_rdap)
            resp = run_res.response
            used_llm = run_res.used_llm
            tools_called = run_res.tool_calls_made
        else:
            resp = await run_deterministic_analysis(
                text,
                channel=channel,
                enable_rdap=enable_rdap,
            )
            used_llm = False
            tools_called = expected_tools

        predicted = resp.risk_level.value
        level_passed = predicted in expected_levels
        summary_lower = resp.summary.lower()
        explanation_grounded = (
            True if not keywords_any else any(kw in summary_lower for kw in keywords_any)
        )
        tool_coverage_passed = all(tool in tools_called for tool in expected_tools)

        if expected_levels == ["safe"]:
            safe_total += 1
            if predicted != "safe":
                safe_fp += 1
        elif "scam" in expected_levels and "safe" not in expected_levels:
            scam_total += 1
            if predicted == "safe":
                scam_fn += 1

        results.append(
            CaseEvalResult(
                case_id=str(case["id"]),
                category=str(case["category"]),
                expected_levels=expected_levels,
                predicted_level=predicted,
                risk_score=resp.risk_score,
                level_passed=level_passed,
                explanation_grounded=explanation_grounded,
                tool_coverage_passed=tool_coverage_passed,
                used_llm=used_llm,
                tools_called=tools_called,
            )
        )

    total = len(results)
    level_acc = sum(r.level_passed for r in results) / total if total else 0.0
    grounding_rate = sum(r.explanation_grounded for r in results) / total if total else 0.0
    tool_rate = sum(r.tool_coverage_passed for r in results) / total if total else 0.0
    fpr = safe_fp / safe_total if safe_total else 0.0
    fnr = scam_fn / scam_total if scam_total else 0.0

    return EvalSummary(
        mode=mode,
        total=total,
        level_accuracy=round(level_acc, 4),
        explanation_grounding_rate=round(grounding_rate, 4),
        tool_coverage_rate=round(tool_rate, 4),
        false_positive_rate=round(fpr, 4),
        false_negative_rate=round(fnr, 4),
        results=results,
    )


def _print_report(summary: EvalSummary) -> None:
    print(f"\n=== SahteMi Evals ({summary.mode}) ===")
    print(f"Toplam Senaryo        : {summary.total}")
    print(f"Risk Seviyesi İsabeti : %{summary.level_accuracy * 100:.1f}")
    print(f"Açıklama Dayanaklılık : %{summary.explanation_grounding_rate * 100:.1f}")
    print(f"Araç Kapsama Oranı    : %{summary.tool_coverage_rate * 100:.1f}")
    print(f"Yanlış Alarm (FPR)    : %{summary.false_positive_rate * 100:.1f}")
    print(f"Kaçırılan Risk (FNR)  : %{summary.false_negative_rate * 100:.1f}\n")

    for r in summary.results:
        status = "PASS" if (r.level_passed and r.explanation_grounded) else "FAIL"
        print(
            f"[{status}] {r.case_id} ({r.category}): "
            f"beklenen={r.expected_levels} tahmin={r.predicted_level} ({r.risk_score:.2f})"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="SahteMi evals test setini çalıştır.")
    parser.add_argument(
        "--mode",
        choices=["deterministic", "agent"],
        default="deterministic",
        help="Değerlendirme modu (agent modu için LLM_API_KEY gerekir)",
    )
    parser.add_argument(
        "--enable-rdap",
        action="store_true",
        help="Değerlendirme sırasında canlı RDAP sorgularını aç",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Sonuçları JSON dosyasına kaydet (opsiyonel)",
    )
    args = parser.parse_args()

    summary = asyncio.run(run_evals(mode=args.mode, enable_rdap=args.enable_rdap))
    _print_report(summary)

    if args.output_json is not None:
        args.output_json.write_text(
            json.dumps(asdict(summary), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
