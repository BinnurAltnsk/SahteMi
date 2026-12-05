from fastapi import APIRouter

from api.agent.orchestrator import ScamAnalysisAgent, run_deterministic_analysis
from api.core.config import get_settings
from api.schemas.analyze import AnalyzeRequest, AnalyzeResponse

router = APIRouter(prefix="/api/v1", tags=["analyze"])


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_message(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Mesaj ve URL analizi uç noktası.

    LLM_API_KEY tanımlı ve ENABLE_LLM_AGENT=true ise tool-calling analiz ajanını
    çalıştırır; aksi halde veya LLM hatasında deterministik hibrit motoru
    (kurallar + alan adı + DB tehdit istihbaratı + RDAP) döndürür.
    """
    settings = get_settings()
    if settings.enable_llm_agent and settings.llm_api_key.strip():
        agent = ScamAnalysisAgent()
        run_result = await agent.analyze(payload.text, channel=payload.channel)
        return run_result.response

    return await run_deterministic_analysis(payload.text, channel=payload.channel)
