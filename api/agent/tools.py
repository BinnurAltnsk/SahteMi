"""LLM analiz ajanının çağırabileceği araç tanımları ve çalıştırıcısı."""

from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from api.core.config import get_settings
from api.db.session import get_session_factory
from api.schemas.analyze import Channel, SignalItem
from api.tools.domain import analyze_url
from api.tools.rdap import check_domains_rdap
from api.tools.rules import analyze_with_rules
from api.tools.url_intel import check_urls_in_db

logger = logging.getLogger(__name__)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "analyze_text_rules",
            "description": (
                "Türkçe sosyal mühendislik ve dolandırıcılık kurallarını çalıştırır, "
                "metindeki URL'leri çıkarır ve başlangıç risk sinyallerini döndürür."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "Analiz edilecek mesaj metni"},
                    "channel": {
                        "type": "string",
                        "enum": ["sms", "whatsapp", "instagram", "classifieds", "other"],
                        "description": "Mesajın geldiği kanal",
                    },
                },
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_domain",
            "description": (
                "Tek bir URL'nin alan adını analiz eder: resmi Türk kurumu/markası mı, "
                "marka taklidi (typosquatting), kısaltılmış link, IP adresi veya riskli TLD var mı?"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "İncelenecek URL"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_threat_intel",
            "description": (
                "Verilen URL veya alan adlarını yerel tehdit istihbaratı veritabanında "
                "(OpenPhish, USOM/SGB, URLhaus) sorgular."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "urls": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Sorgulanacak URL listesi",
                    },
                },
                "required": ["urls"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_domain_age",
            "description": (
                "Verilen URL'lerin kök alan adlarının RDAP kayıt yaşını sorgular; "
                "yeni kaydedilmiş alan adları için risk sinyali üretir."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "urls": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Alan adı yaşı sorgulanacak URL listesi",
                    },
                },
                "required": ["urls"],
            },
        },
    },
]


class AgentToolExecutor:
    """Ajanın araç çağrılarını çalıştırır ve kanıtlanmış sinyalleri toplar."""

    def __init__(
        self,
        *,
        session: AsyncSession | None = None,
        enable_rdap: bool | None = None,
        rdap_timeout: float | None = None,
    ) -> None:
        settings = get_settings()
        self._session = session
        self._enable_rdap = settings.enable_rdap_lookup if enable_rdap is None else enable_rdap
        self._rdap_timeout = settings.rdap_timeout_seconds if rdap_timeout is None else rdap_timeout
        self.collected_signals: list[SignalItem] = []
        self.extracted_urls: list[str] = []
        self.tool_calls_made: list[str] = []
        self._signal_keys: set[tuple[str, str, str]] = set()

    def _add_signals(self, signals: list[SignalItem]) -> None:
        for sig in signals:
            key = (sig.source, sig.name, sig.detail)
            if key not in self._signal_keys:
                self._signal_keys.add(key)
                self.collected_signals.append(sig)

    def _add_urls(self, urls: list[str]) -> None:
        for url in urls:
            if url and url not in self.extracted_urls:
                self.extracted_urls.append(url)

    async def execute(self, name: str, raw_arguments: str) -> str:
        """Araç adını ve JSON argümanlarını çalıştırıp JSON string döndürür."""
        self.tool_calls_made.append(name)
        try:
            args = json.loads(raw_arguments) if raw_arguments else {}
            if not isinstance(args, dict):
                args = {}
        except json.JSONDecodeError:
            return json.dumps({"error": "Geçersiz JSON argümanları"}, ensure_ascii=False)

        if name == "analyze_text_rules":
            text = str(args.get("text", ""))
            raw_channel = str(args.get("channel", "other")).lower()
            try:
                channel = Channel(raw_channel)
            except ValueError:
                channel = Channel.OTHER
            res = analyze_with_rules(text, channel=channel)
            self._add_signals(res.signals)
            self._add_urls(res.extracted_urls)
            return json.dumps(res.model_dump(mode="json"), ensure_ascii=False)

        if name == "inspect_domain":
            url = str(args.get("url", ""))
            report = analyze_url(url)
            self._add_signals(report.signals)
            if url:
                self._add_urls([url])
            return json.dumps(
                {
                    "url": report.url,
                    "host": report.host,
                    "is_official": report.is_official,
                    "official_brand": report.official_brand,
                    "signals": [s.model_dump(mode="json") for s in report.signals],
                },
                ensure_ascii=False,
            )

        if name == "check_threat_intel":
            urls = [str(u) for u in args.get("urls", []) if isinstance(u, str)]
            self._add_urls(urls)
            signals = await self._run_threat_intel(urls)
            self._add_signals(signals)
            return json.dumps(
                {
                    "matches_found": len(signals),
                    "signals": [s.model_dump(mode="json") for s in signals],
                },
                ensure_ascii=False,
            )

        if name == "check_domain_age":
            urls = [str(u) for u in args.get("urls", []) if isinstance(u, str)]
            self._add_urls(urls)
            if not self._enable_rdap:
                return json.dumps({"enabled": False, "signals": []}, ensure_ascii=False)
            signals = await check_domains_rdap(urls, timeout=self._rdap_timeout)
            self._add_signals(signals)
            return json.dumps(
                {
                    "enabled": True,
                    "signals": [s.model_dump(mode="json") for s in signals],
                },
                ensure_ascii=False,
            )

        return json.dumps({"error": f"Bilinmeyen araç: {name}"}, ensure_ascii=False)

    async def _run_threat_intel(self, urls: list[str]) -> list[SignalItem]:
        if not urls:
            return []
        if self._session is not None:
            return await check_urls_in_db(urls, self._session)
        try:
            factory = get_session_factory()
            async with factory() as session:
                return await check_urls_in_db(urls, session)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Ajan DB tehdit sorgusu atlandı: %s", exc)
            return []
