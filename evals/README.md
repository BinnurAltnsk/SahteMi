# Ajan Değerlendirme (Evals)

SahteMi analiz motorunun ve LLM tool-calling ajanının risk sınıflandırması, Türkçe açıklama dayanaklılığı (grounding) ve araç seçim doğruluğunu ölçen test senaryoları.

## Veri Seti
- [cases.json](cases.json): 16 Türkçe değerlendirme senaryosu (sahte PTT/HGS/e-Devlet/Ziraat/Param Güvende/Instagram oltalama, linksiz WhatsApp yakın taklidi, sahte icra çağrısı, kısaltılmış URL ve güvenli banka OTP / resmi kurum / günlük sohbet örnekleri).

## Çalıştırma

Deterministik motor (LLM anahtarı gerektirmez):
```bash
python -m evals.runner --mode deterministic
```

LLM Analiz Ajanı (`.env` içinde `LLM_API_KEY` tanımlıyken):
```bash
python -m evals.runner --mode agent
```
