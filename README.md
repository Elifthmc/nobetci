# NÖBETÇİ 🛡️

**Evidence-grounded, on-premise AI assistant for SOC alert triage**
*Kanıta dayalı, kurum içinde çalışan yapay zekâ destekli SOC alarm önceliklendirme asistanı* — [Türkçe özet aşağıda](#türkçe-özet)

> 🚧 **Status:** Early prototype — lab environment under construction (December 2026)

---

## The problem

SOC analysts face hundreds to thousands of alerts per day. Most are false positives, and fully investigating a single alert can take more than an hour. Real attacks get lost in the noise, and analysts burn out.

## What NÖBETÇİ does

For every SIEM alert, NÖBETÇİ automatically:

1. **Enriches** it with threat intelligence (AbuseIPDB, AlienVault OTX, VirusTotal, USOM)
2. **Maps** it to MITRE ATT&CK techniques
3. **Scores** its risk with an explainable model (every score comes with reason codes)
4. **Explains** it in plain Turkish with a locally running LLM, plus suggested next steps
5. **Verifies** the explanation: every claim must reference a field in the raw alert, and unsupported claims are rejected

## Key design principles

| Principle | How |
|---|---|
| 🔍 **Evidence-grounded AI** | The LLM explains decisions, it never makes them. A verifier checks every observable (IP, user, process, command) against the raw alert. |
| 🔒 **Data sovereignty** | Model runs on-premise (Ollama). Personal data (national ID, IBAN, phone, e-mail) is masked before reaching the LLM. Only observables (IP/hash) leave the network for TI lookups. |
| 🧠 **Learns from analysts** | Analyst TP/FP decisions build an organization-specific noise profile. Critical ATT&CK techniques are never auto-suppressed. |
| 🛡️ **Prompt-injection aware** | Log content is treated strictly as data; the LLM has no tool access and output must match a fixed schema. |
| 🔌 **SIEM-agnostic** | Wazuh first, Splunk and Elastic adapters planned. |

## Architecture

See [docs/architecture.md](docs/architecture.md).

```
SIEM alert → normalize & mask PII → enrich → ATT&CK map → risk score → LLM explanation → verify → analyst UI → feedback
```

## Tech stack

Python · FastAPI · Wazuh · Sysmon · Sigma · Ollama · PostgreSQL · Redis · Atomic Red Team

## Lab environment

Wazuh server (Ubuntu 26.04) + Windows 10 endpoint (Sysmon + Wazuh agent) on VMware Workstation. Attack simulation with Atomic Red Team.
Setup guide: [docs/lab-setup.md](docs/lab-setup.md)

## Roadmap

- [ ] **Lab:** Wazuh server, Windows endpoint with Sysmon, first detected attack
- [ ] **Dataset:** Atomic Red Team simulations, labeled alert dataset (TP/FP)
- [ ] **MVP:** Wazuh API → enrichment → local LLM summary (end-to-end)
- [ ] **Verifier:** evidence check for LLM output
- [ ] **PII masking:** Turkish patterns (TCKN, TR IBAN, phone)
- [ ] **Risk engine:** explainable scoring + learning from analyst feedback
- [ ] **Analyst UI**
- [ ] **Splunk adapter**
- [ ] **TR-SOC-Bench:** open, labeled Turkish SOC alert benchmark
- [ ] **Shadow-mode pilot**

## Results

*Measured results will be published here as the project progresses.*

| Metric | Baseline | Current | Target |
|---|---|---|---|
| Triage time per alert | – | – | −50% |
| False-positive load reaching analyst | – | – | −40% |
| Recall on critical alerts | – | – | ≥ 98% |
| ATT&CK mapping accuracy | – | – | ≥ 85% |
| Unsupported-claim rate in LLM output | – | – | < 2% |

## ⚠️ Disclaimer

All attack simulations in this project are performed **only in an isolated lab environment owned by the author**. Do not run attack tools against systems you do not own or have explicit permission to test.

## License

See [LICENSE](LICENSE).

---

## Türkçe Özet

**NÖBETÇİ**, SOC analistlerinin alarm yükünü azaltmak için geliştirilen, kurum içinde çalışan bir yapay zekâ asistanıdır. SIEM'den gelen her alarmı tehdit istihbaratıyla zenginleştirir, MITRE ATT&CK'e eşler, açıklanabilir bir risk skoru verir ve yerel bir dil modeliyle Türkçe olay özeti üretir. Özetteki her iddia ham log alanına bağlanır ve otomatik doğrulamadan geçer. Kişisel veriler modele ulaşmadan maskelenir; veri kurum dışına çıkmaz.

Proje, Turkcell *Yarının Teknoloji Liderleri 2027* yarışmasına **Siber Güvenlik ve Dijital Güven** temasında aday olarak geliştirilmektedir.

**Geliştirici:** [Elif Tohumcu] · [linkedin.com/in/elif-tohumcu]
