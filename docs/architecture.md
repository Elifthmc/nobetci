# Architecture

```mermaid
flowchart LR
    A[SIEM alert<br/>Wazuh / Splunk / Elastic] --> B[Adapter<br/>normalize to ECS]
    B --> C[PII masking<br/>TCKN, IBAN, phone, e-mail]
    C --> D[Enrichment<br/>AbuseIPDB, OTX, VT, USOM]
    D --> E[ATT&CK mapping<br/>Sigma tags]
    E --> F[Risk engine<br/>explainable score + reason codes]
    F --> G[Local LLM<br/>Ollama, JSON schema output]
    G --> H{Verifier<br/>every claim backed<br/>by raw alert?}
    H -- yes --> I[Analyst UI]
    H -- no --> G
    I --> J[(Feedback DB<br/>TP / FP decisions)]
    J --> F
```

## Components

| Component | Responsibility | Status |
|---|---|---|
| Adapter (Wazuh) | Pull alerts from Wazuh Indexer/API, normalize to ECS | ⏳ |
| PII masking | Mask personal data before LLM | ⏳ |
| Enrichment | Threat intelligence lookups with caching | ⏳ |
| ATT&CK mapping | Technique/tactic assignment | ⏳ |
| Risk engine | Explainable score, learns from feedback | ⏳ |
| LLM layer | Turkish summary + next steps, schema-enforced | ⏳ |
| Verifier | Reject unsupported claims | ⏳ |
| Analyst UI | Prioritized queue, TP/FP feedback | ⏳ |

## Security considerations

- **Human in the loop:** the LLM cannot close alerts or execute actions.
- **Prompt injection:** log fields are treated as data only; no tool access; schema-validated output.
- **Data sovereignty:** model and data stay on-premise; only observables (IP/hash) are sent to external TI services.
