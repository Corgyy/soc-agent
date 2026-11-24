# Rule-Logic Baseline — 2026-11-24

> **Mục đích:** Snapshot logic rule/detection hiện đang nằm trong code và config, trước khi (nếu) chuyển sang detection-rule pack dạng dữ liệu.
>
> **Tính chất:** Read-only reference. Không import, không chạy, không sửa các file trong thư mục này. Nguồn chạy thật vẫn là các path gốc trong repo.

---

## 1. Vì sao có bản backup này

Hiện tại các detection signature/behavior rule nằm rải trong Python:

- `orchestrator/evidence.py`: `assess_evidence()` với các rule `nmap`, `netsh portproxy`, `mshta`, `powershell`, `whoami`, `systeminfo`, file discovery/access/transfer, web-shell parent; dual-use guard; risk-token prioritization.
- `orchestrator/llm.py`: `code_sanity_guardrail()`, prompt constraints, MITRE mapping.
- `orchestrator/nodes.py`: triage tiering, informational scoping, step executor criteria, report assembly.
- `orchestrator/graph.py`: routing rules (invalid/informational/chain/pivot).
- `orchestrator/wazuh_api_client.py`: query filters (port/replay/time field).
- `orchestrator/ioc_parser.py`: IOC extraction/parse rules.
- `orchestrator/schemas.py`: input validation rules.
- `skills/*`: detection thresholds/keywords trong alert-triage, log-collector, network-analyzer, correlation-analyzer, recon-analyzer.
- `config.json`, `resources/playbooks/*.yaml`, `resources/wazuh_local_rules.xml`: rule data/ngưỡng hiện hành.

Bản backup dùng để **so sánh parity** trước/sau khi tách rule ra khỏi code, và để khôi phục nếu migration sai.

## 2. Nội dung snapshot

```text
rule-logic-baseline-20261124/
├── README.md
├── MANIFEST_SHA256.txt
├── config.json
├── orchestrator/            # evidence, llm, nodes, graph, wazuh client, ioc parser, schemas, playbook/mitre/lolbas providers
├── skills/                  # alert-triage, log-collector, network-analyzer, correlation-analyzer, recon-analyzer
├── scripts/score_case_evidence.py
└── resources/
    ├── playbooks/           # 37 YAML investigation/detection playbooks
    ├── wazuh_local_rules.xml
    └── knowledge/lolbas_cache.json
```

## 3. Nguyên tắc migration (chưa thực hiện)

1. **Parity test trước:** cùng input phải cho cùng findings/status trước và sau khi chuyển rule.
2. **Chỉ chuyển atomic signature** sang YAML; logic stateful/correlation (auth chain, lineage, dual-use, prioritization, tiering) vẫn ở code.
3. **Không đưa rule ID/MITRE/description vào prompt LLM** khi đánh giá blind.
4. Rule pack phải có provenance, version, positive/negative fixture, suppression.
5. Không vendor toàn bộ SigmaHQ vào repo; core pack nhỏ + pack mở rộng dạng artifact.

## 4. Bảo mật

- `config.json` trong snapshot đã ở trạng thái không chứa credential mặc định (SEC-01).
- Không có `.env`, token, private key hay certificate trong snapshot.
- `resources/knowledge/lolbas_cache.json` chỉ là knowledge cache công khai.
