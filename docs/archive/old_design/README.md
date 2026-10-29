# Kiến Trúc & Thiết Kế Chi Tiết Toàn Bộ Skills Cũ Của SOC Agent
*(Original / Old Design Architecture & Algorithms of SOC Agent Skills)*

- **Thư mục lưu trữ:** `docs/old_design/`
- **Thời gian lập hồ sơ:** 2026-10-27
- **Công cụ thực hiện:** Global Skill `codebase-exploration` (Static AST Scanner & Deep Call Graph Mapping)
- **Tổng số skill được lập tài liệu:** 6 skills (5 runtime skills + 1 ingestion skill)

---

## 🏛️ 1. Bản Đồ Tổng Quan Hệ Thống Skills (Component Map)

Hệ thống `soc-agent` vận hành theo kiến trúc điều tra sự cố nhiều tầng (Multi-Stage Incident Response Pipeline). Mỗi skill đảm nhiệm một vai trò độc lập, được điều phối thông qua các adapter và các node của LangGraph StateGraph:

```mermaid
flowchart TD
    subgraph DataIngestion ["Lớp Tiền Xử Lý (Data Ingestion)"]
        Normalizer["06. telemetry_normalizer<br/>(skills/telemetry_normalizer/)"]
    end

    subgraph RuntimePipeline ["Luồng Điều Tra Thực Thi (Runtime Investigation Pipeline)"]
        direction TB
        Triage["01. alert-triage (Bước 0)<br/>triage_alerts.py"]
        ReconInit["02. recon-analyzer (Bước 1)<br/>analyze_recon.py"]
        
        subgraph ParallelForensics ["Điều Tra Bằng Chứng Song Song (Bước 2)"]
            direction LR
            HostCol["03. log-collector (Bước 2a)<br/>collect_logs.py"]
            NetAna["04. network-analyzer (Bước 2b)<br/>analyze_network.py"]
        end
        
        Correlation["05. correlation-analyzer (Bước 3)<br/>correlation_analyzer.py"]
        ReconPivot["02. recon-analyzer (Bước 4: Pivot Recon)<br/>analyze_recon.py"]
    end

    Normalizer -.->|Cung cấp logs_json| Triage & HostCol & NetAna
    Triage ==>|inferred_entities, timeline| ReconInit
    ReconInit ==> ParallelForensics
    HostCol ==>|host_evidence| Correlation
    NetAna ==>|network_evidence| Correlation
    Correlation ==>|pivot_manifest.json| ReconPivot
```

---

## 📊 2. Ma Trận Vai Trò & Thuật Toán Cốt Lõi Của Từng Skill

| STT | Skill | Vị trí tệp | LOC | Đầu vào chính | Đầu ra chính | Thuật toán cốt lõi |
| :---: | :--- | :--- | :---: | :--- | :--- | :--- |
| **01** | [`alert-triage`](01_alert_triage.md) | `skills/alert-triage/triage_alerts.py` | 229 | `alerts_trigger.json`, `sysmon.json`, `--ioc` | `triage_context.json` | - Reverse Byte-Seek đọc nhanh mốc thời gian file GB<br/>- Frequency Counter suy luận Attacker/Victim<br/>- Time Drift Detection so lệch mốc thời gian |
| **02** | [`recon-analyzer`](02_recon_analyzer.md) | `skills/recon-analyzer/analyze_recon.py`<br/>`skills/recon-analyzer/extract_iocs.py` | 337 | `--ioc`, `reports/*.json` | `recon_result.json`, `pivot_manifest.json` | - Multi-Source OSINT (VirusTotal, AbuseIPDB, ThreatFox)<br/>- Rarity Score & Shannon Entropy<br/>- Balanced 5:5:5 IOC Selection |
| **03** | [`log-collector`](03_log_collector.md) | `skills/log-collector/collect_logs.py` | 236 | `sysmon.json`, `--dest-ip`, `--target-timestamp` | `log_collector_result.json` | - Grep-First streaming filter (`findstr`/`grep`)<br/>- XML Regex extraction cho Sysmon EventData<br/>- UTF-16LE Base64 EncodedCommand decoding |
| **04** | [`network-analyzer`](04_network_analyzer.md) | `skills/network-analyzer/analyze_network.py` | 335 | `network_streams.json`, `--src-ip`, `--target-timestamp` | `network_analyzer_result.json` | - C2 Beaconing Z-Score (IP StdDev vs Global Mean)<br/>- Interquartile Range (IQR) Volume Outlier<br/>- Subdomain Entropy & Symbol Density |
| **05** | [`correlation-analyzer`](05_correlation_analyzer.md) | `skills/correlation-analyzer/correlation_analyzer.py` | 356 | `log_collector_result.json`, `network_analyzer_result.json` | `pivot_manifest.json` | - Algorithmic Baseline Whitelisting (>5% noise filter)<br/>- Cross-Evidence Rules (Process-Network, Dropper-File)<br/>- Quota-Aware Recon Budgeting (Max 12 targets) |
| **06** | [`telemetry_normalizer`](06_telemetry_normalizer.md) | `skills/telemetry_normalizer/normalize_telemetry.py` | 469 | `data/logs_example/` (thô) | `data/logs_json/` (Standard JSON) | - Wazuh Decoders simulation (pfSense, Zeek, Linux SSH)<br/>- Binary EVTX parsing qua `python-evtx`<br/>- Standard JSON Array serialization (`indent=2`) |

---

## 📑 3. Danh Mục Hồ Sơ Thiết Kế Chi Tiết

Mỗi skill được lập hồ sơ kỹ thuật riêng biệt, bóc tách toàn bộ mã giả (pseudocode), tham số dòng lệnh, cấu trúc dữ liệu đầu ra và các điểm giới hạn cần cải tiến:

1. [**Hồ Sơ 01: Sàng Lọc Cảnh Báo (`alert-triage`)**](01_alert_triage.md)
2. [**Hồ Sơ 02: Trinh Sát & Bóc Tách IOC (`recon-analyzer`)**](02_recon_analyzer.md)
3. [**Hồ Sơ 03: Thu Thập Log Máy Chủ (`log-collector`)**](03_log_collector.md)
4. [**Hồ Sơ 04: Phân Tích Bất Thường Giao Thức Mạng (`network-analyzer`)**](04_network_analyzer.md)
5. [**Hồ Sơ 05: So Khớp Chéo & Suy Luận Bằng Chứng (`correlation-analyzer`)**](05_correlation_analyzer.md)
6. [**Hồ Sơ 06: Chuẩn Hóa Telemetry Đa Nguồn (`telemetry_normalizer`)**](06_telemetry_normalizer.md)
