---
name: wazuh-query-generator
description: Safely generates validated, schema-constrained OpenSearch DSL queries for Wazuh SIEM telemetry (Host, Network, File, Auth). Use whenever querying Wazuh Indexer without syntax errors or field hallucination.
---

# Wazuh Query Generator Skill

## Overview
Engine sinh câu truy vấn OpenSearch DSL an toàn cho SIEM Wazuh dựa trên cơ chế **Schema-Constrained Slot-Filling**. 
Thay vì để LLM tự do sinh JSON DSL dễ bị ảo giác tên trường (Field Hallucination) hoặc lỗi cú pháp, công cụ này ánh xạ các tham số thực thể chuẩn sang các trường OpenSearch thực tế của Wazuh (`data.win.eventdata.*`, `data.srcip`, v.v.).

## Cấu trúc Thư mục
```text
skills/wazuh-query-generator/
├── SKILL.md
├── resources/
│   └── schema_dictionary.json
└── scripts/
    ├── __init__.py
    ├── dsl_builder.py
    └── time_window.py
```

## Các tính năng chính
1. **Schema-Constrained Mapping:** Ánh xạ tự động từ các slot nghiệp vụ (`image`, `command_line`, `parent_image`, `user`, `dest_ip`) sang trường log chuẩn Wazuh.
2. **Dynamic Time Windowing:** Tự động tính toán mốc `gte` và `lte` ISO 8601 quanh thời điểm xảy ra sự cố.
3. **Query Injection Sanitization:** Làm sạch giá trị đầu vào chống các tấn công can thiệp cú pháp OpenSearch.
4. **Case-First Retrieval Support:** Tích hợp kiểm tra `queries_history` để tái sử dụng kết quả đã truy vấn, tránh gửi request trùng lặp gây quá tải SIEM Indexer.

## Trạng thái tích hợp Production
- `build_wazuh_query` + `SCHEMA_DICT`: được dùng bởi Web query engine (`orchestrator/web_api.py`, `web_query.py`, `web_query_agent.py`).
- `check_case_first`/`calculate_time_window`: public utility APIs, được kiểm thử trong `tests/test_adaptive_graph.py`; investigation graph hiện dùng `evidence.py`/`WazuhLiveClient` và không gọi trực tiếp.
