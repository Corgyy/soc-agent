# Detection Rule Pack Schema

> **Trạng thái:** Loader/engine đã có trong `orchestrator/detection_engine.py`, nhưng **mặc định tắt**.
> Bật bằng `DETECTION_ENGINE=1` (hoặc `config.json.detection_engine.enabled=true`) và chọn pack bằng `DETECTION_PACKS=core`.
>
> **Pack tiers:**
> - `core`: chỉ các rule có parity 1:1 với legacy `assess_evidence()` if/else.
> - `candidate`: rule mới (encoded PowerShell, credential dump, auth/file observations) — không nằm trong parity baseline.
> - `lab`: rule theo Wazuh rule ID của lab, provenance `lab`.
>
> Khi engine tắt, `assess_evidence()` chạy đường legacy như trước.
> Nếu pack lỗi/thiếu khi engine đang bật, engine **fail-open**: ghi warning và tự rơi về legacy cho ca đó, không làm sập điều tra.

## 1. Rule fields

| Field | Bắt buộc | Ý nghĩa |
|---|---:|---|
| `id` | Có | ID duy nhất, ví dụ `DET-NMAP-SCAN` |
| `version` | Có | Phiên bản rule |
| `provenance` | Có | `project`, `lab`, `sigma`, `wazuh-default` |
| `enabled` | Có | Bật/tắt rule |
| `source` | Có | `process`, `network`, `auth`, `file`, `any` |
| `priority` | Không | Số lớn hơn = ưu tiên cao hơn |
| `description` | Có | Mô tả ngắn |
| `match` | Có* | Điều kiện boolean (`all`/`any`/`none`) |
| `stateful` | Có* | Rule cần state/aggregation; engine code xử lý |
| `finding` | Có | Kết quả khi match |
| `tags` | Không | Tag lọc/evaluation |

\* Mỗi rule phải có **một trong** `match` hoặc `stateful`.

## 2. Condition

```yaml
- field: command_line
  contains: nmap
- field: rule_id
  in: ["100100", "100130"]
- field: command_line
  regex: 'nmap(\.exe)?\s+-V\b'
- field: target_filename
  exists: true
```

- `field`: đường dẫn tới trường event đã chuẩn hóa, ví dụ `command_line`, `image`, `parent_image`, `full_log`, `url`, `http_text`, `rule_id`, `rule_groups`, `event_id`, `target_filename`, `target_object`, `user`, `source_ip`, `dest_ip`, `dest_port`, `protocol`.
- **Tên field phải nằm trong danh sách `KNOWN_FIELDS`** của engine; gõ sai sẽ báo `DetectionPackError` ngay khi load thay vì âm thầm không bao giờ match.
- Operators: `contains`, `equals`, `in`, `regex`, `exists`.
- Mặc định **không phân biệt hoa/thường**; đặt `case_sensitive: true` nếu cần.
- Regex bị giới hạn độ dài và phải compile được; không hỗ trợ code/`eval`.

## 3. Finding

```yaml
finding:
  kind: network_service_discovery
  technique: T1046
  status: suspicious
  detail: "Nmap scan flags observed"
  dual_use: false
```

`status`: `observed`, `informational`, `suspicious`, `critical`.
`dual_use: true` đánh dấu hành vi quản trị hợp lệ nhưng cần ngữ cảnh; guard trong code có thể hạ severity khi không có bằng chứng mạnh khác.

`detail_template` (không bắt buộc): thay `detail` tĩnh bằng bằng chứng cụ thể của event, ví dụ:

```yaml
finding:
  kind: signed_binary_script_execution
  detail_template: "{image}: {command_line}"
```

Placeholder được phép: `command_line`, `decoded_command`, `effective_command_line` (decoded nếu có, ngược lại command line), `image`, `parent_image`, `url`. Engine thay bằng giá trị event; field thiếu → chuỗi rỗng. Dùng template cho rule có parity với legacy để báo cáo giữ nguyên command line thay vì câu mô tả chung.

## 4. Stateful rules

Các rule cần cửa sổ thời gian/chuỗi sự kiện không nằm trong matcher tĩnh:

```yaml
stateful:
  detector: auth_failure_success_chain
  window_seconds: 900
  min_failures: 3
```

Engine tương lai sẽ gọi detector code tương ứng; rule pack chỉ khai báo tham số.

## 5. Fixtures

`fixtures/core_cases.yaml` và `fixtures/lab_cases.yaml` chứa positive + negative cho từng rule. Fixture dùng TEST-NET (`192.0.2.0/24`, `198.51.100.0/24`) và không chứa evidence ID thật.

## 6. Suppressions (`suppressions.yaml`)

Policy giảm nhẹ finding dual-use theo SIEM rule id, áp dụng khi `DETECTION_ENGINE=1`:

```yaml
suppressions:
  - id: SUP-LAB-BACKUP
    enabled: true                 # tùy chọn, mặc định true
    action: downgrade_status      # hiện chỉ hỗ trợ action này
    status: observed              # status đích
    when_rule_ids: ["100105"]     # rule.id của SIEM gắn trong alert
    downgrade_findings: [file_transfer_command]
    unless_any_kind: [signed_binary_script_execution, credential_dumping]
    reason: "..."
```

- Matching cần đúng `siem_rule_id` của finding + kind trong `downgrade_findings`.
- Bỏ qua nếu bất kỳ kind trong `unless_any_kind` đang ở `suspicious`/`critical` trong cùng ca.
- Khi áp dụng: finding bị đổi status, gắn `suppression_id`/`suppression_reason`, và `assessment.suppressions_applied` liệt kê policy đã dùng.
- Suppression chạy **trước** dual-use guard để giữ dấu vết policy; guard hiện tại vẫn giữ nguyên làm lớp dự phòng.
- Policy lỗi/không đọc được → warning, ca điều tra vẫn chạy (fail-open).

## 7. Không nằm trong pack

- Auth chain/lineage/port-scan fan-out thực thi: code (stateful engine).
- Dual-use authorization guard tổng quát: code (`_DUAL_USE_KINDS`); suppression là lớp policy theo rule id.
- LLM prompt/guardrail: `llm.py`.
- Wazuh query construction: `wazuh_api_client.py`.
