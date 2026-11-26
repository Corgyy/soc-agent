import os
import json
import time
import contextlib
import contextvars
import threading
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

# =============================================================================
# TÍCH HỢP TRACEABLE TỪ LANGSMITH (DEGRADE AN TOÀN NẾU OFFLINE)
# =============================================================================
try:
    from langsmith import traceable
except Exception:
    def traceable(*args, **kwargs):  # type: ignore
        def decorator(func):
            return func
        return decorator

# =============================================================================
# KHỐI NƠ-RON TRUNG LẬP (NEURAL COGNITIVE CORE)
# =============================================================================
try:
    from langchain_openai import ChatOpenAI

    class LLMBrain(ChatOpenAI):
        """
        Khối nơ-ron nhận thức trung lập (Neural Cognitive Core) cho SOC-Agent.
        Ẩn danh hóa nhà cung cấp LLM, chuẩn hóa tên hiển thị trên Trace / Run Tree thành 'LLMBrain'.
        """
        def __init__(self, *args, **kwargs):
            kwargs["name"] = "LLMBrain"
            super().__init__(*args, **kwargs)

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            started = time.perf_counter()
            details = {"model": self.model_name, "model_run_id": str(run_manager.run_id) if run_manager else None,
                       "input_characters": sum(len(str(message.content)) for message in messages),
                       "retry_attempts": None, "actual_cost": None}
            try:
                result = super()._generate(messages, stop=stop, run_manager=run_manager, **kwargs)
                details["provider_usage"] = (result.llm_output or {}).get("token_usage")
                details["response_model"] = (result.llm_output or {}).get("model_name")
                details["message_usage"] = [getattr(g.message, "usage_metadata", None) for g in result.generations]
                debugger.record_timeline_event("model_usage", "LLMBrain", "Model response", "Existing provider invocation",
                                               duration_ms=(time.perf_counter()-started)*1000, details=details)
                return result
            except Exception as exc:
                details.update(error_type=type(exc).__name__, http_status=getattr(exc, "status_code", None))
                debugger.record_timeline_event("model_usage", "LLMBrain", "Model error", "Existing provider invocation",
                                               duration_ms=(time.perf_counter()-started)*1000, status="ERROR", details=details)
                raise

        @property
        def _llm_type(self) -> str:
            return "LLMBrain"

        @classmethod
        def is_lc_serializable(cls) -> bool:
            return True
except Exception:
    class LLMBrain:  # type: ignore
        """Dummy fallback khi môi trường thiếu thư viện langchain_openai."""
        def __init__(self, *args, **kwargs):
            pass

        def invoke(self, *args, **kwargs):
            raise NotImplementedError("Thư viện langchain_openai chưa được cài đặt trong môi trường này.")

# =============================================================================
# TRÌNH ĐIỀU PHỐI KIỂM TOÁN VÀ DEBUG CHO CHUYÊN VIÊN SOC (ANALYST DEBUGGER)
# =============================================================================
class AnalystDebugger:
    """
    Bộ theo dõi và giải trình kiểm toán độc lập cho SOC-Agent (Explainable AI / XAI):
    1. Dòng thời gian thực thi hợp nhất tuần tự (Unified Chronological Timeline).
    2. Theo dõi mọi tệp tin được đọc/ghi (File Access Audit).
    3. Theo dõi mọi Skill/công cụ được kích hoạt kèm thời gian thực (Skill Execution Audit).
    4. Theo dõi chuỗi nhận thức và suy luận của LLMBrain (Cognitive CoT Reasoning).
    5. Minh bạch hóa quyết định phân nhánh của các Router trong StateGraph.
    6. Tự động xuất báo cáo Markdown và JSON cho chuyên viên SOC.
    """
    def __init__(self):
        self.timeline_events: List[Dict[str, Any]] = []
        self.file_access_log: List[Dict[str, Any]] = []
        self.skill_execution_log: List[Dict[str, Any]] = []
        self.cognitive_reasoning_log: List[Dict[str, Any]] = []
        self.code_execution_facts: List[Dict[str, Any]] = []
        self.siem_query_log: List[Dict[str, Any]] = []
        self.start_time = datetime.now(timezone.utc)

    def reset(self):
        """Khởi tạo lại trạng thái log cho phiên điều tra mới."""
        self.timeline_events.clear()
        self.file_access_log.clear()
        self.skill_execution_log.clear()
        self.cognitive_reasoning_log.clear()
        self.code_execution_facts.clear()
        self.siem_query_log.clear()
        self.start_time = datetime.now(timezone.utc)

    def record_timeline_event(
        self,
        event_type: str,
        actor: str,
        action: str,
        intent: str,
        duration_ms: float = 0.0,
        status: str = "SUCCESS",
        result_summary: str = "",
        details: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Ghi nhận một sự kiện vào trục thời gian đơn nhất tuần tự."""
        step_num = len(self.timeline_events) + 1
        now_str = datetime.now(timezone.utc).strftime("%H:%M:%S.%f")[:-3] + " UTC"
        entry = {
            "step": step_num,
            "timestamp": now_str,
            "iso_timestamp": str(datetime.now(timezone.utc)),
            "event_type": event_type,
            "actor": actor,
            "action": action,
            "intent": intent,
            "duration_ms": round(duration_ms, 2),
            "status": status,
            "result_summary": result_summary,
            "details": details or {}
        }
        self.timeline_events.append(entry)
        return entry

    @traceable(run_type="tool", name="file_access")
    def record_file_access(
        self,
        file_path: str,
        operation: str = "READ",
        reason: str = "",
        actor: str = "agent",
        duration_ms: float = 0.0,
        details: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Ghi nhận hành vi đọc/ghi tệp tin."""
        if not file_path:
            return {}
        
        size_bytes = 0
        exists = os.path.exists(file_path)
        if exists:
            try:
                size_bytes = os.path.getsize(file_path)
            except Exception:
                size_bytes = 0

        clean_path = str(file_path).replace("\\", "/")
        base_name = os.path.basename(clean_path)
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            "iso_timestamp": str(datetime.now(timezone.utc)),
            "file_path": clean_path,
            "operation": operation.upper(),
            "reason": reason or f"Thao tác {operation} tệp dữ liệu phục vụ điều tra",
            "exists": exists,
            "size_bytes": size_bytes,
            "details": details or {}
        }
        self.file_access_log.append(entry)

        # Đồng bộ vào Unified Timeline
        sz_label = f"{size_bytes:,} B" if size_bytes > 0 else ("Exists" if exists else "New/Missing")
        self.record_timeline_event(
            event_type=f"FILE_{operation.upper()}",
            actor=actor,
            action=f"{operation.upper()} `{base_name}`",
            intent=reason,
            duration_ms=duration_ms,
            status="SUCCESS" if exists or operation.upper() == "WRITE" else "WARNING",
            result_summary=f"Dung lượng: {sz_label}",
            details={"file_path": clean_path, "size_bytes": size_bytes}
        )
        return {
            "file": clean_path,
            "operation": operation.upper(),
            "size_bytes": size_bytes,
            "reason": reason,
            "actor": actor
        }

    @traceable(run_type="tool", name="skill_execution")
    def record_skill_execution(
        self,
        skill_name: str,
        command: str = "",
        reason: str = "",
        exit_code: int = 0,
        duration_ms: float = 0.0,
        output_path: Optional[str] = None,
        result_summary: str = ""
    ) -> Dict[str, Any]:
        """Ghi nhận việc kích hoạt một kỹ năng (Skill) hoặc công cụ ngoại vi."""
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            "iso_timestamp": str(datetime.now(timezone.utc)),
            "skill_name": skill_name,
            "command": command,
            "reason": reason or f"Kích hoạt kỹ năng {skill_name} xử lý dữ liệu điều tra",
            "exit_code": exit_code,
            "status": "SUCCESS" if exit_code == 0 else "ERROR",
            "duration_ms": round(duration_ms, 2),
            "output_path": str(output_path).replace("\\", "/") if output_path else None
        }
        self.skill_execution_log.append(entry)

        # Đồng bộ vào Unified Timeline
        res_text = result_summary or ("Thực thi thành công" if exit_code == 0 else f"Lỗi (Exit {exit_code})")
        self.record_timeline_event(
            event_type="SKILL_EXEC",
            actor=skill_name,
            action=f"Kích hoạt `{skill_name}`",
            intent=reason,
            duration_ms=duration_ms,
            status="SUCCESS" if exit_code == 0 else "ERROR",
            result_summary=res_text,
            details={"command": command, "output_path": output_path, "exit_code": exit_code}
        )
        return {
            "skill": skill_name,
            "command": command,
            "duration_ms": duration_ms,
            "exit_code": exit_code,
            "status": "SUCCESS" if exit_code == 0 else "ERROR",
            "summary": res_text
        }

    @traceable(run_type="chain", name="cognitive_reasoning")
    def record_reasoning_step(
        self,
        phase: str,
        step_name: str,
        intent: str,
        prompt: Optional[str] = None,
        response: Optional[str] = None,
        verdict: Optional[str] = None,
        action: Optional[str] = None,
        rationale: Optional[str] = None,
        provider: str = "LLMBrain",
        duration_ms: float = 0.0
    ) -> Dict[str, Any]:
        """Ghi nhận một bước tư duy và suy luận của LLMBrain."""
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            "iso_timestamp": str(datetime.now(timezone.utc)),
            "phase": phase,
            "step_name": step_name,
            "provider": provider,
            "intent": intent,
            "verdict": verdict,
            "action": action,
            "rationale": rationale or intent,
            "prompt": prompt,
            "response": response
        }
        self.cognitive_reasoning_log.append(entry)

        # Đồng bộ vào Unified Timeline
        v_summary = f"Phán quyết: {verdict}" if verdict else "Sinh giả thuyết thành công"
        if action:
            v_summary += f" -> {action}"
        self.record_timeline_event(
            event_type="LLM_REASONING",
            actor=provider,
            action=f"{phase} ({step_name})",
            intent=intent,
            duration_ms=duration_ms,
            status="SUCCESS",
            result_summary=v_summary,
            details={"rationale": rationale, "verdict": verdict, "action": action}
        )
        return {
            "phase": phase,
            "step": step_name,
            "verdict": verdict,
            "action": action,
            "rationale": rationale or intent
        }

    @traceable(run_type="chain", name="router_decision")
    def record_router_decision(
        self,
        router_name: str,
        decision: str,
        reason: str,
        criteria: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Ghi nhận một quyết định phân nhánh (Conditional Edge) của Router."""
        self.record_timeline_event(
            event_type="ROUTER_BRANCH",
            actor=router_name,
            action=f"Rẽ nhánh -> `{decision}`",
            intent=reason,
            duration_ms=1.0,
            status="SUCCESS",
            result_summary=f"Chọn lộ trình: {decision}",
            details=criteria or {}
        )
        return {
            "router": router_name,
            "decision": decision,
            "reason": reason,
            "criteria": criteria or {}
        }

    def record_code_execution_fact(
        self,
        phase: str,
        file_path: str,
        func_name: str,
        line_range: str,
        intent: str,
        docstring: str = ""
    ) -> Dict[str, Any]:
        """Ghi nhận một điểm thực thi mã nguồn phục vụ kiểm toán kiến trúc."""
        entry = {
            "phase": phase,
            "file": str(file_path).replace("\\", "/"),
            "func": func_name,
            "lines": line_range,
            "intent": intent,
            "docstring": docstring or "Không có docstring mô tả.",
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
        }
        self.code_execution_facts.append(entry)
        return entry

    @traceable(run_type="tool", name="siem_query")
    def record_siem_query(
        self,
        endpoint: str,
        method: str = "GET",
        query_filter: str = "",
        doc_count: int = 0,
        duration_ms: float = 0.0,
        actor: str = "WazuhClient"
    ) -> Dict[str, Any]:
        """Ghi nhận một truy vấn SIEM REST API vào vết kiểm toán."""
        clean_endpoint = str(endpoint).replace("\\", "/")
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            "iso_timestamp": str(datetime.now(timezone.utc)),
            "endpoint": clean_endpoint,
            "method": method.upper(),
            "query_filter": query_filter,
            "doc_count": doc_count,
            "duration_ms": round(duration_ms, 2),
            "actor": actor
        }
        self.siem_query_log.append(entry)
        self.record_timeline_event(
            event_type="SIEM_QUERY",
            actor=actor,
            action=f"{method.upper()} `{os.path.basename(clean_endpoint) or clean_endpoint}`",
            intent=f"Truy vấn SIEM tìm kiếm sự kiện: {query_filter[:60]}..." if query_filter else f"Truy vấn SIEM {clean_endpoint}",
            duration_ms=duration_ms,
            status="SUCCESS",
            result_summary=f"Khớp {doc_count:,} bản ghi",
            details={"endpoint": clean_endpoint, "doc_count": doc_count, "filter": query_filter}
        )
        return entry

    def export_architecture_audit_report(self, output_dir: str = "./reports", ioc: str = "UNKNOWN") -> str:
        """
        Xuất báo cáo kiểm toán kiến trúc mã nguồn chi tiết (EXECUTION_ARCHITECTURE_AUDIT.md).
        Hoàn toàn tất định (100% deterministic), không phụ thuộc vào LLM, không bao giờ bịa đặt.
        """
        os.makedirs(output_dir, exist_ok=True)
        report_path = os.path.join(output_dir, "EXECUTION_ARCHITECTURE_AUDIT.md")
        
        md_lines = [
            "# BÁO CÁO KIỂM TOÁN KIẾN TRÚC MÃ NGUỒN & ĐIỂM THỰC THI (EXECUTION ARCHITECTURE AUDIT)",
            f"**Đối tượng điều tra (Target IOC):** `{ioc}`  ",
            f"**Thời gian trích xuất:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            "**Cơ chế quan sát:** Python `inspect` Reflection & Deterministic Fact Sheet (Zero-Hallucination)  ",
            "",
            "---",
            "",
            "## 1. TỔNG QUAN CÁC ĐIỂM THỰC THI MÃ NGUỒN THEO GIAI ĐOẠN",
            "Bảng tổng hợp chi tiết từng tệp tin, dải dòng code, hàm nghiệp vụ và mục đích vận hành:",
            ""
        ]

        # Gom nhóm facts theo phase
        phases: Dict[str, List[Dict[str, Any]]] = {}
        for fact in self.code_execution_facts:
            phases.setdefault(fact["phase"], []).append(fact)

        if not phases:
            md_lines.append("> [!NOTE]\n> Chưa có điểm thực thi mã nguồn nào được ghi nhận qua Decorator `@audit_step`.\n")
        else:
            for phase_name, facts in phases.items():
                md_lines.append(f"### {phase_name}")
                md_lines.append("| Tác vụ / Hàm | Tệp tin mã nguồn | Dải dòng code | Mục đích nghiệp vụ & Hành vi |")
                md_lines.append("| :--- | :--- | :--- | :--- |")
                for f in facts:
                    clean_file = f['file'].replace('\\', '/')
                    doc_short = f['docstring'].strip().split("\n")[0] if f['docstring'] else "Không có mô tả"
                    intent_txt = f"{f['intent']}. *({doc_short})*".replace("|", "\\|")
                    md_lines.append(f"| `{f['func']}()` | `{clean_file}` | **{f['lines']}** | {intent_txt} |")
                md_lines.append("")

        md_lines.extend([
            "---",
            "",
            "## 2. NHẬT KÝ TRUY VẤN SIEM API (SIEM QUERY AUDIT)",
            "Danh sách các yêu cầu truy vấn đến Wazuh Indexer / Manager trong quá trình điều tra:",
            ""
        ])

        if not self.siem_query_log:
            md_lines.append("> [!NOTE]\n> Không có truy vấn SIEM REST API nào phát sinh (Chế độ Dataset Offline hoặc không có kết nối Live).\n")
        else:
            md_lines.append("| Thời gian (UTC) | Phương thức | Endpoint | Bộ lọc / Điều kiện | Số bản ghi | Độ trễ |")
            md_lines.append("| :---: | :---: | :--- | :--- | :---: | :---: |")
            for q in self.siem_query_log:
                f_txt = q['query_filter'].replace("|", "\\|") if q['query_filter'] else "-"
                md_lines.append(f"| `{q['timestamp']}` | **{q['method']}** | `{q['endpoint']}` | `{f_txt}` | {q['doc_count']:,} | {q['duration_ms']:.1f}ms |")
            md_lines.append("")

        md_lines.extend([
            "---",
            "*(Báo cáo được khởi tạo tự động bởi `AnalystDebugger.export_architecture_audit_report`)*"
        ])

        content = "\n".join(md_lines)
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(content)

        self.record_file_access(report_path, "WRITE", "Lưu báo cáo kiểm toán kiến trúc mã nguồn tất định EXECUTION_ARCHITECTURE_AUDIT.md", actor="AnalystDebugger")
        return report_path

    def export_debug_reports(self, output_dir: str = "./reports", ioc: str = "UNKNOWN") -> Dict[str, str]:
        """
        Xuất toàn bộ dữ liệu kiểm toán thành 3 định dạng:
        1. JSON có cấu trúc: soc_analyst_debug_trace.json
        2. Bảng Markdown trực quan: ANALYST_EXECUTION_TRACE.md
        3. Báo cáo kiểm toán kiến trúc: EXECUTION_ARCHITECTURE_AUDIT.md
        """
        os.makedirs(output_dir, exist_ok=True)
        json_path = os.path.join(output_dir, "soc_analyst_debug_trace.json")
        md_path = os.path.join(output_dir, "ANALYST_EXECUTION_TRACE.md")
        arch_audit_path = self.export_architecture_audit_report(output_dir=output_dir, ioc=ioc)

        # Ghi nhận 2 file xuất kiểm toán để đồng bộ vào nhật ký và timeline
        self.record_file_access(json_path, "WRITE", "Lưu vết kiểm toán có cấu trúc JSON cho chuyên viên SOC", actor="AnalystDebugger")
        self.record_file_access(md_path, "WRITE", "Lưu báo cáo kiểm toán nhận thức & timeline Markdown cho chuyên viên SOC", actor="AnalystDebugger")

        # 1. Xuất file JSON
        trace_data = {
            "metadata": {
                "generated_at": str(datetime.now(timezone.utc)),
                "target_ioc": ioc,
                "engine": "SOC-Agent Analyst Debugger V2.5 (Timeline Engine)",
                "total_timeline_steps": len(self.timeline_events),
                "total_file_accesses": len(self.file_access_log),
                "total_skills_executed": len(self.skill_execution_log),
                "total_reasoning_steps": len(self.cognitive_reasoning_log),
                "total_code_execution_facts": len(self.code_execution_facts),
                "total_siem_queries": len(self.siem_query_log)
            },
            "timeline": self.timeline_events,
            "file_access_audit": self.file_access_log,
            "skill_execution_audit": self.skill_execution_log,
            "cognitive_reasoning_audit": self.cognitive_reasoning_log,
            "code_execution_facts": self.code_execution_facts,
            "siem_queries": self.siem_query_log
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(trace_data, f, indent=2, ensure_ascii=False)

        # 2. Xuất file Markdown trực quan cho Analyst
        md_lines = [
            "# NHẬT KÝ KIỂM TOÁN THỰC THI & DÒNG THỜI GIAN NHẬN THỨC (ANALYST EXECUTION TRACE)",
            f"**Đối tượng điều tra (Target IOC):** `{ioc}`  ",
            f"**Thời gian trích xuất:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            "**Mục đích:** Cung cấp bức tranh toàn cảnh minh bạch về trình tự thực thi theo thời gian thực (Chronological Timeline), các tệp tin đã truy cập, kỹ năng đã chạy và chuỗi suy luận của SOC-Agent.",
            "",
            "---",
            "",
            "## 1. DÒNG THỜI GIAN THỰC THI TUẦN TỰ (UNIFIED CHRONOLOGICAL TIMELINE)",
            "Theo dõi mạch lạc từng bước Agent thực hiện từ đầu đến cuối theo trình tự nhân quả:",
            "",
            "| Bước (#) | Thời gian (UTC) | Loại sự kiện | Tác nhân (Actor) | Hành động thực hiện | Ý đồ & Lý do nghiệp vụ | Thời gian | Kết quả / Bằng chứng |",
            "| :---: | :---: | :---: | :--- | :--- | :--- | :---: | :--- |"
        ]

        if not self.timeline_events:
            md_lines.append("| - | - | - | - | Không có sự kiện nào được ghi nhận | - | - | - |")
        else:
            for ev in self.timeline_events:
                dur_str = f"{ev['duration_ms']:.1f}ms" if ev['duration_ms'] > 0 else "<1ms"
                res_txt = ev['result_summary'].replace("|", "\\|")
                intent_txt = ev['intent'].replace("|", "\\|")
                action_txt = ev['action'].replace("|", "\\|")
                md_lines.append(
                    f"| **#{ev['step']}** | `{ev['timestamp']}` | `{ev['event_type']}` | **{ev['actor']}** | {action_txt} | {intent_txt} | {dur_str} | {res_txt} |"
                )

        md_lines.extend([
            "",
            "---",
            "",
            "## 2. NHẬT KÝ TRUY CẬP TỆP TIN (FILE ACCESS AUDIT)",
            "Liệt kê chi tiết mọi tệp tin mà hệ thống đã đọc hoặc tạo mới kèm lý do chuyên môn:",
            "",
            "| Thời gian | Thao tác | Tệp tin | Mục đích & Lý do nghiệp vụ | Kích thước |",
            "| :--- | :---: | :--- | :--- | :---: |"
        ])

        if not self.file_access_log:
            md_lines.append("| - | - | Không có tệp nào được truy cập | - | - |")
        else:
            for fa in self.file_access_log:
                sz_str = f"{fa['size_bytes']:,} B" if fa['size_bytes'] > 0 else "N/A"
                md_lines.append(
                    f"| {fa['timestamp']} | **{fa['operation']}** | `{os.path.basename(fa['file_path'])}` | {fa['reason']} | {sz_str} |"
                )

        md_lines.extend([
            "",
            "---",
            "",
            "## 3. NHẬT KÝ KÍCH HOẠT KỸ NĂNG & CÔNG CỤ (SKILL EXECUTION AUDIT)",
            "Ghi nhận chi tiết từng kỹ năng đã chạy, tham số dòng lệnh và thời gian đáp ứng thực tế:",
            "",
            "| Thời gian | Kỹ năng (Skill) | Mục đích & Lý do kích hoạt | Lệnh thực thi / Chi tiết | Thời gian thực | Trạng thái |",
            "| :--- | :--- | :--- | :--- | :---: | :---: |"
        ])

        if not self.skill_execution_log:
            md_lines.append("| - | - | Không có kỹ năng nào được gọi | - | - | - |")
        else:
            for sk in self.skill_execution_log:
                cmd_snippet = f"`{sk['command'][:70]}...`" if len(sk['command']) > 70 else f"`{sk['command']}`"
                if not sk['command']:
                    cmd_snippet = "Internal Python Function"
                md_lines.append(
                    f"| {sk['timestamp']} | **`{sk['skill_name']}`** | {sk['reason']} | {cmd_snippet} | {sk['duration_ms']:.1f}ms | `{sk['status']}` |"
                )

        md_lines.extend([
            "",
            "---",
            "",
            "## 4. CHUỖI SUY LUẬN NHẬN THỨC CỦA LLMBrain (COGNITIVE CHAIN OF THOUGHT)",
            "Minh bạch hóa 100% các quyết định của trí tuệ nhân tạo, tiêu chí đánh giá và lý do phán quyết:",
            ""
        ])

        if not self.cognitive_reasoning_log:
            md_lines.append("*(Không ghi nhận bước suy luận nào từ LLMBrain)*\n")
        else:
            for idx, cr in enumerate(self.cognitive_reasoning_log, 1):
                md_lines.append(f"### 4.{idx}. {cr['phase']} - {cr['step_name']} [{cr['provider']}]")
                md_lines.append(f"- **Thời gian:** `{cr['timestamp']}`")
                md_lines.append(f"- **Ý đồ nhận định (Intent):** {cr['intent']}")
                if cr.get("verdict"):
                    md_lines.append(f"- **Phán quyết (Verdict):** `{cr['verdict']}` | **Hành động (Action):** `{cr.get('action', 'N/A')}`")
                if cr.get("rationale"):
                    md_lines.append(f"- **Lý giải chuyên môn (Rationale):** {cr['rationale']}")
                if cr.get("prompt"):
                    prompt_preview = cr['prompt'].strip()
                    md_lines.append("\n<details><summary><b>Xem toàn văn Prompt gửi tới LLMBrain</b></summary>\n")
                    md_lines.append("```text\n" + prompt_preview + "\n```\n</details>\n")
                if cr.get("response"):
                    resp_preview = cr['response'].strip()
                    md_lines.append("\n<details><summary><b>Xem toàn văn phản hồi từ LLMBrain</b></summary>\n")
                    md_lines.append("```json\n" + resp_preview + "\n```\n</details>\n")
                md_lines.append("")

        md_lines.extend([
            "---",
            "*(Báo cáo được khởi tạo tự động bởi module `orchestrator/analyst_debugger.py`)*"
        ])

        with open(md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(md_lines))

        return {"json": json_path, "markdown": md_path, "architecture_audit": arch_audit_path}

# =============================================================================
# PHẠM VI KIỂM TOÁN THEO TỪNG RUN (RUN-SCOPED AUDIT LOGGING)
# Mỗi investigation có một AnalystDebugger riêng, khóa theo output_dir/run_id.
# Proxy `debugger` giữ tương thích với toàn bộ call site cũ.
# =============================================================================
_active_debugger: contextvars.ContextVar[Optional[AnalystDebugger]] = contextvars.ContextVar(
    "soc_active_debugger", default=None
)
_debugger_registry: Dict[str, AnalystDebugger] = {}
_debugger_registry_lock = threading.Lock()


def _debugger_key(key: Any) -> str:
    if not key:
        return "default"
    return os.path.normpath(os.path.abspath(str(key)))


def get_debugger(key: Any = "default") -> AnalystDebugger:
    """Trả về logger riêng cho một run (output_dir/run_id)."""
    normalized = _debugger_key(key)
    with _debugger_registry_lock:
        instance = _debugger_registry.get(normalized)
        if instance is None:
            if len(_debugger_registry) >= 128:
                _debugger_registry.pop(next(iter(_debugger_registry)))
            instance = AnalystDebugger()
            _debugger_registry[normalized] = instance
        return instance


@contextlib.contextmanager
def debugger_scope(key: Any):
    """Kích hoạt logger của đúng run trong suốt một node/router."""
    token = _active_debugger.set(get_debugger(key))
    try:
        yield
    finally:
        _active_debugger.reset(token)


class _DebuggerProxy:
    """Proxy tương thích ngược: mọi method/attribute đi tới logger của run hiện tại."""

    def __getattr__(self, name: str):
        instance = _active_debugger.get() or get_debugger("default")
        return getattr(instance, name)


debugger = _DebuggerProxy()

# =============================================================================
# CÁC HÀM BỌC STREAMING TRỰC TIẾP LÊN LANGSMITH LIVE RUN TREE (@traceable)
# =============================================================================
@traceable(run_type="tool")
def live_trace_file_access(file_path: str, operation: str = "READ", reason: str = "", actor: str = "agent") -> Dict[str, Any]:
    """Stream trực tiếp hành vi đọc/ghi tệp lên LangSmith Cloud Run Tree theo thời gian thực."""
    t0 = time.perf_counter()
    size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
    dur_ms = (time.perf_counter() - t0) * 1000
    debugger.record_file_access(file_path, operation, reason, actor=actor, duration_ms=dur_ms)
    return {"file": file_path, "operation": operation, "size_bytes": size, "reason": reason}

def live_trace_router_decision(router_name: str, decision: str, reason: str, criteria: Optional[Dict[str, Any]] = None) -> str:
    """Stream trực tiếp quyết định rẽ nhánh Router lên LangSmith Cloud Run Tree theo thời gian thực."""
    debugger.record_router_decision(router_name, decision, reason, criteria)
    return decision
