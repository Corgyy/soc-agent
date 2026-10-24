import os
import json
from typing import Optional, Dict, Any
from dotenv import load_dotenv

load_dotenv()

def get_deepseek_llm():
    """
    Khởi tạo ChatOpenAI client kết nối tới API DeepSeek.
    Sử dụng model deepseek-chat hoặc deepseek-reasoner thông qua OpenAI SDK tương thích.
    """
    api_key = os.getenv("DEEPSEEK_API_KEY") or os.getenv("OPENAI_API_KEY")
    if not api_key or api_key.strip() == "":
        return None
    
    base_url = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
    model_name = os.getenv("DEEPSEEK_MODEL", "deepseek-chat")
    
    try:
        from langchain_openai import ChatOpenAI
        return ChatOpenAI(
            model=model_name,
            openai_api_key=api_key,
            openai_api_base=base_url,
            temperature=0.2,
            timeout=90
        )
    except Exception as e:
        print(f"[LLM] Không thể khởi tạo ChatOpenAI cho DeepSeek: {e}")
        return None

def generate_ai_analysis(
    ioc: str,
    attacker_ip: str,
    victim_ip: str,
    target_timestamp: str,
    triage_data: Dict[str, Any],
    recon_data: Dict[str, Any],
    log_data: Dict[str, Any],
    net_data: Dict[str, Any],
    manifest_data: Dict[str, Any],
    pivot_summary: Dict[str, Any]
) -> Optional[str]:
    """
    Sử dụng LLM DeepSeek để phân tích toàn bộ chuỗi bằng chứng thu thập được,
    sinh ra đánh giá chuyên sâu chuẩn SOC Tier-2/3 bao gồm:
    1. Nhận định nguyên nhân gốc rễ (Root Cause Analysis).
    2. Ánh xạ MITRE ATT&CK chiến thuật & kỹ thuật kèm bằng chứng.
    3. Khuyến nghị ứng phó sự cố (Containment, Eradication, Recovery).
    """
    llm = get_deepseek_llm()
    if not llm:
        return None
    
    # Trích xuất dữ liệu tóm lược quan trọng nhất để đưa vào Prompt (tránh quá tải token)
    top_signatures = [s.get("signature") for s in triage_data.get("top_signatures", [])[:5]]
    vt_stats = recon_data.get("sources", {}).get("virustotal", {})
    abuse_stats = recon_data.get("sources", {}).get("abuseipdb", {})
    
    suspicious_procs = []
    for p in log_data.get("suspicious_processes", [])[:8]:
        item = f"- Image: {p.get('image')} | Cmd: {p.get('command_line')}"
        if p.get("decoded_command"):
            item += f" | Decoded: {p.get('decoded_command')}"
        suspicious_procs.append(item)
        
    suspicious_uris = [
        f"- URI: {u.get('uri')} (Count: {u.get('count')})"
        for u in net_data.get("suspicious_uris", [])[:6]
    ]
    
    pivot_iocs = pivot_summary.get("malicious_iocs_found", [])[:10]
    
    prompt = f"""Bạn là Chuyên gia Điều tra Sự cố An ninh Mạng cấp cao (Lead SOC Incident Responder & Threat Hunter).
Hãy phân tích hồ sơ vụ việc điều tra từ hệ thống Multi-Agent dưới đây và viết phần ĐÁNH GIÁ CHUYÊN SÂU & KHUYẾN NGHỊ ỨNG PHÓ (bằng tiếng Việt chuẩn văn phong an ninh thông tin):

### 1. THÔNG TIN MỤC TIÊU & NGỮ CẢNH:
- Target IOC: {ioc}
- Attacker IP: {attacker_ip}
- Victim IP: {victim_ip}
- Mốc thời gian phát hiện: {target_timestamp}

### 2. DỮ LIỆU TÌNH BÁO MỐI ĐE DỌA (THREAT INTEL):
- VirusTotal: {vt_stats.get('malicious_count', 0)} engines gắn cờ độc hại (Reputation: {vt_stats.get('reputation', 0)})
- AbuseIPDB: Điểm tự tin độc hại {abuse_stats.get('abuse_score', 0)}%
- Cảnh báo Suricata tiêu biểu: {json.dumps(top_signatures, ensure_ascii=False)}

### 3. BẰNG CHỨNG HỆ THỐNG HOST (SYSMON):
{chr(10).join(suspicious_procs) if suspicious_procs else 'Không ghi nhận tiến trình dị thường.'}

### 4. BẰNG CHỨNG MẠNG (NETWORK STREAMS):
{chr(10).join(suspicious_uris) if suspicious_uris else 'Không ghi nhận URI dị thường.'}

### 5. KẾT QUẢ PIVOT & TƯƠNG QUAN:
- Các IOC mở rộng phát hiện độc hại: {json.dumps(pivot_iocs, ensure_ascii=False)}

---
YÊU CẦU ĐẦU RA (Định dạng Markdown):
1. **NHẬN ĐỊNH CỦA CHUYÊN GIA AI (AI EXECUTIVE ASSESSMENT)**: Tóm tắt kịch bản tấn công, mức độ nghiêm trọng và đánh giá mục đích của đối thủ (Impact & Attacker Intent).
2. **CHIẾN THUẬT & KỸ THUẬT MITRE ATT&CK (EVIDENCE MAPPING)**: Bảng đối chiếu Tactic -> Technique ID -> Tên kỹ thuật -> Bằng chứng cụ thể tìm thấy trong log.
3. **KẾ HOẠCH KHẮC PHỤC & ỨNG PHÓ KHẨN CẤP (REMEDIATION & CONTAINMENT SOP)**:
   - Cách ly tức thời (Immediate Containment): Chặn IP/Port, cô lập Host.
   - Xóa bỏ triệt để (Eradication): Diệt tiến trình, thu hồi file mã độc.
   - Khôi phục & Giám sát tăng cường (Recovery & Post-Incident Monitoring).

Hãy trình bày súc tích, chuyên nghiệp và có căn cứ trực tiếp từ các bằng chứng trên.
"""
    try:
        from langchain_core.messages import SystemMessage, HumanMessage
        messages = [
            SystemMessage(content="Bạn là Chuyên gia SOC L3 / Incident Responder hàng đầu, phân tích bằng chứng chính xác và chuyên nghiệp."),
            HumanMessage(content=prompt)
        ]
        response = llm.invoke(messages)
        return response.content
    except Exception as e:
        print(f"[LLM] Lỗi khi gọi DeepSeek API: {e}")
        return None
