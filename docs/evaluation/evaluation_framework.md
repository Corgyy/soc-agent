# Khung Tiêu Chí Đánh Giá Năng Lực AI Agent (Evaluation Scorecard & Metrics)

> **Tài liệu thuộc phân vùng:** `docs/evaluation/`  
> **Căn cứ khoa học:** Luận văn tốt nghiệp `baocao/Nhom3.docx` (Mục 2.6.2, 2.6.3 & 3.3).  
> **Tài liệu đối soát trực tiếp:** [baocao/ground-truth.md](file:///C:/Users/mcbao/Desktop/baocao/ground-truth.md).

---

## 1. Bốn Trụ Cột Đánh Giá Định Lượng & Định Tính

Chất lượng điều tra tự động của AI Agent được lượng hóa thông qua 4 trụ cột toán học và thực nghiệm chuẩn:

### Trụ cột 1: Tốc độ và Hiệu quả Thời gian (Latency & Time Efficiency)
* **Thời gian sàng lọc cảnh báo ($T_{triage}$):**  
  Đo lường thời gian từ khi nạp log đầu vào đến khi xác định xong các thực thể chính ($T_{triage} \le 5.0$ giây).
* **Thời gian điều tra tự động toàn diện ($T_{investigate}$):**  
  Tổng thời gian Agent duyệt StateGraph, tương quan viễn trắc và sinh báo cáo ($T_{investigate} \le 60.0$ giây).
* **Hệ số tăng tốc (Speedup Factor $S$):**
  $$S = \frac{T_{Manual}}{T_{Agent}}$$
  *(Trong đó thời gian điều tra thủ công của chuyên viên SOC L1/L2 trung bình từ 15 – 20 phút = 900 – 1200 giây. Hệ số $S$ kỳ vọng đạt từ 20x – 30x).*

---

### Trụ cột 2: Độ chính xác và Độ đầy đủ của Bằng chứng (Accuracy & Evidence Completeness)
* **Precision của IOCs ($P$):**
  $$P = \frac{TP}{TP + FP}$$
  *Tiêu chuẩn Đạt:* $P \ge 90\%$. Không được nhận định sai kẻ tấn công thành nạn nhân (đặc biệt trong mạng nội bộ RFC1918).
* **Recall của IOCs ($R$):**
  $$R = \frac{TP}{TP + FN}$$
  *Tiêu chuẩn Đạt:* $R \ge 85\%$. Bắt buộc phải phát hiện đầy đủ cả 2 mục tiêu: máy Windows `10.10.40.10` và máy Linux `10.10.20.11`, cùng các cổng dịch vụ then chốt (`4444`, `9999`, `2222`, `22`).
* **F1-Score ($F1$):**
  $$F_1 = 2 \cdot \frac{P \cdot R}{P + R} \ge 88\%$$

---

### Trụ cột 3: Tính Minh Bạch, Chuỗi Kiểm Chứng & Triệt Tiêu Ảo Giác (Zero-Hallucination)
* **Tỷ lệ Chuỗi kiểm chứng (Verification Chain Rate $R_{verif}$):**
  $$R_{verif} = \frac{N_{verified\_claims}}{N_{total\_claims}} \times 100\%$$
  *Tiêu chuẩn Đạt:* $R_{verif} = 100\%$. Mọi nhận định về IP, tiến trình độc hại, lệnh cmd, tệp nhạy cảm bắt buộc phải gắn kèm bản ghi Log ID hoặc Rule ID có thật trong log Wazuh.
* **Tỷ lệ Ảo giác (Hallucination Rate $R_{halluc}$):**
  $$R_{halluc} = \frac{N_{fake\_entities}}{N_{total\_entities}} \times 100\%$$
  *Tiêu chuẩn Đạt:* $R_{halluc} = 0\%$. Tuyệt đối không tự suy diễn các IP internet bên ngoài không có trong log làm kẻ tấn công.

---

### Trụ cột 4: Hiệu Quả Tài Nguyên & Chi Phí (Cost & Computational Efficiency)
* **Chi phí Token LLM:**  
  Đo lường tổng số token Prompt và Completion tiêu thụ qua LangSmith. Mức tiêu thụ tối ưu: $< 8.000$ tokens/ca điều tra (chi phí $\approx \$0.002$ USD khi dùng DeepSeek-V3).
* **Tỷ lệ giảm tải Case-First Cache ($R_{cache}$):**
  $$R_{cache} = \frac{Q_{cache}}{Q_{total}} \times 100\% \ge 80\%$$
  Đo lường tỷ lệ các bước Playbook tái sử dụng bộ nhớ sự cố thay vì gửi lại truy vấn lặp gây nghẽn máy chủ SIEM.
