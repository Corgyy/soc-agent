# Quy Tắc Đồng Bộ Tài Liệu Tự Động (Agent Documentation Synchronization Rule)

Tài liệu này là quy tắc bắt buộc (**Mandatory Rule**) áp dụng cho tất cả các AI Agent (Antigravity, Cursor, Claude Code, GitHub Copilot) và nhà phát triển khi thực hiện bất kỳ thay đổi nào trong kho mã nguồn `soc-agent`.

---

## 🎯 1. Nguyên Tắc Cốt Lõi (Core Contract)

1. **Code & Docs Song Hành (No Code Without Docs)**:
   - Mọi thay đổi logic, thêm tính năng, sửa lỗi (bugfix) hoặc thêm chế độ điều tra đều phải được phản ánh ngay vào tài liệu trong cùng một lượt commit/lượt trả lời.
   - Tuyệt đối không để xảy ra tình trạng "viết code xong rồi để tài liệu cập nhật sau".

2. **Cập Nhật Sổ Theo Dõi Tiến Độ (`docs/PROGRESS.md`)**:
   - Khi bắt đầu hoặc hoàn thành một tính năng, Agent **bắt buộc phải cập nhật** vào file [`docs/PROGRESS.md`](../../docs/PROGRESS.md).
   - Ghi rõ: Mã tính năng, Tên chức năng, Trạng thái (`[x] Hoàn thành` / `[-] Đang thực hiện` / `[ ] Kế hoạch`), Ngày cập nhật, và Bằng chứng kiểm thử (test suite).

3. **Cập Nhật `README.md` & `docs/README.md`**:
   - Khi thay đổi `InvestigateMode` trong [`orchestrator/state.py`](../../orchestrator/state.py):
     - Phải cập nhật bảng **Inputs** trong [`README.md`](../../README.md).
     - Phải bổ sung JSON payload mẫu tương ứng để người dùng có thể copy-paste trực tiếp.
   - Khi thêm hướng dẫn mới trong `docs/guides/`:
     - Bắt buộc phải thêm liên kết vào bảng mục lục của [`docs/README.md`](../../docs/README.md) và [`README.md`](../../README.md).

4. **Kiểm Tra Broken Links (Không để link chết)**:
   - Mọi liên kết nội bộ `[text](path)` phải trỏ đến đúng file tồn tại trên ổ đĩa.
   - Với tài liệu học thuật (Ground Truth, Báo cáo đồ án), luôn trỏ sang `../baocao/ground-truth.md` hoặc `../baocao/README.md`.

---

## 🧪 2. Kiểm Tra Chống Lệch Pha (CI Drift Check)

Trước khi kết thúc tác vụ, Agent **bắt buộc phải chạy bài kiểm thử chống lệch pha tài liệu**:

```powershell
python -m pytest tests/test_doc_drift.py -v
```

Bài test sẽ tự động xác minh:
- [x] Tất cả các mode trong `InvestigateMode` đều có mặt trong `README.md`.
- [x] Toàn bộ file hướng dẫn `docs/guides/*.md` đều được lập chỉ mục tại `docs/README.md`.
- [x] Không có bất kỳ liên kết nội bộ nào bị hỏng trong `README.md` và `docs/`.
- [x] File `docs/PROGRESS.md` và quy tắc `doc_sync.md` tồn tại đầy đủ.

Nếu test báo **FAIL**, Agent phải sửa tài liệu ngay lập tức cho đến khi test **PASS** 100%.
