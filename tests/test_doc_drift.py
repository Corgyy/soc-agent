"""
tests/test_doc_drift.py
Kiểm thử tự động chống lệch pha giữa Mã nguồn (Code) và Tài liệu (Documentation).
Đảm bảo:
1. Mọi InvestigateMode trong orchestrator/state.py đều được cập nhật trong README.md.
2. Tất cả link cục bộ trong README.md và docs/ đều trỏ đến tệp tin thực sự tồn tại.
3. Toàn bộ file hướng dẫn trong docs/guides/ được lập chỉ mục tại docs/README.md.
4. Tài liệu theo dõi tiến độ docs/PROGRESS.md tồn tại và có cấu trúc hợp lệ.
5. Quy tắc đồng bộ tài liệu cho Agent (.agents/rules/doc_sync.md) tồn tại và đầy đủ.
6. Mọi file test được trích dẫn làm bằng chứng trong PROGRESS.md đều thực sự tồn tại.
"""

import re
from pathlib import Path
from typing import get_args, List, Tuple
import pytest

from orchestrator.state import InvestigateMode

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
README_PATH = REPO_ROOT / "README.md"
DOCS_README_PATH = DOCS_DIR / "README.md"
PROGRESS_PATH = DOCS_DIR / "PROGRESS.md"
AGENT_RULE_PATH = REPO_ROOT / ".agents" / "rules" / "doc_sync.md"


def test_investigate_modes_documented_in_readme():
    """Tất cả các mode trong InvestigateMode enum phải được mô tả trong README.md"""
    assert README_PATH.exists(), "README.md không tồn tại ở thư mục gốc repo!"
    readme_content = README_PATH.read_text(encoding="utf-8")

    expected_modes = get_args(InvestigateMode)
    assert len(expected_modes) > 0, "InvestigateMode không có giá trị nào!"

    missing_modes = []
    for mode in expected_modes:
        # Kiểm tra xem mode có xuất hiện dưới dạng code span hoặc trong bảng README
        if f"`{mode}`" not in readme_content and f'"{mode}"' not in readme_content:
            missing_modes.append(mode)

    assert not missing_modes, (
        f"Phát hiện InvestigateMode chưa được tài liệu hóa trong README.md: {missing_modes}. "
        "Hãy cập nhật bảng 'Inputs' trong README.md để phản ánh đúng mã nguồn!"
    )


def test_progress_tracker_exists_and_valid():
    """docs/PROGRESS.md phải tồn tại và chứa các mục trạng thái cần thiết"""
    assert PROGRESS_PATH.exists(), (
        f"Thiếu tài liệu theo dõi tiến độ: {PROGRESS_PATH}. "
        "Agent cần cập nhật tiến độ vào docs/PROGRESS.md khi hoàn thành tính năng!"
    )
    content = PROGRESS_PATH.read_text(encoding="utf-8")
    assert "Bảng Theo Dõi Tiến Độ Tính Năng" in content or "Tiến Độ" in content
    assert "Trạng thái" in content or "Trạng Thái" in content or "Status" in content


def test_test_suites_referenced_in_progress_exist():
    """Tất cả các file test được trích dẫn làm bằng chứng trong PROGRESS.md phải thực sự tồn tại"""
    assert PROGRESS_PATH.exists(), "docs/PROGRESS.md không tồn tại!"
    content = PROGRESS_PATH.read_text(encoding="utf-8")
    test_references = re.findall(r"`(tests/test_[a-zA-Z0-9_]+\.py)`", content)
    assert len(test_references) > 0, "Không tìm thấy dẫn chứng test suite nào trong PROGRESS.md!"

    missing_tests = []
    for test_ref in test_references:
        test_file = REPO_ROOT / test_ref
        if not test_file.exists():
            missing_tests.append(test_ref)

    assert not missing_tests, (
        f"Phát hiện các test suite được trích dẫn trong PROGRESS.md nhưng không tồn tại trên đĩa: {missing_tests}. "
        "Tuyệt đối không bịa đặt tên file test kiểm chứng!"
    )


def test_agent_doc_sync_rule_exists():
    """Quy tắc đồng bộ tài liệu cho Agent (.agents/rules/doc_sync.md) phải tồn tại"""
    assert AGENT_RULE_PATH.exists(), (
        f"Thiếu file quy tắc đồng bộ tài liệu cho AI Agent: {AGENT_RULE_PATH}."
    )
    content = AGENT_RULE_PATH.read_text(encoding="utf-8")
    assert "PROGRESS.md" in content, "Quy tắc phải yêu cầu cập nhật PROGRESS.md"
    assert "README.md" in content, "Quy tắc phải yêu cầu kiểm tra README.md khi thay đổi code"


def test_all_guides_indexed_in_docs_readme():
    """Mọi guide trong docs/guides/*.md phải được liên kết trong docs/README.md"""
    assert DOCS_README_PATH.exists(), "docs/README.md không tồn tại!"
    docs_readme_content = DOCS_README_PATH.read_text(encoding="utf-8")

    guides_dir = DOCS_DIR / "guides"
    assert guides_dir.exists(), "Thư mục docs/guides/ không tồn tại!"

    guide_files = list(guides_dir.glob("*.md"))
    assert len(guide_files) > 0, "Không tìm thấy file guide nào trong docs/guides/!"

    unindexed_guides = []
    for guide in guide_files:
        guide_name = guide.name
        if guide_name not in docs_readme_content:
            unindexed_guides.append(guide_name)

    assert not unindexed_guides, (
        f"Các hướng dẫn sau chưa được lập chỉ mục trong docs/README.md: {unindexed_guides}"
    )


def extract_markdown_links(text: str) -> List[Tuple[str, str]]:
    """Trích xuất tất cả các link dạng [text](target) trong markdown (bỏ qua code blocks)"""
    # 1. Loại bỏ các khối code fenced (```...```) và inline code (`...`)
    cleaned_text = re.sub(r"```[\s\S]*?```", "", text)
    cleaned_text = re.sub(r"`[^`\n]*`", "", cleaned_text)

    # 2. Regex tìm [text](target) nhưng không khớp images ![text](target)
    pattern = r'(?<!\!)\[([^\]]+)\]\(([^)]+)\)'
    return re.findall(pattern, cleaned_text)


def test_active_markdown_links_not_broken():
    """Kiểm tra toàn bộ liên kết nội bộ trong tài liệu hiện hành không bị gãy (broken links)"""
    active_files = [
        README_PATH,
        DOCS_README_PATH,
    ]
    for subdir in ["guides", "evaluation", "architecture", "references"]:
        active_files.extend((DOCS_DIR / subdir).glob("*.md"))

    if PROGRESS_PATH.exists():
        active_files.append(PROGRESS_PATH)

    broken_links = []

    for file_path in active_files:
        if not file_path.exists():
            continue
        content = file_path.read_text(encoding="utf-8")
        links = extract_markdown_links(content)

        for text, target in links:
            target = target.strip()
            # Bỏ qua external links, mailto, anchor nội bộ (#)
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue

            # Tách anchor nếu có (ví dụ path/to/file.md#section)
            clean_target = target.split("#")[0].strip()
            if not clean_target:
                continue

            # Xử lý file:// URI nếu có
            if clean_target.startswith("file:///"):
                raw_path = clean_target.replace("file:///", "").replace("/", "\\")
                resolved_path = Path(raw_path)
            else:
                # Đường dẫn tương đối so với tệp markdown hiện tại
                try:
                    resolved_path = (file_path.parent / clean_target).resolve()
                except Exception:
                    broken_links.append((str(file_path.relative_to(REPO_ROOT)), target, "Invalid Path Syntax"))
                    continue

            if not resolved_path.exists():
                broken_links.append((str(file_path.relative_to(REPO_ROOT)), target, str(resolved_path)))

    assert not broken_links, (
        f"Phát hiện {len(broken_links)} liên kết nội bộ bị hỏng:\n"
        + "\n".join(f"- Tệp '{src}': trỏ tới '{target}' (Đường dẫn: '{res}')" for src, target, res in broken_links)
    )
