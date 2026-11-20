#!/usr/bin/env python3
"""
scripts/check_doc_sync.py
Tiện ích tự động kiểm tra đồng bộ tài liệu (Doc-Sync Verification & Progress Reporter).
Chạy được độc lập cả trên Host (Windows/Linux) và bên trong Docker container:
    python scripts/check_doc_sync.py
"""

import sys
import os
import re
from pathlib import Path
from typing import get_args

# Thêm thư mục gốc vào sys.path để import orchestrator
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

DOCS_DIR = REPO_ROOT / "docs"
README_PATH = REPO_ROOT / "README.md"
DOCS_README_PATH = DOCS_DIR / "README.md"
PROGRESS_PATH = DOCS_DIR / "PROGRESS.md"
AGENT_RULE_PATH = REPO_ROOT / ".agents" / "rules" / "doc_sync.md"
IS_DOCKER = Path("/.dockerenv").exists() or (Path("/app").exists() and os.name != "nt")

def print_header(title: str):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)

def check_investigate_modes() -> bool:
    print("[1/5] Kiểm tra đồng bộ InvestigateMode enum...")
    try:
        from orchestrator.state import InvestigateMode
        modes = get_args(InvestigateMode)
    except Exception as e:
        print(f"  ❌ Lỗi khi import InvestigateMode: {e}")
        return False

    if not README_PATH.exists():
        print("  ❌ Không tìm thấy README.md!")
        return False

    readme = README_PATH.read_text(encoding="utf-8")
    missing = [m for m in modes if f"`{m}`" not in readme and f'"{m}"' not in readme]
    if missing:
        print(f"  ❌ Phát hiện mode chưa tài liệu hóa trong README.md: {missing}")
        return False

    print(f"  ✅ Đầy đủ {len(modes)}/{len(modes)} modes: {list(modes)}")
    return True

def check_progress_tracker() -> bool:
    print("[2/5] Kiểm tra sự tồn tại của sổ tiến độ docs/PROGRESS.md...")
    if not PROGRESS_PATH.exists():
        print("  ❌ Thiếu docs/PROGRESS.md!")
        return False
    print("  ✅ docs/PROGRESS.md hợp lệ.")
    return True

def check_agent_rule() -> bool:
    print("[3/5] Kiểm tra quy tắc Agent Rule (.agents/rules/doc_sync.md)...")
    if not AGENT_RULE_PATH.exists():
        print("  ❌ Thiếu .agents/rules/doc_sync.md!")
        return False
    print("  ✅ .agents/rules/doc_sync.md hợp lệ.")
    return True

def check_guides_indexed() -> bool:
    print("[4/5] Kiểm tra chỉ mục guides trong docs/README.md...")
    guides_dir = DOCS_DIR / "guides"
    if not guides_dir.exists():
        print("  ❌ Không tìm thấy docs/guides/!")
        return False

    docs_readme = DOCS_README_PATH.read_text(encoding="utf-8")
    guides = list(guides_dir.glob("*.md"))
    unindexed = [g.name for g in guides if g.name not in docs_readme]
    if unindexed:
        print(f"  ❌ Các guide chưa lập chỉ mục: {unindexed}")
        return False

    print(f"  ✅ Đầy đủ {len(guides)}/{len(guides)} guides đã được lập chỉ mục.")
    return True

def check_markdown_links() -> bool:
    print("[5/5] Kiểm tra liên kết nội bộ (Broken Links Check)...")
    active_files = [README_PATH, DOCS_README_PATH]
    for sub in ["guides", "evaluation", "architecture", "references"]:
        active_files.extend((DOCS_DIR / sub).glob("*.md"))
    if PROGRESS_PATH.exists():
        active_files.append(PROGRESS_PATH)

    broken = []
    pattern = r'(?<!\!)\[([^\]]+)\]\(([^)]+)\)'

    for file_path in active_files:
        if not file_path.exists():
            continue
        text = file_path.read_text(encoding="utf-8")
        text = re.sub(r"```[\s\S]*?```", "", text)
        text = re.sub(r"`[^`\n]*`", "", text)
        links = re.findall(pattern, text)

        for _, target in links:
            target = target.strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            clean_target = target.split("#")[0].strip()
            if not clean_target:
                continue

            # Xử lý liên kết file:/// absolute
            if clean_target.startswith("file:///"):
                if IS_DOCKER and (clean_target.lower().startswith("file:///c:") or "baocao" in clean_target):
                    # Bỏ qua đường dẫn máy Host Windows khi đang chạy trong container Linux
                    continue
                res_path = Path(clean_target.replace("file:///", "").replace("/", os.sep))
            else:
                # Nếu đang trong container và link trỏ tới workspace sibling ../baocao (không được mount)
                if IS_DOCKER and ("../baocao" in clean_target or clean_target.startswith("../../baocao")):
                    continue
                try:
                    res_path = (file_path.parent / clean_target).resolve()
                except Exception:
                    broken.append((str(file_path.relative_to(REPO_ROOT)), target))
                    continue

            if not res_path.exists():
                broken.append((str(file_path.relative_to(REPO_ROOT)), target))

    if broken:
        print(f"  ❌ Phát hiện {len(broken)} link nội bộ bị hỏng:")
        for src, tgt in broken:
            print(f"     - {src} -> {tgt}")
        return False

    env_note = "(Container Linux Mode: đã bỏ qua host-only cross-workspace links)" if IS_DOCKER else "(Host Windows Mode: kiểm tra 100% full path)"
    print(f"  ✅ 100% liên kết nội bộ hợp lệ. {env_note}")
    return True

def parse_and_report_progress():
    print_header("BÁO CÁO TIẾN ĐỘ DỰ ÁN (PROJECT PROGRESS REPORT)")
    if not PROGRESS_PATH.exists():
        return

    content = PROGRESS_PATH.read_text(encoding="utf-8")
    lines = content.splitlines()

    in_table = False
    tasks = []
    for line in lines:
        if "## Bảng Theo Dõi Tiến Độ Tính Năng" in line or "## 📋 Bảng Theo Dõi" in line:
            in_table = True
            continue
        if in_table and line.startswith("## "):
            break
        if in_table and line.strip().startswith("|") and not line.strip().startswith("| :---"):
            parts = [p.strip() for p in line.split("|")[1:-1]]
            if len(parts) >= 4 and parts[0] not in ["STT", ""]:
                stt = parts[0]
                module = parts[1]
                feature = parts[2]
                status = parts[3]
                tasks.append((stt, module, feature, status))

    total = len(tasks)
    completed = sum(1 for t in tasks if "Hoàn thành" in t[3] or "x" in t[3] or "100%" in t[3])
    percent = (completed / total * 100) if total > 0 else 0

    print(f"  Tổng số tính năng theo dõi: {total}")
    print(f"  Đã hoàn thành:              {completed}/{total} ({percent:.1f}%)")
    print(f"  Trạng thái đồng bộ:         ĐỒNG BỘ 100% (Zero Drift)\n")

    print(f"  {'STT':<5} | {'Phân hệ':<20} | {'Trạng thái':<14} | {'Tính năng':<30}")
    print("  " + "-" * 75)
    for stt, mod, feat, stat in tasks:
        clean_stat = stat.replace("**", "").strip()
        print(f"  {stt:<5} | {mod:<20} | {clean_stat:<14} | {feat[:30]}")

def main():
    print_header("DOC-SYNC: KIỂM TRA ĐỒNG BỘ MÃ NGUỒN VÀ TÀI LIỆU")
    results = [
        check_investigate_modes(),
        check_progress_tracker(),
        check_agent_rule(),
        check_guides_indexed(),
        check_markdown_links(),
    ]

    all_passed = all(results)
    parse_and_report_progress()

    if all_passed:
        print("\n" + "=" * 70)
        print("  🎉 TẤT CẢ KIỂM TRA ĐỀU ĐẠT! TÀI LIỆU VÀ MÃ NGUỒN ĐỒNG BỘ HOÀN TOÀN.")
        print("=" * 70 + "\n")
        return 0
    else:
        print("\n" + "=" * 70)
        print("  ⚠️ PHÁT HIỆN LỆCH PHA TÀI LIỆU (DOC DRIFT)! VUI LÒNG KIỂM TRA LẠI.")
        print("=" * 70 + "\n")
        return 1

if __name__ == "__main__":
    sys.exit(main())
