import os
import json
from typing import Dict, Any, Optional, List, Tuple

class LolbasProvider:
    """
    Bộ cung cấp tri thức Living-off-the-Land (LOLBAS) chuẩn hóa:
    - 100% Hoạt động Offline qua Snapshot resources/knowledge/lolbas_cache.json (0ms).
    - Cung cấp API trực quan tra cứu Binary, MITRE ATT&CK Techniques, Categories, và Usecases.
    - Đối soát đa chiều: Tên Binary (Image) + Cờ lệnh tham số (CommandLine Flags).
    """
    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super(LolbasProvider, cls).__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, cache_path: Optional[str] = None):
        if self._initialized:
            return
            
        if not cache_path:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            cache_path = os.path.join(base_dir, "resources", "knowledge", "lolbas_cache.json")
            
        self.cache_path = cache_path
        self.by_name: Dict[str, Dict[str, Any]] = {}
        self._load_cache()
        self._initialized = True

    def _load_cache(self):
        """Nạp dữ liệu từ snapshot cục bộ lolbas_cache.json."""
        if os.path.exists(self.cache_path):
            try:
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        for item in data:
                            name = item.get("Name", "")
                            if name:
                                self.by_name[name.lower()] = item
                                base_without_ext = name.lower().rsplit(".", 1)[0]
                                self.by_name[base_without_ext] = item
            except Exception as e:
                print(f"[LolbasProvider] Lỗi nạp cache LOLBAS: {e}")

    def lookup(self, image: str, command_line: str = "") -> Optional[Dict[str, Any]]:
        """
        Tra cứu thông tin LOLBin từ tên tiến trình và dòng lệnh.
        Trả về siêu dữ liệu chi tiết phong phú (Category, MitreID, Usecase, Hypothesis).
        """
        if not image and not command_line:
            return None

        # 1. Trích xuất tên tệp thực thi
        base_name = os.path.basename(image).lower() if image else ""
        record = self.by_name.get(base_name)
        if not record and base_name.endswith(".exe"):
            record = self.by_name.get(base_name[:-4])

        cmd_lower = (command_line or "").lower()
        # 2. Nếu tên không khớp (ví dụ đổi tên binary), kiểm tra dòng lệnh
        if not record and cmd_lower:
            for lol_name, item in self.by_name.items():
                if f"{lol_name}.exe" in cmd_lower or f"{lol_name} " in cmd_lower:
                    record = item
                    break

        if not record:
            return None

        # 3. Trích xuất thông tin danh mục, MITRE ID và usecase
        categories = set()
        mitre_ids = set()
        usecases = []
        matched_cmd_info = None

        for cmd_entry in record.get("Commands", []):
            cat = cmd_entry.get("Category")
            if cat:
                categories.add(cat)
            m_id = cmd_entry.get("MitreID")
            if m_id:
                mitre_ids.add(m_id)
            uc = cmd_entry.get("Usecase")
            if uc and uc not in usecases:
                usecases.append(uc)
            
            # So khớp cờ tham số dòng lệnh
            syntax = cmd_entry.get("Command", "").lower()
            flags = [part for part in syntax.split() if part.startswith("-") or part.startswith("/")]
            if flags and any(flag in cmd_lower for flag in flags):
                matched_cmd_info = cmd_entry

        primary_cat = list(categories)[0] if categories else "Execution"
        primary_mitre = list(mitre_ids)[0] if mitre_ids else "T1218"
        primary_usecase = usecases[0] if usecases else record.get("Description", "Living-off-the-Land execution")

        return {
            "name": record.get("Name"),
            "is_lolbin": True,
            "description": record.get("Description"),
            "categories": sorted(list(categories)),
            "mitre_ids": sorted(list(mitre_ids)),
            "primary_mitre_id": primary_mitre,
            "primary_category": primary_cat,
            "usecases": usecases,
            "matched_command": matched_cmd_info,
            "hypothesis": f"Tiến trình '{record.get('Name')}' kích hoạt hành vi {primary_cat} ({primary_usecase}), ánh xạ kỹ thuật MITRE ATT&CK {primary_mitre}."
        }
