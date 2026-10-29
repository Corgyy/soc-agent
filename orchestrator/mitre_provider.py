import os
import json
from typing import Dict, Any, Optional, List

class MitreTechnique:
    def __init__(self, data: Dict[str, Any]):
        self.id = data.get("id", "UNKNOWN")
        self.name = data.get("name", "Unknown Technique")
        self.tactics = data.get("tactics", ["Unknown"])
        self.description = data.get("description", "")
        self.data_sources = data.get("data_sources", [])
        self.mitigations = data.get("mitigations", [])

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "tactics": self.tactics,
            "description": self.description,
            "data_sources": self.data_sources,
            "mitigations": self.mitigations
        }

class MitreAttckProvider:
    """
    Bộ cung cấp tri thức MITRE ATT&CK tối ưu cho môi trường SOC:
    - 100% Hoạt động Offline (không phụ thuộc kết nối Internet ra GitHub).
    - Tương thích tuyệt đối với Pydantic v2 và LangGraph.
    - Cung cấp API trực quan tra cứu Kỹ thuật (Technique), Chiến thuật (Tactics) và Nguồn dữ liệu (Data Sources).
    """
    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super(MitreAttckProvider, cls).__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, data_path: Optional[str] = None):
        if self._initialized:
            return
        
        self.techniques: Dict[str, MitreTechnique] = {}
        
        # 1. Xác định đường dẫn tệp dữ liệu MITRE cục bộ (Ưu tiên bộ Full 706 Kỹ thuật)
        if not data_path:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            full_path = os.path.join(base_dir, "resources", "mitre", "mitre_enterprise_full.json")
            compact_path = os.path.join(base_dir, "resources", "mitre", "mitre_enterprise_compact.json")
            data_path = full_path if os.path.exists(full_path) else compact_path
        
        self.data_path = data_path
        self._load_local_data()
        self._initialized = True

    def _load_local_data(self):
        """Tải dữ liệu từ tệp JSON MITRE cục bộ."""
        if os.path.exists(self.data_path):
            try:
                with open(self.data_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                    for tech_id, val in raw.items():
                        self.techniques[tech_id.upper()] = MitreTechnique(val)
            except Exception as e:
                print(f"[MITRE] Lỗi tải dữ liệu MITRE cục bộ: {e}")

    def get_technique(self, technique_id: str) -> Optional[MitreTechnique]:
        """
        Tra cứu kỹ thuật MITRE theo mã định danh (VD: T1059, T1059.001, t1110).
        Tự động fallback về kỹ thuật cha nếu mã con chưa có trong cơ sở dữ liệu.
        """
        if not technique_id:
            return None
        
        clean_id = str(technique_id).strip().upper()
        if clean_id.startswith("ATTACK."):
            clean_id = clean_id.replace("ATTACK.", "")
            
        # 1. Tìm kiếm chính xác mã định danh
        if clean_id in self.techniques:
            return self.techniques[clean_id]
        
        # 2. Tìm kiếm kỹ thuật cha nếu là sub-technique (VD: T1059.001 -> T1059)
        if "." in clean_id:
            parent_id = clean_id.split(".")[0]
            if parent_id in self.techniques:
                return self.techniques[parent_id]
        
        # 3. Fallback tổng quát an toàn nếu không tìm thấy
        return MitreTechnique({
            "id": clean_id,
            "name": f"Technique {clean_id}",
            "tactics": ["General Investigation"],
            "description": "Technique details not locally pre-indexed, triggering generic data collection.",
            "data_sources": ["Process: Process Creation", "Network Traffic: Network Connection Creation"],
            "mitigations": ["Audit and Alert"]
        })

    def get_tactics_for_technique(self, technique_id: str) -> List[str]:
        tech = self.get_technique(technique_id)
        return tech.tactics if tech else ["Unknown"]

    def get_data_sources_for_technique(self, technique_id: str) -> List[str]:
        tech = self.get_technique(technique_id)
        return tech.data_sources if tech else []
