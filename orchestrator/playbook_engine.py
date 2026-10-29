import os
import glob
import yaml
from typing import Dict, Any, Optional, List
from orchestrator.mitre_provider import MitreAttckProvider

class PlaybookEngine:
    """
    Động cơ Phân giải Playbook 3 Cấp (3-Tier Playbook Resolution Engine):
    - Cấp 1 (Exact Match): Tra cứu Playbook khớp chính xác mã kỹ thuật (VD: T1059.001, T1190, T1003.001).
    - Cấp 2 (Tactic Match): Fallback về Playbook khung của Tactic cha (14 Chiến thuật MITRE ATT&CK).
    - Cấp 3 (Dynamic Fallback): Tự động tổng hợp Playbook thời gian chạy dựa trên tri thức STIX của MitreAttckProvider.
    """
    _instance = None

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super(PlaybookEngine, cls).__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, playbooks_dir: Optional[str] = None):
        if self._initialized:
            return

        if not playbooks_dir:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            playbooks_dir = os.path.join(base_dir, "resources", "playbooks")

        self.playbooks_dir = playbooks_dir
        self.by_technique: Dict[str, Dict[str, Any]] = {}
        self.by_tactic: Dict[str, Dict[str, Any]] = {}
        self.default_playbook: Optional[Dict[str, Any]] = None

        self._load_playbooks()
        self._initialized = True

    def _load_playbooks(self):
        """Quét và nạp toàn bộ các tệp YAML trong resources/playbooks/."""
        if not os.path.exists(self.playbooks_dir):
            return

        yaml_files = glob.glob(os.path.join(self.playbooks_dir, "*.yaml")) + glob.glob(os.path.join(self.playbooks_dir, "*.yml"))
        for yf in yaml_files:
            try:
                with open(yf, "r", encoding="utf-8") as f:
                    pb = yaml.safe_load(f)
                    if not pb or not isinstance(pb, dict):
                        continue

                    # 1. Index theo Technique ID
                    tech_id = pb.get("mitre_attack", {}).get("technique")
                    if tech_id and tech_id not in ["Any", "None"]:
                        self.by_technique[tech_id.upper()] = pb

                    # 2. Index theo Tactic Name / ID
                    tactic_raw = pb.get("mitre_attack", {}).get("tactic", "")
                    if " - " in tactic_raw:
                        tac_id, tac_name = tactic_raw.split(" - ", 1)
                        self.by_tactic[tac_name.strip().lower()] = pb
                        self.by_tactic[tac_id.strip().upper()] = pb
                    elif tactic_raw:
                        self.by_tactic[tactic_raw.strip().lower()] = pb

                    # 3. Ghi nhận Playbook mặc định
                    if pb.get("playbook_id") == "PB-TACTIC-DEFAULT-FALLBACK":
                        self.default_playbook = pb

            except Exception as e:
                print(f"[PlaybookEngine] Lỗi đọc {yf}: {e}")

    def resolve_playbook(self, technique_id: str, tactic_name: Optional[str] = None) -> Dict[str, Any]:
        """
        Thực thi cơ chế phân giải 3 cấp:
        1. Exact Match -> 2. Tactic Match -> 3. Dynamic Synthesis
        """
        clean_tid = str(technique_id or "").strip().upper()
        if clean_tid.startswith("ATTACK."):
            clean_tid = clean_tid.replace("ATTACK.", "")

        # ---------------------------------------------------------------------
        # CẤP 1: EXACT MATCH (Khớp chính xác Technique)
        # ---------------------------------------------------------------------
        if clean_tid in self.by_technique:
            return {
                "resolution_level": "Level 1 - Exact Technique Match",
                "playbook": self.by_technique[clean_tid]
            }

        # Nếu là subtechnique (VD: T1059.003), kiểm tra kỹ thuật cha T1059
        if "." in clean_tid:
            parent_tid = clean_tid.split(".")[0]
            if parent_tid in self.by_technique:
                return {
                    "resolution_level": "Level 1 - Parent Technique Match",
                    "playbook": self.by_technique[parent_tid]
                }

        # ---------------------------------------------------------------------
        # CẤP 2: TACTIC MATCH (Khớp Chiến thuật cha)
        # ---------------------------------------------------------------------
        # Lấy Tactic từ MitreAttckProvider nếu không truyền vào
        mitre_provider = MitreAttckProvider()
        tech_obj = mitre_provider.get_technique(clean_tid)
        
        target_tactics = []
        if tactic_name:
            target_tactics.append(tactic_name.strip().lower())
        if tech_obj and tech_obj.tactics:
            target_tactics.extend([t.lower() for t in tech_obj.tactics])

        for tac in target_tactics:
            if tac in self.by_tactic:
                return {
                    "resolution_level": "Level 2 - Tactic Framework Match",
                    "playbook": self.by_tactic[tac]
                }

        # ---------------------------------------------------------------------
        # CẤP 3: DYNAMIC SYNTHESIS (Tổng hợp động từ STIX Tri thức MITRE)
        # ---------------------------------------------------------------------
        data_sources = tech_obj.data_sources if tech_obj else ["Process: Process Creation", "Network Traffic: Flow"]
        tech_name = tech_obj.name if tech_obj else clean_tid
        primary_tactic = tech_obj.tactics[0] if (tech_obj and tech_obj.tactics) else "Execution"

        # Tự động suy luận slot truy vấn dựa trên data_sources của MITRE
        inferred_entity = "process"
        inferred_field = "image"
        if any("network" in ds.lower() for ds in data_sources):
            inferred_entity = "network"
            inferred_field = "dest_ip"
        elif any("user" in ds.lower() or "auth" in ds.lower() for ds in data_sources):
            inferred_entity = "auth"
            inferred_field = "target_user"

        synthetic_playbook = {
            "playbook_id": f"PB-SYNTHETIC-{clean_tid}",
            "name": f"Playbook Tổng hợp Động cho {tech_name} ({clean_tid})",
            "mitre_attack": {
                "tactic": primary_tactic,
                "technique": clean_tid
            },
            "recommended_tier": "dynamic_re_triage",
            "target_domain": "all",
            "investigation_chain": [
                {
                    "step": 1,
                    "hypothesis": f"Điều tra nguồn dữ liệu {', '.join(data_sources[:2])} liên quan đến {tech_name}",
                    "d3fend_countermeasure": "D3-EIA (Event Investigation Analysis)",
                    "query_slot": {
                        "entity_type": inferred_entity,
                        "target_field": inferred_field,
                        "time_window_before_mins": 15
                    }
                }
            ]
        }

        return {
            "resolution_level": "Level 3 - Dynamic Autonomous Synthesis",
            "playbook": synthetic_playbook
        }
