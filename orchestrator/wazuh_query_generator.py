import os
import sys

# Đảm bảo đường dẫn tới skill wazuh-query-generator
SKILL_SCRIPTS_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills", "wazuh-query-generator", "scripts")
)
if SKILL_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SKILL_SCRIPTS_DIR)

from dsl_builder import build_wazuh_query, check_case_first, sanitize_value, SCHEMA_DICT
from time_window import calculate_time_window, parse_iso_or_custom_timestamp

__all__ = [
    "build_wazuh_query",
    "check_case_first",
    "sanitize_value",
    "calculate_time_window",
    "parse_iso_or_custom_timestamp",
    "SCHEMA_DICT"
]
