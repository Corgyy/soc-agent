"""Add a standalone HTML viewer to a saved Wazuh case without rerunning it."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrator.html_report import render_case_folder


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-dir", required=True)
    args = parser.parse_args()
    print(render_case_folder(args.case_dir))
