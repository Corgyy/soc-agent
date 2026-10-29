import os
import json
import tempfile
import pytest
from orchestrator.benchmark_runner import run_benchmark

def test_benchmark_runner_all_skills():
    """Kiểm tra Mode 1 Benchmark Runner chạy thành công trên cả 3 skill trong data/logs_json/."""
    with tempfile.TemporaryDirectory() as tmpdir:
        res = run_benchmark(skill="all", output_dir=tmpdir)
        assert res["status"] == "COMPLETED"
        assert res["total_time_sec"] < 10.0
        
        scorecard = res["scorecard_file"]
        assert os.path.exists(scorecard)
        with open(scorecard, "r", encoding="utf-8") as f:
            content = f.read()
            assert "BẢNG ĐÁNH GIÁ NĂNG LỰC SKILL" in content
            assert "alert-triage" in content
            assert "log-collector" in content
            assert "network-analyzer" in content

        details = res["details"]
        assert details["alert_triage"]["status"] == "PASS"
        assert details["log_collector"]["status"] == "PASS"
        assert details["network_analyzer"]["status"] == "PASS"
