"""OPS-07: a hanging skill subprocess must be killed with a structured error."""
import sys
import time

from orchestrator.adapters import _run_subprocess


def test_subprocess_timeout_returns_structured_error():
    started = time.monotonic()
    code, stdout, stderr = _run_subprocess(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout=0.2,
    )
    elapsed = time.monotonic() - started

    assert elapsed < 3
    assert code == -1
    assert "timeout" in stderr.lower()
