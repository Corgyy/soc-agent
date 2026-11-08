"""Check LLM readiness without printing credentials; optionally call the model."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrator.llm import get_deepseek_llm


def check_llm(probe=False):
    present = bool((os.getenv("DEEPSEEK_API_KEY") or os.getenv("OPENAI_API_KEY") or "").strip())
    result = {"api_key_present": present, "client_initialized": False,
              "probe_attempted": False, "probe_succeeded": False,
              "status": "missing_api_key"}
    if not present:
        return result
    try:
        # The library may print initialization diagnostics. Keep the CLI output
        # controlled and never echo an SDK error containing request details.
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            llm = get_deepseek_llm()
        if llm is None or not callable(getattr(llm, "invoke", None)):
            result["status"] = "client_initialization_failed"
            return result
        result.update({"client_initialized": True, "status": "configured_not_probed"})
        if probe:
            result["probe_attempted"] = True
            response = llm.invoke("Reply with the single word OK. This is a connection test.")
            result["probe_succeeded"] = bool(getattr(response, "content", None))
            result["status"] = "ready" if result["probe_succeeded"] else "empty_response"
    except Exception as exc:
        result.update({"status": "probe_failed" if result["probe_attempted"] else "client_initialization_failed",
                       "error_type": type(exc).__name__})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true", help="Make one short LLM request; may incur API usage")
    args = parser.parse_args()
    result = check_llm(args.probe)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in ("ready", "configured_not_probed") else 2


if __name__ == "__main__":
    sys.exit(main())
