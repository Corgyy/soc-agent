"""Per-run output directory isolation (Case Store prerequisite)."""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from uuid import uuid4

DEFAULT_ALIASES = {"", ".", "reports", "./reports", ".\\reports", "reports/"}


def _slug(value: Optional[str], limit: int = 40) -> str:
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or ""))
    text = re.sub(r"\.{2,}", "_", text).strip("._-")
    return text[:limit] or "no-ioc"


def _is_default_alias(value: Optional[str], root: Path) -> bool:
    if value is None:
        return True
    text = str(value).strip()
    if text in DEFAULT_ALIASES or os.path.normpath(text) in {"reports", "."}:
        return True
    try:
        return Path(text).resolve() == root.resolve()
    except OSError:
        return False


RUN_ARTIFACTS = ("case.json", "triage_context.json", "evidence_assessment.json",
                 "html_report_context.json", "live_case_evidence.json")


def _has_run_artifacts(path: Path) -> bool:
    if any((path / name).exists() for name in RUN_ARTIFACTS):
        return True
    return any(path.glob("IR_REPORT_*.md"))


def _available(path: Path) -> Path:
    candidate = path
    suffix = 2
    while candidate.exists() and _has_run_artifacts(candidate):
        candidate = path.with_name(f"{path.name}_{suffix}")
        suffix += 1
    return candidate


def effective_output_dir(state: dict, fallback: str = "./reports") -> str:
    """Directory reported to the operator after the graph run."""
    return str(state.get("output_dir") or fallback)


def resolve_output_dir(output_dir: Optional[str], ioc: Optional[str],
                       run_id: Optional[str] = None, root: Path = Path("reports"),
                       now: Optional[datetime] = None) -> str:
    """Return a directory that belongs to this run.

    Default/aliased values become reports/<UTC timestamp>_<ioc>_<run8>.
    Explicit paths are honored unless they already hold analyst data.
    """
    root = Path(root)
    if not _is_default_alias(output_dir, root):
        target = _available(Path(str(output_dir)))
    else:
        stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        suffix = re.sub(r"[^A-Za-z0-9]", "", str(run_id or ""))[:8] or uuid4().hex[:8]
        target = root / f"{stamp}_{_slug(ioc)}_{suffix}"
    target.mkdir(parents=True, exist_ok=True)
    return str(target)
