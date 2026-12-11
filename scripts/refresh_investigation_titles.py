"""Name saved terminal investigations using the same general completion hook.

No telemetry query or new investigation. Existing valid presentation is reused.
"""
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from orchestrator import case_store
from orchestrator.case_presentation import ensure_run_presentation


def main():
    jobs = []
    for case in case_store.list_cases():
        directory = case_store.case_directories(case_store.case_path(case['id']))[-1]
        identity = case_store._read_json(directory / 'investigation.json')[0] or {}
        if identity.get('execution_status') not in ('completed', 'failed', 'error', 'interrupted', 'cancelled', 'canceled'):
            continue
        jobs.append((case['id'], directory))

    def refresh(job):
        identifier, directory = job
        status = ensure_run_presentation(directory)
        value = {'case_id': identifier, **status}
        print(json.dumps(value, ensure_ascii=False), flush=True)
        return value

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(refresh, jobs))
    out = Path('logs/title-refresh')
    out.mkdir(parents=True, exist_ok=True)
    (out / 'result.json').write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
