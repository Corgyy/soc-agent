"""Local saved-record review material; no model/network calls."""
import json
from pathlib import Path
from orchestrator import case_store

out=Path('D:/D/TLCN/WEB_PERFORMANCE_V2/pilot')
for file in Path('logs/presentation-pilot-v21').glob('*-input.json'):
    payload=json.loads(file.read_text(encoding='utf-8'))
    run=payload['identity']['run_id']
    directory=next(p.parent for p in Path('reports').rglob('investigation.json') if (case_store._read_json(p)[0] or {}).get('run_id')==run)
    assessment=case_store._read_json(directory/'evidence_assessment.json')[0] or {}
    findings=[f for f in assessment.get('findings',[]) if f.get('origin')=='investigation_model']
    wanted={str(r.get('id')) for f in findings for r in (f.get('evidence_refs') or [])[:3]}
    records={}
    def accept(row):
        refs=row.get('_evidence_sources') or [row.get('_evidence') or {'id':row.get('_id') or row.get('id')}]
        for ref in refs:
            if str(ref.get('id')) in wanted:records[str(ref['id'])]=row
    for query in directory.glob('query_execution_*.json'):
        for row in case_store.iter_execution_results(query):
            if isinstance(row,dict):accept(row)
    if (directory/'live_case_evidence.json').is_file():
        from orchestrator.web_api import raw_events
        for row in raw_events(directory/'live_case_evidence.json'):accept(row)
    result={'run_id':run,'model_findings':findings,'requested_ids':sorted(wanted),'records':records,'missing_ids':sorted(wanted-records.keys())}
    (out/(run+'-evidence-review.json')).write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    print(run,len(wanted),len(records),flush=True)
