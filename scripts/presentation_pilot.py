"""Explicit approved four-request pilot; no automatic retries or persistence."""
import hashlib
import json
import sys
from pathlib import Path
from datetime import datetime, timezone
from orchestrator import case_presentation as p, case_store, case_qa

RUNS=['01a216c2-5b6a-7056-9754-f6083975d7b5','01a216f8-eb38-7137-97f0-c718baa9d599',
      '01a216cb-46c7-72c1-aaf5-8f6bd8d5b7db','01a216db-fe73-7135-807e-d50317891c07']

def main():
    out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
    for run in RUNS:
        record=out/(run+'.json')
        if record.exists():
            print(run,'already attempted; skipped',flush=True);continue
        matches=[]
        for file in case_store.REPORTS.rglob('investigation.json'):
            value=case_store._read_json(file)[0] or {}
            if value.get('run_id')==run:matches.append(file.parent)
        if len(matches)!=1:raise ValueError('Ambiguous/missing approved Run '+run)
        directory=matches[0]
        payload=p.saved_input(directory)
        prompt=p.prompt(payload)
        context_file=out/(run+'-input.json')
        context_file.write_text(json.dumps(payload,ensure_ascii=False,indent=2),encoding='utf-8')
        data={'run_id':run,'directory':str(directory),'started_at':datetime.now(timezone.utc).isoformat(),
              'state':'request_started','source_fingerprint':hashlib.sha256(context_file.read_bytes()).hexdigest()}
        record.write_text(json.dumps(data,indent=2),encoding='utf-8')
        try:
            response=case_qa.invoke_saved_model(prompt,no_retry=True)
            data.update(state='response_received',raw_response=response.content,
                response_metadata=getattr(response,'response_metadata',{}),usage=getattr(response,'usage_metadata',None))
            # Preserve the real response even if parsing fails.
            record.write_text(json.dumps(data,ensure_ascii=False,indent=2,default=str),encoding='utf-8')
            data['output']=p.parse(response.content)
            data['state']='pending_evidence_review'
        except Exception as exc:
            data.update(state='failed_no_retry',error=type(exc).__name__+': '+str(exc))
        record.write_text(json.dumps(data,ensure_ascii=False,indent=2,default=str),encoding='utf-8')
        print(run,data['state'],flush=True)

if __name__=='__main__':main()
