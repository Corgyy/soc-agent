import hashlib
import json
from types import SimpleNamespace
from orchestrator import llm, nodes, wazuh_api_client as api
from orchestrator.analyst_debugger import debugger_scope, get_debugger
from orchestrator.evidence import normalize_event


def test_middle_record_full_body_reaches_actual_model_message_then_finding(monkeypatch,tmp_path):
    records=[normalize_event({'_index':'archive','_id':str(i),'_source':{
        'timestamp':f'2026-01-01T00:00:{i:02}Z','agent':{'id':'host'},
        'data':{'commandLine':('prefix '*100+'observed-middle-command') if i==10 else 'ordinary',
                'index':'business-field','id':'business-id'},
        'full_log':('raw '*200+'middle-body') if i==10 else 'ordinary body'}}) for i in range(21)]
    messages=[]
    class Model:
        def bind(self,**kwargs):
            return self
        def invoke(self,value):
            messages.append(value)
            if len(messages)==1:
                response={'read_saved':{'refs':[{'index':'archive','id':'10'}]}}
            else:
                content=json.loads(value[-1].content)
                read=content['last_outcome']['rows'][0]['data']
                assert read['full_log']==records[10]['full_log']
                assert read['data']['commandLine']==records[10]['data']['commandLine']
                response={'findings':[{'id':'middle','detail':'Middle saved command observed',
                    'status':'observed','evidence_refs':[{'index':'archive','id':'10'}]}], 'stop_reason':'fixture done'}
            return SimpleNamespace(content=json.dumps(response))
    monkeypatch.setattr(llm,'get_deepseek_llm',lambda:Model())
    monkeypatch.setattr(api.WazuhLiveClient,'discover_sources',lambda *a:{'sources':[]})
    with debugger_scope(tmp_path):
        returned,_,_,findings=nodes._investigate_evidence_leads({'output_dir':str(tmp_path)},records,{})
    assert len(returned)==21 and findings[0]['evidence_refs']==[{'index':'archive','id':'10'}]
    receipts=[e['details'] for e in get_debugger(tmp_path).timeline_events if e['event_type']=='model_context']
    assert len(receipts)==2 and receipts[1]['saved_read']
    assert receipts[1]['payload_sha256']==hashlib.sha256(messages[1][-1].content.encode()).hexdigest()
    assert {'index':'archive','id':'10'} in receipts[1]['submitted_refs']
    assert {'index':'business-field','id':'business-id'} not in receipts[1]['submitted_refs']
    assert 'middle-body' not in str(receipts)
