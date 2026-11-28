import json
from types import SimpleNamespace
from orchestrator import llm, nodes


def test_narrative_discloses_actual_selection_and_full_saved_access(monkeypatch):
    prompts=[]
    class Model:
        def invoke(self,messages):
            prompts.append(messages[-1].content)
            return SimpleNamespace(content='review')
    monkeypatch.setattr(llm,'get_deepseek_llm',lambda:Model())
    findings=[{'id':str(i),'kind':'observation','detail':'saved',
               'evidence_refs':[{'index':'archive','id':str(i)}]} for i in range(60)]
    llm.generate_ai_analysis('seed','unknown','unknown','time',
        {'evidence_assessment':{'findings':findings,'processes':[{}]*70,'connections':[{}]*80}},
        {}, {'suspicious_processes':[{'command_line':f'command-{i}'} for i in range(15)]}, {}, {}, {})
    prompt=prompts[0]
    assert '"findings": 60' in prompt and '"processes": 70' in prompt
    assert '"selected_counts": {"connections": 48' in prompt
    assert '"findings": 48, "processes": 15' in prompt
    assert 'not exhaustive analysis' in prompt


def test_report_explains_sample_without_discarding_saved_events(monkeypatch,tmp_path):
    events=[{'id':str(i),'_evidence':{'index':'archive','id':str(i)},'full_log':'body-'+str(i)} for i in range(70)]
    source=tmp_path/'live_case_evidence.json'
    source.write_text(json.dumps(events))
    original=source.read_bytes()
    monkeypatch.setattr(nodes,'generate_ai_analysis',lambda **k:None)
    monkeypatch.setattr(nodes.debugger,'export_debug_reports',lambda **k:{})
    monkeypatch.setattr(nodes,'attach_html_output',lambda state,result,**k:{**result,'final_report_html_path':None})
    report=nodes._report_live_case({'ioc':'seed','output_dir':str(tmp_path),
        'evidence_assessment':{'event_count':70,'findings':[],'processes':[]}})
    assert 'không phải phân tích toàn bộ' in report['final_report_md']
    assert 'ngoài mẫu' in report['final_report_md']
    assert source.read_bytes()==original
