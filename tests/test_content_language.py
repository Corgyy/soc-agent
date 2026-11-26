import json
import pytest
from orchestrator.content_language import translate_content


def test_translation_preserves_headings_numbers_commands_and_citations():
    text = '# Findings\nObserved `nmap -sV` from 192.0.2.1, 12 records. query:actual-query'
    def model(prompt):
        texts = json.loads(prompt.split('TEXTS: ', 1)[1])
        return json.dumps({'translations': [texts[0].replace('Observed', 'Quan sát').replace('records', 'bản ghi')]})
    result = translate_content([text], llm_call=model)[0]
    assert result.startswith('# Findings\nQuan sát')
    assert '`nmap -sV`' in result and '192.0.2.1' in result and '12' in result
    assert 'query:actual-query' in result


def test_missing_or_changed_literals_keep_original_instead_of_bad_translation():
    with pytest.raises(ValueError, match='technical literals'):
        translate_content(['Observed 12 records'], llm_call=lambda _: '{"translations":["Có 99 bản ghi"]}')


def test_translation_shape_and_unavailable_provider_are_explicit():
    assert translate_content([], llm_call=lambda _: None) == []
    with pytest.raises(ValueError, match='unavailable'):
        translate_content(['Explanation'], llm_call=lambda _: None)
    with pytest.raises(ValueError, match='array of strings'):
        translate_content({'text': 'wrong shape'})
