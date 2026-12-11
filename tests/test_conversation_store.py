"""Persistence, scope isolation, recovery and bounded historical context."""
import importlib
from concurrent.futures import ThreadPoolExecutor

import pytest

from orchestrator import conversation_store as store


def answer(text):
    return {'answer': text, 'citations': [{'ref': 'query:q1'}], 'retrieval': {'case_ids': ['one']}}


def test_persists_after_module_reload_and_keeps_scopes_separate(tmp_path):
    store.exchange(tmp_path, 'global', 'Investigate windows01', lambda history: answer('Unconfirmed C2'))
    reloaded = importlib.reload(store)
    assert reloaded.read(tmp_path, 'global')['messages'][0]['answer']['answer'] == 'Unconfirmed C2'
    assert reloaded.read(tmp_path, 'case:one')['messages'] == []
    seen = []
    reloaded.exchange(tmp_path, 'global', 'What supports that?', lambda history: (seen.extend(history), answer('Read actual query'))[1])
    assert seen[0]['answer'] == 'Unconfirmed C2'
    assert seen[0]['citations'] == [{'ref': 'query:q1'}]
    assert seen[0]['contextOnly'] is True


def test_old_related_analysis_retrieved_and_history_paginated(tmp_path):
    store.exchange(tmp_path, 'global', 'host-unique C2', lambda _: answer('Old assessment'))
    for i in range(15):
        store.exchange(tmp_path, 'global', f'unrelated {i}', lambda _: answer('Other'))
    context = store.context(tmp_path, 'global', 'host-unique')
    assert len(context) == 9
    assert context[0]['answer'] == 'Old assessment'
    page = store.read(tmp_path, 'global', limit=10)
    previous = store.read(tmp_path, 'global', before=page['nextBefore'], limit=10)
    assert len(page['messages']) + len(previous['messages']) == 16
    assert not {m['id'] for m in page['messages']} & {m['id'] for m in previous['messages']}


def test_failure_retains_question_and_legacy_import_is_once(tmp_path):
    legacy = [{'question': 'old question', 'answer': answer('old analysis')}]
    def fail(_):
        raise RuntimeError('offline')
    with pytest.raises(RuntimeError):
        store.exchange(tmp_path, 'global', 'new question', fail, legacy)
    messages = store.read(tmp_path, 'global')['messages']
    assert messages[-1]['question'] == 'new question' and messages[-1]['error']
    store.exchange(tmp_path, 'global', 'retry', lambda _: answer('done'), legacy)
    assert len(store.read(tmp_path, 'global')['messages']) == 3
    assert len(store.context(tmp_path, 'global', 'retry')) == 2


def test_parallel_turns_are_serialized_without_lost_updates(tmp_path):
    def run(i):
        return store.exchange(tmp_path, 'global', str(i), lambda history: answer(str(len(history))))
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(run, range(4)))
    assert [m['answer']['answer'] for m in store.read(tmp_path, 'global')['messages']] == ['0', '1', '2', '3']


def test_invalid_question_does_not_create_exchange(tmp_path):
    with pytest.raises(ValueError):
        store.exchange(tmp_path, 'global', ' ', lambda _: answer('no'))
    assert store.read(tmp_path, 'global')['messages'] == []


def test_migrates_original_single_conversation_without_losing_messages(tmp_path):
    import sqlite3
    with sqlite3.connect(tmp_path / '.conversations.sqlite3') as db:
        db.execute('CREATE TABLE exchanges(id INTEGER PRIMARY KEY, scope TEXT, question TEXT, answer TEXT, error TEXT, created_at TEXT)')
        db.execute('INSERT INTO exchanges VALUES(1,?,?,?,?,?)', ('global', 'Original first question', '{"answer":"Original analysis"}', None, '2026-12-01T00:00:00Z'))
        db.execute('INSERT INTO exchanges VALUES(2,?,?,?,?,?)', ('global', 'Follow up', None, None, '2026-12-02T00:00:00Z'))
    items = store.list_conversations(tmp_path, 'global')['items']
    assert items[0]['id'] == 'default' and items[0]['turnCount'] == 2
    assert items[0]['title'] == 'Original first question'
    assert store.read(tmp_path, 'global')['messages'][0]['answer']['answer'] == 'Original analysis'
    assert len(store.list_conversations(tmp_path, 'global')['items']) == 1


def test_selectable_threads_rename_and_cross_thread_context(tmp_path):
    one = store.create(tmp_path, 'global')['id']
    two = store.create(tmp_path, 'global')['id']
    store.exchange(tmp_path, 'global', 'windows01 observed process', lambda _: answer('old analysis'), conversation_id=one)
    store.exchange(tmp_path, 'global', 'windows01 current question', lambda _: answer('new analysis'), conversation_id=two)
    assert len(store.read(tmp_path, 'global', conversation_id=one)['messages']) == 1
    assert store.read(tmp_path, 'global', conversation_id=two)['messages'][0]['question'] == 'windows01 current question'
    history = store.context(tmp_path, 'global', 'windows01', two)
    assert history[0]['activeConversation'] is False
    assert history[-1]['activeConversation'] is True
    assert store.list_conversations(tmp_path, 'global')['items'][0]['title'] == 'windows01 current question'
    store.rename(tmp_path, 'global', two, 'Analyst title')
    store.exchange(tmp_path, 'global', 'Follow up', lambda _: answer('more'), conversation_id=two)
    item = next(i for i in store.list_conversations(tmp_path, 'global')['items'] if i['id'] == two)
    assert item['title'] == 'Analyst title' and item['titleSource'] == 'analyst'
    assert item['turnCount'] == 2
    assert store.list_conversations(tmp_path, 'case:one')['items'] == []
    with pytest.raises(ValueError):
        store.exchange(tmp_path, 'case:one', 'Cross scope', lambda _: answer('no'), conversation_id=one)
    assert store.context(tmp_path, 'case:one', 'windows01') == []


def test_search_finds_title_question_and_analysis_with_unicode_and_scope(tmp_path):
    first = store.create(tmp_path, 'global')['id']
    other = store.create(tmp_path, 'global')['id']
    store.exchange(tmp_path, 'global', 'Đối chiếu trên cây cedar', lambda _: answer('Unique result: DNS change'), conversation_id=first)
    store.exchange(tmp_path, 'global', 'Something else', lambda _: answer('Unrelated result'), conversation_id=other)
    for query in ('ĐỐI CHIẾU', 'cedar', 'dns CHANGE'):
        assert [c['id'] for c in store.list_conversations(tmp_path, 'global', query)['items']] == [first]
    assert store.list_conversations(tmp_path, 'case:one', 'cedar')['items'] == []


def test_ai_conversation_title_never_overwrites_an_analyst_title(tmp_path):
    identifier = store.create(tmp_path, 'global')['id']
    response = {**answer('Analysis'), 'mode': 'llm', 'conversationTitle': 'Observed scheduled job'}
    store.exchange(tmp_path, 'global', 'Explain the saved job', lambda _: response, conversation_id=identifier)
    assert store.list_conversations(tmp_path, 'global')['items'][0]['title'] == 'Observed scheduled job'
    store.rename(tmp_path, 'global', identifier, 'Analyst label')
    store.exchange(tmp_path, 'global', 'Follow-up', lambda _: response, conversation_id=identifier)
    assert store.list_conversations(tmp_path, 'global')['items'][0]['title'] == 'Analyst label'
