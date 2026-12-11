"""Durable local analyst conversations. Prior answers are context, never evidence."""
import json
import re
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

_locks = {}
_guard = threading.Lock()


def _connect(root):
    with _guard:
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(root / '.conversations.sqlite3', timeout=15)
        db.row_factory = sqlite3.Row
        db.create_function("CASEFOLD", 1, lambda value: str(value or "").casefold(), deterministic=True)
        db.execute('''CREATE TABLE IF NOT EXISTS exchanges (
            id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL,
            question TEXT NOT NULL, answer TEXT, error TEXT, created_at TEXT NOT NULL)''')
        columns = {r['name'] for r in db.execute('PRAGMA table_info(exchanges)')}
        if 'conversation_id' not in columns:
            db.execute("ALTER TABLE exchanges ADD COLUMN conversation_id TEXT NOT NULL DEFAULT 'default'")
        db.execute('''CREATE TABLE IF NOT EXISTS conversations (
            scope TEXT NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL,
            title_source TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            PRIMARY KEY(scope,id))''')
        db.execute('CREATE INDEX IF NOT EXISTS conversation_thread ON exchanges(scope, conversation_id, id)')
        # Preserve the old single conversation as one selectable conversation per scope.
        db.execute('''INSERT OR IGNORE INTO conversations(scope,id,title,title_source,created_at,updated_at)
            SELECT scope,'default',(SELECT substr(first.question,1,80) FROM exchanges first WHERE first.scope=exchanges.scope AND first.conversation_id='default' ORDER BY first.id LIMIT 1),'first-question',min(created_at),max(created_at)
            FROM exchanges WHERE conversation_id='default' GROUP BY scope''')
        db.commit()
        return db


def read(root, scope, before=None, limit=100, conversation_id=None):
    with closing(_connect(root)) as db:
        rows = db.execute('SELECT * FROM exchanges WHERE scope=? AND conversation_id=? AND id<? ORDER BY id DESC LIMIT ?',
                          (scope, conversation_id or 'default', before or 9223372036854775807, limit + 1)).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    return {'messages': [{'id': r['id'], 'question': r['question'],
                         'answer': json.loads(r['answer']) if r['answer'] else None,
                         'error': r['error'], 'createdAt': r['created_at']} for r in reversed(rows)],
            'nextBefore': rows[-1]['id'] if more else None}


def context(root, scope, question, conversation_id=None):
    """Bound prompt size; retain recent turns plus older matching analyses with refs."""
    with closing(_connect(root)) as db:
        recent = db.execute('SELECT * FROM exchanges WHERE scope=? AND conversation_id=? AND answer IS NOT NULL ORDER BY id DESC LIMIT 8', (scope, conversation_id or 'default')).fetchall()
        words = list(dict.fromkeys(re.findall(r'[\w.:-]{3,}', question.casefold())))[:12]
        older = []
        if words:
            clauses = ' OR '.join('(lower(question) LIKE ? OR lower(answer) LIKE ?)' for _ in words)
            args = [scope]
            excluded = ','.join('?' for _ in recent) or '0'
            args.extend(r['id'] for r in recent)
            for word in words:
                args.extend(['%' + word + '%'] * 2)
            older = db.execute(f'SELECT * FROM exchanges WHERE scope=? AND id NOT IN ({excluded}) AND answer IS NOT NULL AND ({clauses}) ORDER BY id DESC LIMIT 6', args).fetchall()
    history = []
    for row in [*sorted(older, key=lambda r: r['id']), *reversed(recent)]:
        answer = json.loads(row['answer'])
        history.append({'question': row['question'], 'answer': str(answer.get('answer', ''))[:6000],
                        'citations': answer.get('citations', [])[:30],
                        'retrieval': {'case_ids': (answer.get('retrieval') or {}).get('case_ids', [])},
                        'createdAt': row['created_at'], 'conversationId': row['conversation_id'],
                        'activeConversation': row['conversation_id'] == (conversation_id or 'default'), 'contextOnly': True})
    return history


def exchange(root, scope, question, respond, legacy=None, conversation_id=None):
    question = str(question or '').strip()
    if not question or len(question) > 2000:
        raise ValueError('question must be 1..2000 characters')
    conversation_id = conversation_id or 'default'
    with _guard:
        lock = _locks.setdefault((str(Path(root).resolve()), scope, conversation_id), threading.Lock())
    with lock:
        with closing(_connect(root)) as db, db:
            existing = db.execute('SELECT 1 FROM conversations WHERE scope=? AND id=?', (scope, conversation_id)).fetchone()
            if not existing and conversation_id != 'default':
                raise ValueError('Conversation not found in this scope')
            now = datetime.now(timezone.utc).isoformat()
            db.execute('INSERT OR IGNORE INTO conversations VALUES(?,?,?,?,?,?)',
                       (scope, conversation_id, question[:80], 'first-question', now, now))
            db.execute("UPDATE conversations SET title=CASE WHEN title_source='placeholder' THEN ? ELSE title END, title_source=CASE WHEN title_source='placeholder' THEN 'first-question' ELSE title_source END,updated_at=? WHERE scope=? AND id=?",
                       (question[:80], now, scope, conversation_id))
            # Import the old tab history only once, when no server history exists.
            if legacy and not db.execute('SELECT 1 FROM exchanges WHERE scope=? AND conversation_id=? LIMIT 1', (scope, conversation_id)).fetchone():
                if not isinstance(legacy, list) or len(legacy) > 200:
                    raise ValueError('Invalid legacy history')
                for item in legacy:
                    if not isinstance(item, dict) or not isinstance(item.get('question'), str):
                        continue
                    answer = item.get('answer')
                    if isinstance(answer, str):
                        answer = {'answer': answer, 'citations': item.get('citations', []), 'retrieval': item.get('retrieval'), 'mode': 'search', 'answerable': False, 'missing': ['Imported browser history; reverify saved evidence.']}
                    if isinstance(answer, dict):
                        db.execute('INSERT INTO exchanges(scope,conversation_id,question,answer,created_at) VALUES(?,?,?,?,?)',
                                   (scope, conversation_id, item['question'][:2000], json.dumps(answer, ensure_ascii=False), datetime.now(timezone.utc).isoformat()))
            identifier = db.execute('INSERT INTO exchanges(scope,conversation_id,question,created_at) VALUES(?,?,?,?)',
                                    (scope, conversation_id, question, datetime.now(timezone.utc).isoformat())).lastrowid
        try:
            answer = respond(context(root, scope, question, conversation_id))
            with closing(_connect(root)) as db, db:
                db.execute('UPDATE exchanges SET answer=? WHERE id=?', (json.dumps(answer, ensure_ascii=False), identifier))
                title = answer.get('conversationTitle')
                if answer.get('mode') == 'llm' and isinstance(title, str) and title.strip() and len(title) <= 80:
                    db.execute("UPDATE conversations SET title=?,title_source='ai' WHERE scope=? AND id=? AND title_source='first-question'",
                               (title.strip(), scope, conversation_id))
            return {**answer, 'messageId': identifier, 'conversationId': conversation_id}
        except Exception:
            with closing(_connect(root)) as db, db:
                db.execute('UPDATE exchanges SET error=? WHERE id=?', ('Answer unavailable; question retained. Please retry.', identifier))
            raise


def list_conversations(root, scope, search=""):
    with closing(_connect(root)) as db:
        rows = db.execute("""SELECT c.*,
            (SELECT count(*) FROM exchanges e WHERE e.scope=c.scope AND e.conversation_id=c.id) AS turns,
            (SELECT question FROM exchanges e WHERE e.scope=c.scope AND e.conversation_id=c.id ORDER BY e.id DESC LIMIT 1) AS preview
            FROM conversations c WHERE scope=? AND (?='' OR instr(CASEFOLD(c.title),?)>0 OR EXISTS(
                SELECT 1 FROM exchanges e WHERE e.scope=c.scope AND e.conversation_id=c.id
                AND (instr(CASEFOLD(e.question),?)>0 OR instr(CASEFOLD(e.answer),?)>0)))
            ORDER BY updated_at DESC,id""", (scope, *([str(search or '').strip().casefold()[:500]] * 4))).fetchall()
    return {'items': [{'id': r['id'], 'title': r['title'], 'titleSource': r['title_source'],
                       'createdAt': r['created_at'], 'updatedAt': r['updated_at'],
                       'turnCount': r['turns'], 'preview': (r['preview'] or '')[:180]} for r in rows]}


def create(root, scope):
    identifier = str(uuid4())
    now = datetime.now(timezone.utc).isoformat()
    with closing(_connect(root)) as db, db:
        db.execute('INSERT INTO conversations VALUES(?,?,?,?,?,?)',
                   (scope, identifier, 'Hội thoại mới', 'placeholder', now, now))
    return {'id': identifier}


def rename(root, scope, identifier, title):
    if not isinstance(title, str) or not 1 <= len(title.strip()) <= 120:
        raise ValueError('Conversation title must be 1..120 characters')
    with closing(_connect(root)) as db, db:
        changed = db.execute("UPDATE conversations SET title=?,title_source='analyst' WHERE scope=? AND id=?",
                             (title.strip(), scope, identifier)).rowcount
        if not changed:
            raise ValueError('Conversation not found in this scope')
    return {'id': identifier, 'title': title.strip(), 'titleSource': 'analyst'}
