"""Small, disposable list indexes; evidence files remain authoritative."""
import asyncio
import hashlib
import json
import inspect
import time
from pathlib import Path

_entries = {}
_tasks = {}
_locks = {}


def invalidate(root, name):
    key = (str(Path(root).resolve()), name)
    _entries.pop(key, None)
    path = Path(root) / '.web-list-cache' / (hashlib.sha256(repr(key).encode()).hexdigest() + '.json')
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


async def listing(root, name, loader, force=False, ttl=30):
    key = (str(Path(root).resolve()), name)
    path = Path(root) / '.web-list-cache' / (hashlib.sha256(repr(key).encode()).hexdigest() + '.json')

    async def rebuild():
        async with _locks.setdefault(key, asyncio.Lock()):
            value = await loader() if inspect.iscoroutinefunction(loader) else await asyncio.to_thread(loader)
            _entries[key] = (time.time(), value)
            def persist():
                from orchestrator.case_store import _write_json_atomic
                try:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    _write_json_atomic(path, {'version': 1, 'saved_at': time.time(), 'value': value})
                except OSError:
                    pass
            await asyncio.to_thread(persist)
            return value

    async def refresh():
        try:
            return await rebuild()
        finally:
            _tasks.pop(key, None)

    if key not in _entries:
        def seed():
            try:
                value = json.loads(path.read_text(encoding='utf-8'))
                if value.get('version') == 1 and time.time() - value['saved_at'] < 300:
                    return value['saved_at'], value['value']
            except (OSError, ValueError, KeyError, TypeError):
                pass
        saved = await asyncio.to_thread(seed)
        if saved:
            _entries[key] = saved
    cached = _entries.get(key)
    if force or not cached or time.time() - cached[0] > 300:
        task = _tasks.get(key)
        if task:
            await task
            if force:
                return await rebuild()
            return _entries[key][1]
        task = asyncio.create_task(refresh())
        _tasks[key] = task
        return await asyncio.shield(task)
    if time.time() - cached[0] >= ttl and key not in _tasks:
        task = asyncio.create_task(refresh())
        _tasks[key] = task
        # A background refresh failure retains the last readable list.
        task.add_done_callback(lambda t: t.exception() if not t.cancelled() else None)
    return cached[1]
