import io
import json
import os
import sqlite3
import unittest
from unittest.mock import patch

from access_v20 import Access
from check_config import check_live
from enterprise_v50 import Enterprise
from scan_v24 import ScanSchedule
from schema_migrations import MIGRATIONS, migrate
from upgrade_v30 import Membership, MultiSchedule


class _Resp(io.BytesIO):
    def __init__(self, status, payload):
        super().__init__(json.dumps(payload).encode('utf-8'))
        self.status = status
    def __enter__(self): return self
    def __exit__(self, *a): return False


class UpgradeTests(unittest.TestCase):
    def test_check_live_ok_and_no_secret_leak(self):
        calls = []
        def fake_open(req, timeout=10):
            calls.append((req.full_url, dict(req.header_items())))
            if 'getMe' in req.full_url:
                return _Resp(200, {'ok': True, 'result': {'id': 1}})
            return _Resp(200, {'models': [{'name': 'gemini-2.5-flash'}]})
        with patch.dict(os.environ, {'BOT_TOKEN': '123:SECRET_TOK', 'GEMINI_API_KEY': 'SECRET_GEM'}, clear=False):
            self.assertEqual(check_live(opener=fake_open), [])
        self.assertEqual(len(calls), 2)

        def fail_open(req, timeout=10):
            raise OSError('network down')
        with patch.dict(os.environ, {'BOT_TOKEN': '123:SECRET_TOK', 'GEMINI_API_KEY': 'SECRET_GEM'}, clear=False):
            errs = check_live(opener=fail_open)
        self.assertEqual(len(errs), 2)
        joined = '\n'.join(errs)
        self.assertNotIn('SECRET_TOK', joined)
        self.assertNotIn('SECRET_GEM', joined)

    def test_retry_atomic_and_ambiguous_recovery(self):
        db = sqlite3.connect(':memory:')
        access = Access(db, 1)
        members = Membership(db, access)
        sched = MultiSchedule(db)
        ent = Enterprise(db, access, members)
        ident = sched.record('auto', 'report', 'failed')
        self.assertTrue(ent.claim_retry(ident))
        self.assertFalse(ent.claim_retry(ident))
        self.assertEqual(db.execute('SELECT delivery FROM v25_scan_history WHERE id=?', (ident,)).fetchone()[0], 'sending')
        ent.fail_retry(ident)
        self.assertEqual(db.execute('SELECT delivery FROM v25_scan_history WHERE id=?', (ident,)).fetchone()[0], 'failed')
        db.execute('UPDATE v50_retry SET next_at=0 WHERE id=?', (ident,))
        self.assertTrue(ent.claim_retry(ident))
        # Simulate restart while delivery='sending' -> marked ambiguous, not auto-retried
        ScanSchedule(db)
        self.assertEqual(db.execute('SELECT delivery FROM v25_scan_history WHERE id=?', (ident,)).fetchone()[0], 'ambiguous')
        self.assertEqual(ent.retry_candidates(), [])

    def test_schema_migrations_idempotent(self):
        db = sqlite3.connect(':memory:')
        db.execute('CREATE TABLE intel (id INTEGER PRIMARY KEY, digest TEXT UNIQUE, category TEXT, score INTEGER, summary TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP)')
        self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 0)
        v1 = migrate(db)
        self.assertEqual(v1, MIGRATIONS[-1][0])
        self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], v1)
        indexes = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertIn('idx_intel_cat_created', indexes)
        self.assertEqual(migrate(db), v1)


if __name__ == '__main__':
    unittest.main()
