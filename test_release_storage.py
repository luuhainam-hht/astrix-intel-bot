import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from backup_v60 import snapshot
from release_storage import restore_snapshot, prune_snapshots
from access_v20 import Access
from upgrade_v30 import Membership, MultiSchedule
from enterprise_v50 import Enterprise
from admin_v60 import Admin60

class ReleaseTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'data'; root.mkdir()
            with closing(sqlite3.connect(root/'intel.db')) as db, db:
                db.execute('CREATE TABLE intel(id INTEGER PRIMARY KEY)')
                a=Access(db,1); a.request(2); a.change(1,2,'approve')
            (root/'config.json').write_text('{"keywords":["python"]}')
            snap=snapshot(root); dst=restore_snapshot(snap,Path(tmp)/'restored')
            self.assertEqual((dst/'config.json').read_bytes(),(root/'config.json').read_bytes())
            with closing(sqlite3.connect(dst/'intel.db')) as db, db:
                self.assertEqual(Access(db,1).role(2),'user')
            with self.assertRaises(ValueError): restore_snapshot(snap,dst)
            self.assertTrue((root/'intel.db').exists())
    def test_bad_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/'config.json').write_text('{}'); (root/'intel.db').write_text('bad')
            with self.assertRaises(sqlite3.DatabaseError): restore_snapshot(root,root/'restored')
            self.assertFalse((root/'restored').exists())
    def test_plan_denial(self):
        with closing(sqlite3.connect(':memory:')) as db, db:
            a=Access(db,1); m=Membership(db,a); MultiSchedule(db); Enterprise(db,a,m); x=Admin60(db,a)
            for uid in (2,3): a.request(uid); a.change(1,uid,'approve')
            a.change(1,2,'admin'); x.set_cap(1,2,'members',False)
            self.assertFalse(x.set_plan(2,3,'vip'))
    def test_pruning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); folder=root/'backups'; folder.mkdir()
            for i in (1,2,3): (folder/f'snapshot_2026010{i}_000000_000000').mkdir()
            (folder/'snapshot_manual').mkdir(); prune_snapshots(root,2)
            self.assertFalse((folder/'snapshot_20260101_000000_000000').exists())
            self.assertTrue((folder/'snapshot_manual').exists())
    def test_bad_role(self):
        with closing(sqlite3.connect(':memory:')) as db, db:
            a=Access(db,1); db.execute("INSERT INTO v20_users VALUES(2,'approved','owner')")
            self.assertIsNone(a.role(2))
