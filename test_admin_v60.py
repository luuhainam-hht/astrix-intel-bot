import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from access_v20 import Access
from upgrade_v30 import Membership, MultiSchedule
from enterprise_v50 import Enterprise
from shared_v23 import Shared
from admin_v60 import Admin60
from backup_v60 import snapshot

class AdminTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:'); self.a=Access(self.db,1); self.m=Membership(self.db,self.a); MultiSchedule(self.db); self.e=Enterprise(self.db,self.a,self.m); self.x=Admin60(self.db,self.a)
        for i in (2,3,4): self.a.request(i); self.a.change(1,i,'approve')
        self.a.change(1,2,'admin'); self.a.change(1,3,'manager')
    def tearDown(self): self.db.close()
    def test_cap_owner_only(self):
        self.assertFalse(self.x.set_cap(2,3,'members',False)); self.assertFalse(self.x.set_cap(1,1,'members',False))
    def test_member_denial(self):
        self.a.request(5); self.assertTrue(self.x.set_cap(1,2,'members',False)); self.assertFalse(self.a.change(2,5,'approve')); self.assertFalse(self.m.set_days(2,4,30)); self.x.set_cap(1,2,'members',True); self.assertTrue(self.a.change(2,5,'approve'))
    def test_group_denial(self):
        self.a.group_request(-100,4); self.x.set_cap(1,3,'groups',False); self.assertFalse(self.a.group_change(3,-100,True)); self.assertTrue(self.a.group_change(1,-100,True))
    def test_keyword_denial(self):
        s=Shared(self.db,self.a,{'keywords':[]},lambda:None); self.x.set_cap(1,2,'keywords',False); self.assertFalse(s.keyword(2,'python')[0]); self.assertTrue(s.keyword(1,'python')[0])
    def test_plan_limits(self):
        self.assertFalse(self.x.set_plan(3,4,'vip')); self.assertFalse(self.x.set_plan(2,3,'vip')); self.assertTrue(self.x.set_plan(2,4,'basic')); self.assertTrue(all(self.a.rate(4) for _ in range(5))); self.assertFalse(self.a.rate(4))
    def test_ticket_isolation(self):
        i=self.e.ticket(4,'help'); self.assertEqual(self.x.own_tickets(4)[0][0],i); self.assertFalse(self.x.own_tickets(3))
    def test_audit(self): self.assertTrue(self.x.audit(1,1)); self.assertFalse(self.x.audit(4,1)); self.assertFalse(self.x.audit(1,0))
    def test_cleanup(self):
        self.db.execute('INSERT INTO v20_rate VALUES(999,0,1)'); self.db.commit(); self.x.cleanup(); self.assertFalse(self.db.execute('SELECT 1 FROM v20_rate WHERE uid=999').fetchone())
    def test_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.db.execute('CREATE TABLE intel(id INTEGER PRIMARY KEY)'); self.db.commit()
            with closing(sqlite3.connect(root/'intel.db')) as dst, dst: self.db.backup(dst)
            (root/'config.json').write_text('{}'); out=snapshot(root); self.assertTrue((out/'intel.db').exists()); self.assertEqual((out/'config.json').read_text(),'{}'); self.assertTrue((root/'intel.db').exists())
if __name__=='__main__': unittest.main()
