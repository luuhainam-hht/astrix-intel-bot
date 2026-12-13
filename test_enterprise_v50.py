import sqlite3
import unittest
import time
from access_v20 import Access
from upgrade_v30 import Membership, MultiSchedule
from enterprise_v50 import Enterprise

class EnterpriseTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:')
        self.access=Access(self.db,1)
        self.members=Membership(self.db,self.access)
        self.schedule=MultiSchedule(self.db)
        self.ent=Enterprise(self.db,self.access,self.members)
        for uid in (2,3,4):
            self.access.request(uid); self.access.change(1,uid,'approve')
        self.access.change(1,3,'admin')
        self.members.set_days(1,2,1)
    def tearDown(self): self.db.close()
    def test_code_single_use(self):
        code=self.ent.issue(1,30); old=self.members.expiry(2)
        self.assertTrue(self.ent.redeem(2,code)); self.assertEqual(self.members.expiry(2),old+30*86400)
        self.assertFalse(self.ent.redeem(2,code))
    def test_code_permissions(self):
        self.assertIsNone(self.ent.issue(3,30)); code=self.ent.issue(1,30)
        self.assertFalse(self.ent.redeem(3,code)); self.assertFalse(self.ent.redeem(4,code)); self.assertFalse(self.ent.redeem(5,code))
    def test_revoke(self):
        code=self.ent.issue(1,30); self.assertEqual(self.ent.revoke_unused(3),0); self.assertEqual(self.ent.revoke_unused(1),1); self.assertFalse(self.ent.redeem(2,code))
    def test_expired_code(self):
        code=self.ent.issue(1,30); self.db.execute('UPDATE v50_keys SET until_at=0'); self.assertFalse(self.ent.redeem(2,code))
    def test_expired_membership_renewal(self):
        self.db.execute('UPDATE v30_expiry SET expires=0 WHERE uid=2'); self.db.commit(); self.assertIsNone(self.access.role(2)); self.assertTrue(self.ent.redeem(2,self.ent.issue(1,1))); self.assertEqual(self.access.role(2),'user')
    def test_reminders(self):
        self.assertEqual(len(self.ent.reminders()),1); self.ent.preference(2,False); self.assertFalse(self.ent.reminders()); self.ent.preference(2,True); self.ent.mark_reminder(2,self.members.expiry(2)); self.assertFalse(self.ent.reminders())
    def test_retry(self):
        ident=self.schedule.record('auto','aggregate','failed'); self.schedule.record('manual','aggregate','failed'); self.assertEqual(self.ent.retry_candidates(),[(ident,'aggregate')]); self.ent.claim_retry(ident); self.assertFalse(self.ent.retry_candidates()); self.db.execute('UPDATE v50_retry SET next_at=0,attempts=3'); self.assertFalse(self.ent.retry_candidates())
    def test_ticket(self):
        ident=self.ent.ticket(2,'Help'); self.assertIsNotNone(ident); self.assertFalse(self.ent.close_ticket(2,ident)); self.assertTrue(self.ent.close_ticket(3,ident)); self.assertEqual(self.db.execute('SELECT body FROM v50_tickets').fetchone()[0],'')
    def test_admin_cannot_promote(self):
        self.assertFalse(self.access.change(3,2,'admin')); self.assertFalse(self.access.change(3,1,'ban'))
    def test_pending_and_banned(self):
        self.access.change(1,2,'ban'); self.assertFalse(self.ent.redeem(2,self.ent.issue(1,30))); self.assertIsNone(self.ent.ticket(2,'Help'))
if __name__=='__main__': unittest.main()
