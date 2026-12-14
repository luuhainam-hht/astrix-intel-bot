import sqlite3
import unittest
from access_v20 import Access
from full_admin import CommandRestrictions
from approval_ui import ApprovalUI

class ApprovalUITests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:')
        self.a=Access(self.db,1)
        self.r=CommandRestrictions(self.db,self.a)
        self.ui=ApprovalUI(self.a,self.r)
        for uid in (2,3,4):
            self.a.request(uid); self.a.change(1,uid,'approve')
        self.a.change(1,2,'admin'); self.a.change(1,3,'manager')
        self.a.group_request(-5557194744,4)
        self.a.request(5)
    def tearDown(self): self.db.close()
    def test_group_signed_id_and_stale_button(self):
        gid=-5557194744
        self.assertTrue(self.ui.apply(1,'g',gid,'approvegroup'))
        self.assertTrue(self.a.group_ok(gid))
        self.assertFalse(self.ui.apply(1,'g',gid,'rejectgroup'))
        self.assertFalse(self.ui.apply(1,'g',-gid,'approvegroup'))
        self.assertTrue(self.ui.apply(1,'g',gid,'revokegroup'))
    def test_group_denials(self):
        gid=-5557194744
        self.assertFalse(self.ui.apply(4,'g',gid,'approvegroup'))
        self.r.set(1,2,'approvegroup',False)
        self.assertFalse(self.ui.apply(2,'g',gid,'approvegroup'))
        self.db.execute("INSERT INTO v60_denials VALUES(3,'groups')")
        self.assertFalse(self.ui.apply(3,'g',gid,'rejectgroup'))
        self.assertTrue(self.ui.apply(1,'g',gid,'rejectgroup'))
    def test_user_role(self):
        self.assertTrue(self.ui.apply(2,'u',5,'approve'))
        self.assertFalse(self.ui.apply(2,'u',5,'role_admin'))
        self.assertFalse(self.ui.apply(2,'u',3,'ban'))
        self.assertTrue(self.ui.apply(1,'u',5,'role_admin'))
        self.assertFalse(self.ui.apply(1,'u',1,'ban'))
    def test_page_and_callback_size(self):
        text,rows=self.ui.page(1,'pending')
        self.assertTrue(any('-5557194744' in data for row in rows for _,data in row))
        self.assertEqual(self.ui.page(4,'pending')[1],[])
        self.assertTrue(all(len(data.encode())<=64 for row in rows for _,data in row))
        self.r.set(1,2,'pending',False)
        self.assertEqual(self.ui.page(2,'pending')[1],[])
