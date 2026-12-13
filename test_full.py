import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from access_v20 import Access
from full_admin import CommandRestrictions
from backup_v60 import snapshot
from encrypted_backup import encrypt_snapshot, restore_encrypted

class FullTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:'); self.a=Access(self.db,1); self.r=CommandRestrictions(self.db,self.a)
        for uid in (2,3):
            self.a.request(uid); self.a.change(1,uid,'approve')
        self.a.change(1,2,'admin')
    def tearDown(self): self.db.close()
    def test_owner_only(self):
        self.assertFalse(self.r.set(2,2,'approve',False)); self.assertFalse(self.r.set(1,1,'approve',False)); self.assertFalse(self.r.set(1,3,'approve',False))
    def test_command(self):
        self.assertTrue(self.r.set(1,2,'approve',False)); self.assertFalse(self.r.allows(2,'approve')); self.assertTrue(self.r.allows(2,'reject')); self.assertTrue(self.r.allows(1,'approve'))
        self.assertEqual(self.r.denied(2),['approve']); self.assertTrue(self.r.set(1,2,'approve',True)); self.assertTrue(self.r.allows(2,'approve'))
    def test_callbacks(self):
        self.r.set(1,2,'approve',False); self.r.set(1,2,'scanhour',False)
        self.assertFalse(self.r.callback_allowed(2,'v50approve:3')); self.assertTrue(self.r.callback_allowed(2,'v50reject:3')); self.assertFalse(self.r.callback_allowed(2,'v30slot:20:00'))
    def test_not_grant(self):
        self.assertFalse(self.r.set(1,2,'setrole',True)); self.assertFalse(self.a.change(2,3,'admin'))
    def test_backup_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); self.db.execute('CREATE TABLE intel(id INTEGER PRIMARY KEY)'); self.db.commit()
            with closing(sqlite3.connect(root/'intel.db')) as dest, dest: self.db.backup(dest)
            (root/'config.json').write_text('{"keywords":["python"]}')
            key=Fernet.generate_key(); blob=encrypt_snapshot(snapshot(root),key)
            self.assertNotIn(b'keywords',blob)
            with self.assertRaises(InvalidToken): restore_encrypted(blob,Fernet.generate_key(),root/'wrong')
            damaged=bytearray(blob); damaged[len(damaged)//2]^=1
            with self.assertRaises(InvalidToken): restore_encrypted(bytes(damaged),key,root/'bad')
            restored=restore_encrypted(blob,key,root/'restored')
            self.assertEqual((restored/'config.json').read_text(),(root/'config.json').read_text())
            with closing(sqlite3.connect(restored/'intel.db')) as conn, conn: self.assertEqual(Access(conn,1).role(2),'admin')
            with self.assertRaises(ValueError): restore_encrypted(blob,key,restored)
            self.assertTrue((root/'intel.db').exists())
if __name__=='__main__': unittest.main()
