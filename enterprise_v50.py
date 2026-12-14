"""Local membership operations; no additional collection of source content."""
import hashlib
import secrets
import time

class Enterprise:
    def __init__(self, db, access, membership):
        self.db, self.access, self.membership = db, access, membership
        db.executescript('''CREATE TABLE IF NOT EXISTS v50_keys(digest TEXT PRIMARY KEY, days INTEGER NOT NULL, until_at INTEGER NOT NULL, used_by INTEGER, revoked INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS v50_reminders(uid INTEGER, expiry INTEGER, PRIMARY KEY(uid,expiry));
        CREATE TABLE IF NOT EXISTS v50_prefs(uid INTEGER PRIMARY KEY, reminders INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS v50_retry(id INTEGER PRIMARY KEY, attempts INTEGER NOT NULL, next_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS v50_tickets(id INTEGER PRIMARY KEY, uid INTEGER NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL, closed INTEGER NOT NULL DEFAULT 0);''')
    def issue(self, actor, days):
        if self.access.role(actor) != 'owner' or not 1 <= days <= 365: return None
        token = secrets.token_urlsafe(24)
        with self.db:
            self.db.execute('INSERT INTO v50_keys(digest,days,until_at) VALUES(?,?,?)',(self.digest(token),days,int(time.time())+86400))
        self.access.audit(actor,'license_issue',0)
        return token
    @staticmethod
    def digest(token): return hashlib.sha256(token.encode()).hexdigest()
    def redeem(self, uid, token):
        # Codes extend approved members only; never grant roles or bypass approval.
        if uid == self.access.owner or self.access.status(uid)!='approved' or len(token)>100: return False
        row=self.db.execute('SELECT role FROM v20_users WHERE id=?',(uid,)).fetchone()
        if not row or row[0]!='user': return False
        now=int(time.time())
        with self.db:
            key=self.db.execute('SELECT days FROM v50_keys WHERE digest=? AND used_by IS NULL AND revoked=0 AND until_at>?',(self.digest(token),now)).fetchone()
            if not key: return False
            old=self.membership.expiry(uid)
            if old is None: return False # Do not replace lifetime access with a finite term.
            if not self.db.execute('UPDATE v50_keys SET used_by=? WHERE digest=? AND used_by IS NULL AND revoked=0',(uid,self.digest(token))).rowcount: return False
            self.db.execute('INSERT OR REPLACE INTO v30_expiry VALUES(?,?)',(uid,max(now,old)+key[0]*86400))
            self.db.execute('INSERT INTO v20_audit VALUES(?,?,?,?)',(now,uid,'license_redeem',uid))
        return True
    def revoke_unused(self,actor):
        if actor!=self.access.owner: return 0
        with self.db: n=self.db.execute('UPDATE v50_keys SET revoked=1 WHERE used_by IS NULL AND revoked=0').rowcount
        self.access.audit(actor,'license_revoke_unused',0); return n
    def reminders(self):
        now=int(time.time())
        return self.db.execute('''SELECT e.uid,e.expires FROM v30_expiry e JOIN v20_users u ON u.id=e.uid LEFT JOIN v50_prefs p ON p.uid=e.uid WHERE u.status='approved' AND e.expires>? AND e.expires<=? AND COALESCE(p.reminders,1)=1 AND NOT EXISTS(SELECT 1 FROM v50_reminders r WHERE r.uid=e.uid AND r.expiry=e.expires) LIMIT 20''',(now,now+3*86400)).fetchall()
    def mark_reminder(self,uid,expiry):
        with self.db: self.db.execute('INSERT OR IGNORE INTO v50_reminders VALUES(?,?)',(uid,expiry))
    def preference(self,uid,on):
        with self.db: self.db.execute('INSERT OR REPLACE INTO v50_prefs VALUES(?,?)',(uid,int(on)))
    def retry_candidates(self):
        return self.db.execute("SELECT h.id,h.report FROM v25_scan_history h LEFT JOIN v50_retry r ON h.id=r.id WHERE h.mode='auto' AND h.delivery='failed' AND COALESCE(r.attempts,0)<3 AND COALESCE(r.next_at,0)<=? ORDER BY h.id DESC LIMIT 1",(int(time.time()),)).fetchall()
    def claim_retry(self,ident):
        now=int(time.time())
        with self.db:
            cur=self.db.execute("UPDATE v25_scan_history SET delivery='sending' WHERE id=? AND mode='auto' AND delivery='failed' AND NOT EXISTS(SELECT 1 FROM v50_retry r WHERE r.id=v25_scan_history.id AND (r.attempts>=3 OR r.next_at>?))",(ident,now))
            if not cur.rowcount: return False
            self.db.execute('INSERT INTO v50_retry VALUES(?,1,?) ON CONFLICT(id) DO UPDATE SET attempts=attempts+1,next_at=excluded.next_at',(ident,now+900))
        return True
    def fail_retry(self,ident):
        with self.db: self.db.execute("UPDATE v25_scan_history SET delivery='failed' WHERE id=? AND delivery='sending'",(ident,))
    def ticket(self,uid,body):
        if not self.access.role(uid) or not 1<=len(body)<=300: return None
        if self.db.execute('SELECT count(*) FROM v50_tickets WHERE uid=? AND closed=0',(uid,)).fetchone()[0]>=2: return None
        with self.db: return self.db.execute('INSERT INTO v50_tickets(uid,body,created) VALUES(?,?,?)',(uid,body,int(time.time()))).lastrowid
    def close_ticket(self,actor,ident):
        if self.access.role(actor) not in ('owner','admin'): return False
        with self.db: n=self.db.execute('UPDATE v50_tickets SET closed=1,body=\'\' WHERE id=? AND closed=0',(ident,)).rowcount
        if n: self.access.audit(actor,'ticket_close',ident)
        return bool(n)
