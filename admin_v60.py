"""Administrative controls and bounded maintenance; no source collection."""
import time
import shutil

CAPS = ('members', 'groups', 'keywords')

class Admin60:
    def __init__(self, db, access):
        self.db, self.access = db, access
        db.executescript('''CREATE TABLE IF NOT EXISTS v60_denials(uid INTEGER, cap TEXT, PRIMARY KEY(uid,cap));
        CREATE TABLE IF NOT EXISTS v60_plans(uid INTEGER PRIMARY KEY, plan TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS v60_audit_time ON v20_audit(at);
        CREATE INDEX IF NOT EXISTS v60_ticket_uid ON v50_tickets(uid,closed);''')
    def set_cap(self, actor, uid, cap, enabled):
        if actor != self.access.owner or self.access.role(uid) not in ('admin','manager') or cap not in CAPS: return False
        with self.db:
            if enabled: self.db.execute('DELETE FROM v60_denials WHERE uid=? AND cap=?',(uid,cap))
            else: self.db.execute('INSERT OR IGNORE INTO v60_denials VALUES(?,?)',(uid,cap))
            self.db.execute('INSERT INTO v20_audit VALUES(?,?,?,?)',(int(time.time()),actor,'cap_'+cap+('_on' if enabled else '_off'),uid))
        return True
    def set_plan(self, actor, uid, plan):
        if not self.access.can(actor,'members') or self.access.role(actor) not in ('owner','admin') or self.access.role(uid)!='user' or plan not in ('basic','vip','premium'): return False
        with self.db:
            self.db.execute('INSERT OR REPLACE INTO v60_plans VALUES(?,?)',(uid,plan))
            self.db.execute('INSERT INTO v20_audit VALUES(?,?,?,?)',(int(time.time()),actor,'plan_'+plan,uid))
        return True
    def plan(self, uid):
        row=self.db.execute('SELECT plan FROM v60_plans WHERE uid=?',(uid,)).fetchone()
        return row[0] if row else 'standard (10 lệnh/phút)'
    def audit(self, actor, page):
        if self.access.role(actor) not in ('owner','admin') or not 1<=page<=1000: return []
        return self.db.execute('SELECT at,actor,action,target FROM v20_audit ORDER BY rowid DESC LIMIT 15 OFFSET ?',(15*(page-1),)).fetchall()
    def own_tickets(self, uid):
        if not self.access.role(uid): return []
        return self.db.execute('SELECT id,created,closed FROM v50_tickets WHERE uid=? ORDER BY id DESC LIMIT 10',(uid,)).fetchall()
    def cleanup(self):
        now=int(time.time())
        with self.db:
            self.db.execute('DELETE FROM v20_rate WHERE window<?',(now//60-1440,))
            self.db.execute('DELETE FROM v50_retry WHERE id NOT IN (SELECT id FROM v25_scan_history)')
            self.db.execute('DELETE FROM v50_reminders WHERE expiry<?',(now-30*86400,))
            self.db.execute('DELETE FROM v50_keys WHERE until_at<?',(now-30*86400,))
            self.db.execute('DELETE FROM v30_claims WHERE day<date(\'now\',\'-7 days\')')
    def storage(self, root):
        free=shutil.disk_usage(root).free//1048576
        return f'SQLite: {(root / "intel.db").stat().st_size//1024} KiB | Disk free: {free} MiB. Persistent mount not verified.'
