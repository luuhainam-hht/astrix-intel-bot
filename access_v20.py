"""Persistent access control. No Telegram credentials or source messages stored."""
import time

class Access:
    def __init__(self, db, owner):
        self.db, self.owner = db, owner
        db.executescript('''CREATE TABLE IF NOT EXISTS v20_users(id INTEGER PRIMARY KEY, status TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user');
        CREATE TABLE IF NOT EXISTS v20_groups(id INTEGER PRIMARY KEY,status TEXT NOT NULL, requester INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS v20_public(id INTEGER PRIMARY KEY, summary TEXT NOT NULL, category TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS v20_saved(uid INTEGER, item INTEGER, PRIMARY KEY(uid,item));
        CREATE TABLE IF NOT EXISTS v20_audit(at INTEGER, actor INTEGER, action TEXT, target INTEGER);
        CREATE TABLE IF NOT EXISTS v30_expiry(uid INTEGER PRIMARY KEY, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS v60_denials(uid INTEGER, cap TEXT, PRIMARY KEY(uid,cap));
        CREATE TABLE IF NOT EXISTS v60_plans(uid INTEGER PRIMARY KEY, plan TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS v20_rate(uid INTEGER PRIMARY KEY, window INTEGER, n INTEGER);''')
    def role(self, uid):
        if uid == self.owner: return 'owner'
        row=self.db.execute('SELECT status,role FROM v20_users WHERE id=?',(uid,)).fetchone()
        expiry=self.db.execute('SELECT expires FROM v30_expiry WHERE uid=?',(uid,)).fetchone()
        return row[1] if row and row[1] in ('user','admin','manager') and row[0]=='approved' and (not expiry or expiry[0]>time.time()) else None
    def status(self, uid):
        if uid == self.owner: return 'approved'
        row=self.db.execute('SELECT status FROM v20_users WHERE id=?',(uid,)).fetchone()
        return row[0] if row else 'new'
    def request(self, uid):
        if uid==self.owner: return False
        cur=self.db.execute("INSERT OR IGNORE INTO v20_users(id,status) VALUES(?,'pending')",(uid,)); self.db.commit(); return bool(cur.rowcount)
    def audit(self, actor, action, target):
        self.db.execute('INSERT INTO v20_audit VALUES(?,?,?,?)',(int(time.time()),actor,action,target)); self.db.commit()
    def can(self, uid, cap):
        role=self.role(uid)
        return role=="owner" or (role in ("admin","manager") and not self.db.execute("SELECT 1 FROM v60_denials WHERE uid=? AND cap=?",(uid,cap)).fetchone())
    def change(self, actor, target, action):
        role=self.role(actor)
        if target==self.owner or target<=0 or role not in ('owner','admin','manager'): return False
        target_row=self.db.execute('SELECT role FROM v20_users WHERE id=?',(target,)).fetchone()
        current=target_row[0] if target_row else None
        if action in ('admin','manager','user'):
            if role!='owner' or self.status(target)!='approved': return False
            self.db.execute('UPDATE v20_users SET role=? WHERE id=?',(action,target))
        elif action in ('approve','reject','ban','unban'):
            if not self.can(actor,'members'): return False
            if role!='owner' and current in ('admin','manager'): return False
            if role=='manager' and action in ('ban','unban'): return False
            old=self.status(target)
            if (action in ('approve','reject') and old!='pending') or (action=='unban' and old!='banned') or (action=='ban' and old not in ('pending','approved','rejected')): return False
            status={'approve':'approved','reject':'rejected','ban':'banned','unban':'pending'}[action]
            self.db.execute("UPDATE v20_users SET status=?,role='user' WHERE id=?",(status,target))
            self.db.execute('DELETE FROM v30_expiry WHERE uid=?',(target,))
        else: return False
        self.audit(actor,action,target); return True
    def group_ok(self, gid):
        row=self.db.execute('SELECT status FROM v20_groups WHERE id=?',(gid,)).fetchone(); return bool(row and row[0]=='approved')
    def group_request(self, gid, uid):
        if gid>=0: return False
        cur=self.db.execute("INSERT OR IGNORE INTO v20_groups VALUES(?,'pending',?)",(gid,uid)); self.db.commit(); return bool(cur.rowcount)
    def group_change(self, actor, gid, approve):
        if not self.can(actor,'groups') or gid>=0: return False
        cur=self.db.execute("UPDATE v20_groups SET status=? WHERE id=?",('approved' if approve else 'rejected',gid)); self.audit(actor,'group_approve' if approve else 'group_revoke',gid); return bool(cur.rowcount)
    def rate(self, uid, limit=10):
        if self.role(uid)=="user":
            row=self.db.execute("SELECT plan FROM v60_plans WHERE uid=?",(uid,)).fetchone()
            if row: limit=min(limit,{"basic":5,"vip":8,"premium":10}.get(row[0],5))
        w=int(time.time())//60
        self.db.execute('INSERT INTO v20_rate VALUES(?,?,1) ON CONFLICT(uid) DO UPDATE SET n=CASE WHEN window=excluded.window THEN n+1 ELSE 1 END,window=excluded.window',(uid,w)); self.db.commit()
        return self.db.execute('SELECT n FROM v20_rate WHERE uid=?',(uid,)).fetchone()[0]<=limit
