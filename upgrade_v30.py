"""Shared scheduling and membership expiry; no additional source collection."""
import re
import time
from scan_v24 import ScanSchedule

class MultiSchedule(ScanSchedule):
    def __init__(self, db):
        super().__init__(db)
        db.executescript('''CREATE TABLE IF NOT EXISTS v30_slots(minute INTEGER PRIMARY KEY CHECK(minute BETWEEN 0 AND 1439));
        CREATE TABLE IF NOT EXISTS v30_claims(day TEXT, minute INTEGER, PRIMARY KEY(day,minute));
        CREATE TABLE IF NOT EXISTS v30_migrations(name TEXT PRIMARY KEY);''')
        with db:
            if db.execute("INSERT OR IGNORE INTO v30_migrations VALUES('slots')").rowcount:
                _,minute,day,_=self.state()
                db.execute('INSERT INTO v30_slots VALUES(?)',(minute,))
                if day: db.execute('INSERT OR IGNORE INTO v30_claims VALUES(?,?)',(day,minute))
    def slots(self):
        return [r[0] for r in self.db.execute('SELECT minute FROM v30_slots ORDER BY minute')]
    def text(self):
        return ', '.join(f'{n//60:02d}:{n%60:02d}' for n in self.slots())
    def set_slots(self, value):
        values=value.split()
        if not 1<=len(values)<=3 or any(not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',v) for v in values): return False
        slots=sorted({int(v[:2])*60+int(v[3:]) for v in values})
        with self.db:
            self.db.execute('DELETE FROM v30_slots')
            self.db.executemany('INSERT INTO v30_slots VALUES(?)',[(v,) for v in slots])
            self.db.execute('UPDATE v24_schedule SET minute=? WHERE id=1',(slots[0],))
        return True
    def set_time(self,value):
        return self.set_slots(value) if len(value.split())==1 else False
    def claim(self,now):
        if not self.state()[0]: return False
        day=now.date().isoformat(); minute=now.hour*60+now.minute
        # Only latest due slot; skip stale slots rather than bursting after restart.
        due=[v for v in self.slots() if 0<=minute-v<15]
        if not due: return False
        with self.db:
            self.db.execute('DELETE FROM v30_claims WHERE day<?',((now.date()).isoformat(),))
            if not self.db.execute('INSERT OR IGNORE INTO v30_claims VALUES(?,?)',(day,max(due))).rowcount: return False
            self.db.execute("UPDATE v24_schedule SET last_day=?,result='running' WHERE id=1",(day,))
        return True

class Membership:
    def __init__(self,db,access):
        self.db,self.access=db,access
        db.execute('CREATE TABLE IF NOT EXISTS v30_expiry(uid INTEGER PRIMARY KEY, expires INTEGER NOT NULL)'); db.commit()
    def set_days(self,actor,uid,days):
        if not self.access.can(actor,'members') or self.access.role(actor) not in ('owner','admin') or uid==self.access.owner or not 0<=days<=365: return False
        if self.access.status(uid)!='approved': return False
        if self.access.role(actor)!='owner' and self.db.execute('SELECT role FROM v20_users WHERE id=?',(uid,)).fetchone()[0]!='user': return False
        with self.db:
            if days: self.db.execute('INSERT OR REPLACE INTO v30_expiry VALUES(?,?)',(uid,int(time.time())+days*86400))
            else: self.db.execute('DELETE FROM v30_expiry WHERE uid=?',(uid,))
        self.access.audit(actor,'membership_days_'+str(days),uid); return True
    def expiry(self,uid):
        row=self.db.execute('SELECT expires FROM v30_expiry WHERE uid=?',(uid,)).fetchone()
        return row[0] if row else None
