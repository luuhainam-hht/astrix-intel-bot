"""Bounded document metadata census, no downloads, filenames, captions or message IDs retained."""
import asyncio
from datetime import datetime, timedelta, timezone
from collections import Counter

VN = timezone(timedelta(hours=7))
MAX_GROUPS = 50
MAX_DOCS = 200

class ScanSchedule:
    def __init__(self, db):
        self.db = db
        db.executescript('''CREATE TABLE IF NOT EXISTS v24_schedule (id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL, minute INTEGER NOT NULL, last_day TEXT NOT NULL, result TEXT NOT NULL);
        INSERT OR IGNORE INTO v24_schedule VALUES(1,0,1200,'','');
        CREATE TABLE IF NOT EXISTS v25_scan_history (id INTEGER PRIMARY KEY, created TEXT NOT NULL, mode TEXT NOT NULL, report TEXT NOT NULL, delivery TEXT NOT NULL);''')
        db.execute("UPDATE v24_schedule SET result='interrupted' WHERE result='running'")
        db.execute("UPDATE v25_scan_history SET delivery='failed' WHERE delivery='pending'")
        db.execute("UPDATE v25_scan_history SET delivery='ambiguous' WHERE delivery='sending'")
        db.commit()
    def state(self):
        return self.db.execute('SELECT enabled,minute,last_day,result FROM v24_schedule WHERE id=1').fetchone()
    def set_time(self, value):
        import re
        if not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', value): return False
        h,m=map(int,value.split(':'))
        self.db.execute('UPDATE v24_schedule SET minute=? WHERE id=1',(h*60+m,)); self.db.commit(); return True
    def enable(self, enabled):
        self.db.execute('UPDATE v24_schedule SET enabled=? WHERE id=1',(int(enabled),)); self.db.commit()
    def claim(self, now):
        day=now.date().isoformat()
        cur=self.db.execute("UPDATE v24_schedule SET last_day=?,result='running' WHERE id=1 AND enabled=1 AND minute<=? AND last_day<>?",(day,now.hour*60+now.minute,day)); self.db.commit(); return bool(cur.rowcount)
    def finish(self, result):
        self.db.execute('UPDATE v24_schedule SET result=? WHERE id=1',(result,)); self.db.commit()

    def record(self, mode, report, delivery='pending'):
        cur=self.db.execute('INSERT INTO v25_scan_history(created,mode,report,delivery) VALUES(?,?,?,?)', (datetime.now(VN).isoformat(timespec='seconds'),mode,report,delivery))
        self.db.execute('DELETE FROM v25_scan_history WHERE id NOT IN (SELECT id FROM v25_scan_history ORDER BY id DESC LIMIT 30)')
        self.db.commit()
        return cur.lastrowid
    def delivery(self, ident, status):
        self.db.execute('UPDATE v25_scan_history SET delivery=? WHERE id=?',(status,ident)); self.db.commit()
    def history(self):
        return self.db.execute('SELECT id,created,mode,delivery FROM v25_scan_history ORDER BY id DESC LIMIT 10').fetchall()
    def report(self, ident):
        return self.db.execute('SELECT report FROM v25_scan_history WHERE id=?',(ident,)).fetchone()

async def census(client, groups, document_filter, now=None):
    cutoff=(now or datetime.now(timezone.utc))-timedelta(hours=72)
    targets=sorted(set(groups)); counts=Counter(); completed=failed=limited=0
    async def one(gid):
        local=Counter(); n=0
        async for msg in client.iter_messages(gid, filter=document_filter, limit=MAX_DOCS+1):
            if msg.date < cutoff: break
            if n>=MAX_DOCS: return local, True
            n+=1
            if not msg.document: continue
            mime=(getattr(msg.document,'mime_type','') or '').lower()
            kind='PDF' if mime=='application/pdf' else 'Văn bản' if mime.startswith('text/') else 'Ảnh' if mime.startswith('image/') else 'Âm thanh/video' if mime.startswith(('audio/','video/')) else 'Tài liệu khác'
            local[kind]+=1
        return local,False
    async def run():
        nonlocal completed,failed,limited
        for gid in targets[:MAX_GROUPS]:
            try:
                c,cap=await asyncio.wait_for(one(gid),timeout=12)
                counts.update(c); completed+=1; limited+=int(cap)
            except Exception: failed+=1
            await asyncio.sleep(.25)
    timed_out=False
    try: await asyncio.wait_for(run(),timeout=120)
    except asyncio.TimeoutError: timed_out=True
    remaining=len(targets)-completed-failed
    return ('BÁO CÁO FILE 72 GIỜ (metadata, chưa xác minh)\n'
            f'Tổng tài liệu ghi nhận: {sum(counts.values())}\n'+('\n'.join(f'{k}: {v}' for k,v in sorted(counts.items())) or 'Chưa ghi nhận tài liệu')+
            f'\nNhóm hoàn tất: {completed}/{len(targets)} | Lỗi: {failed} | Chạm giới hạn: {limited} | Chưa quét: {remaining}'+
            ('\nHết thời gian quét.' if timed_out else '')+'\nKhông tải file, không lưu tên/link/nội dung. Số liệu có thể thiếu do giới hạn hoặc quyền truy cập.')
