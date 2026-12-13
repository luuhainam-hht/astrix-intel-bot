"""Shared benign keyword settings and aggregate manual R&D labels."""
import unicodedata

SAFE_WORDS = frozenset('tutorial|tut|trick|tricks|tip|tips|method|methods|guide|guides|howto|cách làm|hướng dẫn|fix|fixed|workaround|script|scripts|tool|tools|config|security|patch|mitigation|cve|python|javascript|linux|windows|backup|documentation|debugging|testing|hardening|defensive security'.split('|'))
DEFAULT_ADDITIONS = tuple('fix|fixed|workaround|tricks|tip|tips|method|methods|guide|guides|howto|cách làm|hướng dẫn|script|scripts|tool|tools|config'.split('|'))
RD_LABELS = tuple('bypass|bypassed|unlock|unpatch|unpatched|evade|evasion|payload|payloads|poc|exploit|vuln|vulnerability|leak|dump'.split('|'))

def normalize(word):
    return ' '.join(unicodedata.normalize('NFKC', word).casefold().split())

class Shared:
    def __init__(self, db, access, cfg, save):
        self.db, self.access, self.cfg, self.save = db, access, cfg, save
        db.executescript('''CREATE TABLE IF NOT EXISTS v23_config_audit(at TEXT DEFAULT CURRENT_TIMESTAMP, actor INTEGER, action TEXT, value TEXT);
        CREATE TABLE IF NOT EXISTS v23_rd_labels(day TEXT, label TEXT, n INTEGER NOT NULL, PRIMARY KEY(day,label));''')
        if not cfg.get('v23_keywords_seeded'):
            existing = cfg.get('keywords', [])
            cfg['keywords'] = list(dict.fromkeys(normalize(w) for w in existing if isinstance(w,str) and normalize(w) in SAFE_WORDS))
            cfg['keywords'] = list(dict.fromkeys(cfg['keywords'] + list(DEFAULT_ADDITIONS)))
            cfg['v23_keywords_seeded'] = True
            save()
    def permitted(self, uid):
        return self.access.role(uid) in ('owner','admin','manager')
    def record(self, uid, action, value):
        self.db.execute('INSERT INTO v23_config_audit(actor,action,value) VALUES(?,?,?)',(uid,action,value)); self.db.commit()
    def keyword(self, uid, word, remove=False):
        if not self.access.can(uid,"keywords"): return False, 'Không có quyền.'
        word=normalize(word)
        if word not in SAFE_WORDS: return False, 'Chỉ hỗ trợ từ khóa kỹ thuật an toàn trong /keywordcatalog. Nhãn R&D dùng /rdlabels.'
        old=list(self.cfg['keywords']); new=[w for w in old if normalize(w)!=word] if remove else list(dict.fromkeys(old+[word]))
        if old==new: return True, 'Không có thay đổi.'
        self.cfg['keywords']=new
        try: self.save()
        except Exception:
            self.cfg['keywords']=old; raise
        self.record(uid,'keyword_remove' if remove else 'keyword_add',word)
        return True, 'Đã cập nhật từ khóa chung.'
    def label(self, uid, label):
        label=normalize(label)
        if not self.permitted(uid) or label not in RD_LABELS: return False
        self.db.execute("INSERT INTO v23_rd_labels VALUES(date('now'),?,1) ON CONFLICT(day,label) DO UPDATE SET n=n+1",(label,))
        self.record(uid,'manual_rd_label',label)
        return True
    def label_stats(self):
        counts=dict(self.db.execute("SELECT label,sum(n) FROM v23_rd_labels WHERE day>=date('now','-6 days') GROUP BY label"))
        return '\n'.join(f'{x}: {counts.get(x,0)}' for x in RD_LABELS)
