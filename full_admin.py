"""Additional restrictions on delegated actions, never grants extra rights."""
import re

DELEGATED = frozenset('pending users groupusers userstats approve reject ban unban approvegroup revokegroup keywords keyword delkeyword keywordcatalog rdlabels rdlabel sharedstats sharedaudit scanstatus scanhour scanmenu scantimes scanhistory filterquality grantdays bulkdays tickets closeticket auditpage setplan storagecheck periodstats cloudcheck'.split())

class CommandRestrictions:
    def __init__(self, db, access):
        self.db, self.access = db, access
        db.execute('CREATE TABLE IF NOT EXISTS stable_command_denials(uid INTEGER, command TEXT, PRIMARY KEY(uid,command))')
        db.commit()

    def allows(self, uid, command):
        if uid == self.access.owner: return True
        return not self.db.execute('SELECT 1 FROM stable_command_denials WHERE uid=? AND command=?',(uid,command)).fetchone()

    def set(self, actor, uid, command, enabled):
        if actor != self.access.owner or self.access.role(uid) not in ('admin','manager') or command not in DELEGATED: return False
        with self.db:
            if enabled: self.db.execute('DELETE FROM stable_command_denials WHERE uid=? AND command=?',(uid,command))
            else: self.db.execute('INSERT OR IGNORE INTO stable_command_denials VALUES(?,?)',(uid,command))
        self.access.audit(actor,'command_'+command+('_on' if enabled else '_off'),uid)
        return True

    def denied(self, uid):
        return [r[0] for r in self.db.execute('SELECT command FROM stable_command_denials WHERE uid=? ORDER BY command',(uid,))]

    def callback_allowed(self, uid, data):
        if data.startswith('v50approve:'): return self.allows(uid,'approve')
        if data.startswith('v50reject:'): return self.allows(uid,'reject')
        if data.startswith('v30slot:'): return self.allows(uid,'scantimes') and self.allows(uid,'scanhour')
        return True
