"""Offline snapshot of database and shared configuration. Keep private; stop bot first."""
import argparse
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone


def snapshot(root):
    root=Path(root).resolve()
    src=root/'intel.db'
    config=root/'config.json'
    if not src.is_file() or not config.is_file(): raise ValueError('Missing database or configuration')
    data=config.read_bytes()
    if not isinstance(json.loads(data),dict): raise ValueError('Invalid configuration')
    folder=root/'backups'; folder.mkdir(mode=0o700,exist_ok=True)
    final=folder/('snapshot_'+datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f'))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        staging=Path(tmp)/'snapshot'; staging.mkdir(mode=0o700)
        with closing(sqlite3.connect(src.as_uri()+'?mode=ro',uri=True)) as source, closing(sqlite3.connect(staging/'intel.db')) as dest:
            source.backup(dest)
            if dest.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]: raise ValueError('Database check failed')
            if not {'intel','v20_users'} <= {r[0] for r in dest.execute("SELECT name FROM sqlite_master WHERE type='table'")}: raise ValueError('Unexpected schema')
        (staging/'config.json').write_bytes(data)
        for p in staging.iterdir(): p.chmod(0o600)
        staging.rename(final)
    return final

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--data-dir',default=os.getenv('ASTRIX_DATA_DIR',str(Path(__file__).parent/'data'))); a=p.parse_args()
    if input('Stop bot first. Type SNAPSHOT to confirm: ')=='SNAPSHOT': print(snapshot(a.data_dir))
