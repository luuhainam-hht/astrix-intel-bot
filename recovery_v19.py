"""Offline recovery: stop Astrix and watchdog before running."""
import argparse
import os
import sqlite3
from pathlib import Path
from contextlib import closing
from datetime import datetime

def recover(root, name):
    source = root / 'backups' / name
    if Path(name).name != name or source.is_symlink() or not source.is_file():
        raise ValueError('Invalid backup')
    target = root / ('recovered_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f') + '.db')
    with closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro', uri=True)) as src:
        if src.execute('PRAGMA integrity_check').fetchall() != [('ok',)]: raise ValueError('Corrupt backup')
        if not {'id','digest','category','score','summary','created'} <= {r[1] for r in src.execute('PRAGMA table_info(intel)')}: raise ValueError('Invalid schema')
        with closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
            if dst.execute('PRAGMA integrity_check').fetchall() != [('ok',)]: raise ValueError('Copy failed verification')
    return target

if __name__ == '__main__':
    parser=argparse.ArgumentParser();parser.add_argument('backup');args=parser.parse_args()
    print('Creates a separate verified database; never replaces intel.db.')
    if input('Type RECOVER to confirm: ') == 'RECOVER': print(recover(Path(os.getenv('ASTRIX_DATA_DIR', str(Path(__file__).resolve().parent / 'data'))).resolve(),args.backup))
