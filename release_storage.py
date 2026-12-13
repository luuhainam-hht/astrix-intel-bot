"""Verified, private, offline restoration into a NEW directory; never overwrite live data."""
import argparse
import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path


def restore_snapshot(source, destination):
    source, destination = Path(source).resolve(), Path(destination).resolve()
    if destination.exists():
        raise ValueError('Destination already exists; choose a new directory')
    config = (source / 'config.json').read_bytes()
    if not isinstance(json.loads(config), dict):
        raise ValueError('Invalid configuration')
    if not (source / 'intel.db').is_file():
        raise ValueError('Missing database')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        staging = Path(tmp) / 'restored'
        staging.mkdir(mode=0o700)
        with closing(sqlite3.connect((source / 'intel.db').as_uri()+'?mode=ro', uri=True)) as src, closing(sqlite3.connect(staging/'intel.db')) as dst:
            src.backup(dst)
            if dst.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise ValueError('Database integrity check failed')
            tables = {r[0] for r in dst.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {'intel','v20_users'} <= tables:
                raise ValueError('Unexpected database schema')
        (staging/'config.json').write_bytes(config)
        for p in staging.iterdir(): p.chmod(0o600)
        if destination.exists(): raise ValueError('Destination already exists')
        staging.rename(destination)
    return destination


def prune_snapshots(root, keep):
    import re
    folder = Path(root)/'backups'
    paths = sorted((p for p in folder.glob('snapshot_*') if p.is_dir() and not p.is_symlink() and re.fullmatch(r'snapshot_\d{8}_\d{6}_\d{6}', p.name)), reverse=True)
    for old in paths[max(1,min(365,int(keep))):]:
        shutil.rmtree(old)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source'); parser.add_argument('destination')
    args=parser.parse_args()
    if input('Stop bot. Type RESTORE to create a separate data directory: ')=='RESTORE':
        print(restore_snapshot(args.source,args.destination))
