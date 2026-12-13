"""Authenticated encrypted snapshots; restore offline into a new directory."""
import argparse
import io
import os
import tempfile
import zipfile
from pathlib import Path
from cryptography.fernet import Fernet
from release_storage import restore_snapshot

MAX_BYTES = 16 * 1024 * 1024
NAMES = {'intel.db','config.json'}

def encrypt_snapshot(source, key):
    source=Path(source)
    if sum((source/n).stat().st_size for n in NAMES)>MAX_BYTES:
        raise ValueError('Snapshot exceeds 16 MiB limit')
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
        for n in sorted(NAMES): z.write(source/n,n)
    return Fernet(key.encode() if isinstance(key,str) else key).encrypt(buf.getvalue())

def restore_encrypted(blob,key,destination):
    if len(blob)>MAX_BYTES*2: raise ValueError('Encrypted archive too large')
    data=Fernet(key.encode() if isinstance(key,str) else key).decrypt(blob)
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(io.BytesIO(data)) as z:
        infos=z.infolist()
        if len(infos)!=2 or {i.filename for i in infos}!=NAMES or sum(i.file_size for i in infos)>MAX_BYTES:
            raise ValueError('Invalid snapshot members or size')
        for i in infos:
            with z.open(i) as f: content=f.read(MAX_BYTES+1)
            if len(content)!=i.file_size: raise ValueError('Invalid member size')
            (Path(tmp)/i.filename).write_bytes(content)
        return restore_snapshot(tmp,destination)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('archive'); p.add_argument('destination'); a=p.parse_args()
    from getpass import getpass
    key=os.getenv('ASTRIX_BACKUP_KEY') or getpass('Backup key: ')
    if input('Stop bot first. Type RESTORE: ')=='RESTORE':
        path=Path(a.archive)
        if path.stat().st_size>MAX_BYTES*2: raise ValueError('Archive too large')
        print(restore_encrypted(path.read_bytes(),key,a.destination))
