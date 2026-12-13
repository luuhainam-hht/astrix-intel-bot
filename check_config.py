"""Offline preflight. Never prints secret values or connects to external services."""
import json
import os
from pathlib import Path


def check(root):
    errors=[]
    for key in ('BOT_TOKEN','OWNER_ID','TG_API_ID','TG_API_HASH','TG_STRING_SESSION','GEMINI_API_KEY'):
        if not os.getenv(key): errors.append(key+' missing')
    for key in ('OWNER_ID','TG_API_ID'):
        if os.getenv(key) and not (os.environ[key].isascii() and os.environ[key].isdigit() and 0<int(os.environ[key])<2**63): errors.append(key+' invalid')
    try:
        path=root/'config.json'
        if not path.exists(): path=Path(__file__).parent/'config.example.json'
        data=json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data,dict): errors.append('config must be an object')
    except (OSError,ValueError): errors.append('config unreadable or invalid JSON')
    return errors

if __name__=='__main__':
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent/'.env')
    errors=check(Path(os.getenv('ASTRIX_DATA_DIR',str(Path(__file__).parent/'data'))))
    print('\n'.join(errors) if errors else 'Offline configuration checks passed')
    raise SystemExit(bool(errors))
