"""Offline preflight with optional --live connectivity smoke test. Never prints secret values."""
import argparse
import json
import os
import urllib.error
import urllib.request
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


def _probe(url, headers=None, timeout=10, opener=urllib.request.urlopen):
    req=urllib.request.Request(url, headers=headers or {'User-Agent':'astrix-check/1'})
    with opener(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read(65536).decode('utf-8'))


def check_live(timeout=10, opener=urllib.request.urlopen):
    errors=[]
    token=os.getenv('BOT_TOKEN','')
    if token:
        try:
            status,data=_probe(f'https://api.telegram.org/bot{token}/getMe', timeout=timeout, opener=opener)
            if status!=200 or not data.get('ok'): errors.append('Telegram getMe failed')
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            errors.append(f'Telegram getMe error: {type(exc).__name__}')
    else:
        errors.append('BOT_TOKEN missing for live check')
    gemini=os.getenv('GEMINI_API_KEY','')
    if gemini:
        try:
            status,data=_probe('https://generativelanguage.googleapis.com/v1beta/models?pageSize=1', headers={'x-goog-api-key':gemini,'User-Agent':'astrix-check/1'}, timeout=timeout, opener=opener)
            if status!=200 or not isinstance(data.get('models'), list): errors.append('Gemini models check failed')
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            errors.append(f'Gemini error: {type(exc).__name__}')
    else:
        errors.append('GEMINI_API_KEY missing for live check')
    return errors


if __name__=='__main__':
    from dotenv import load_dotenv
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', action='store_true', help='Ping Telegram getMe and Gemini API')
    args=parser.parse_args()
    load_dotenv(Path(__file__).parent/'.env')
    errors=check(Path(os.getenv('ASTRIX_DATA_DIR',str(Path(__file__).parent/'data'))))
    if not errors and args.live:
        errors.extend(check_live())
    label='Live' if args.live else 'Offline'
    print('\n'.join(errors) if errors else f'{label} configuration checks passed')
    raise SystemExit(bool(errors))
