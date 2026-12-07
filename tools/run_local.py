"""Run the DoH server on loopback for local HTTP testing, never for iPhone profiles."""
import os
from pathlib import Path
import uvicorn

root=Path(__file__).resolve().parents[1]
try:
    for raw in (root/'.env').read_text(encoding='utf-8').splitlines():
        if '=' in raw and not raw.lstrip().startswith('#'):
            key,value=raw.split('=',1)
            os.environ.setdefault(key,value)
except FileNotFoundError:
    raise SystemExit('Run python tools/setup.py --domain dns.yourdomain.com first')
os.environ['DATA_DIR']=str(root/'data')
uvicorn.run('cleardns.app:app',host='127.0.0.1',port=8053,access_log=False)
