# SPDX-License-Identifier: GPL-3.0-or-later
"""«Доступы» on Windows: parse addresses and save the work profile.

  preview        stdin {"text", "suffixes"}: the rows of Selective/analyze.preview
  save FILE      validate FILE, check the gateway name, keep the previous profile,
                 replace work-sites.json and make the SOCKS gate and the HTTP router
                 reload it before answering

The macOS counterpart is routing.py save; Chrome profiles have no Windows equivalent.
Prints one line; exit code 1 means the text is a refusal for the user.
"""
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT / 'Selective')]
import oslayer
from sites import validate
from policy_control import synchronize, HTTP_CONTROL, SOCKS_CONTROL

SYSTEM = oslayer.current()
DATA = SYSTEM.data_dir
WORK = 'work-sites.json'
PREVIOUS = 'previous-work-sites.json'


class Conflict(Exception):
    pass


def put(name, data):
    with tempfile.NamedTemporaryFile(dir=DATA, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, DATA / name)


def verify_gateway(cfg):
    try:
        site = json.loads((DATA / 'ssl-site.json').read_bytes()).get('site')
    except (OSError, ValueError):
        site = None
    if not site:
        import subprocess
        from trust import official_info, Refused
        try:
            site = official_info()[0]
        except (Refused, OSError, ValueError, subprocess.SubprocessError):
            # Without a binding or an answer from Check Point the gateway is unknown.
            # The engine checks the gateway before every connection, and the first
            # connection saves its name for the next save.
            return
    if any(site == r['domain'] or (r['scope'] == 'tree' and site.endswith('.' + r['domain']))
           for r in cfg['sites']) and site not in cfg['beforeLogin']:
        raise Conflict('Добавьте точное имя шлюза в список доступа до входа.')


def save_lock():
    import time
    for _ in range(50):
        try:
            return SYSTEM.lock_instance(DATA / 'policy-save.lock')
        except OSError:
            time.sleep(.1)
    raise Conflict('Правила сейчас сохраняются из другого окна. Повторите позже.')


def save(path):
    try:
        cfg = validate(json.loads(Path(path).read_bytes()))
    except (ValueError, KeyError, TypeError) as error:
        raise Conflict('Не сохранено: ' + (str(error) if any('а' <= c <= 'я' for c in str(error).lower()) else 'проверьте формат правил.')) from None
    verify_gateway(cfg)
    DATA.mkdir(parents=True, exist_ok=True)
    os.chdir(DATA)
    lock = save_lock()
    try:
        data = json.dumps(cfg, ensure_ascii=False, indent=2).encode()
        current = DATA / WORK
        if current.exists() and current.read_bytes() != data:
            put(PREVIOUS, current.read_bytes())
        put(WORK, data)
        synchronize(SOCKS_CONTROL)
        synchronize(HTTP_CONTROL)
    finally:
        lock.close()
    return 'Список сохранён. Новые правила применены.'


def preview():
    import analyze
    request = json.loads(sys.stdin.read(64 * 1024))
    if not isinstance(request, dict) or not isinstance(request.get('text'), str) or len(request['text'].encode()) > 32768:
        raise ValueError('Вставьте до 64 адресов (32 КБ).')
    DATA.mkdir(parents=True, exist_ok=True)
    os.chdir(DATA)
    try:
        cfg = validate(json.loads((DATA / WORK).read_bytes()))
    except FileNotFoundError:
        # An empty rule set never authorizes a corporate DNS lookup.
        cfg = dict(sites=[], beforeLogin=[], ports=[443])
    return asyncio.run(asyncio.wait_for(analyze.preview(request, cfg), 45),
                       loop_factory=SYSTEM.event_loop_factory())


def main():
    # The window talks UTF-8 whatever the console code page is.
    sys.stdin.reconfigure(encoding='utf-8')
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
    DATA.mkdir(parents=True, exist_ok=True)
    command = sys.argv[1:2]
    if command == ['preview']:
        try:
            result = preview()
        except ValueError as error:
            result = dict(message=str(error))
        except (OSError, asyncio.TimeoutError):
            result = dict(message='Разбор не завершён. Повторите попытку.')
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if command == ['save'] and len(sys.argv) == 3:
        print(save(sys.argv[2]))
        return 0
    raise SystemExit(2)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Conflict as error:
        print(str(error))
        sys.exit(1)
    except OSError:
        print('Не сохранено: не удалось записать правила или применить их.')
        sys.exit(1)
