"""Read-only check of the Check Point client on Windows for the first run.

Answers what Router could not verify without a Check Point PC: where trac.exe and
TrGUI.exe are, who signed them, the shape of `trac info`, and where the accepted
gateway fingerprints live in the registry. Nothing is changed and no VPN login
happens. The report keeps no site names, addresses, logins or fingerprints:
only their kinds, counts and short hashes.

Usage: python -I -B checkpoint_windows_diagnostic.py REPORT.json
"""
import datetime
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # The launcher uses python -I.
import checkpoint_windows as cw  # noqa: E402
from trust import Refused, profile_shape  # noqa: E402

NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


def tag(value):
    """A short stable id: equal values compare equal, the value itself is not kept."""
    return hashlib.sha256(value.casefold().encode()).hexdigest()[:12]


def run(argv, timeout=15):
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                           creationflags=NO_WINDOW)
        return p.returncode, p.stdout.decode('utf-8', 'replace') + '\n' + p.stderr.decode('utf-8', 'replace')
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, type(exc).__name__


def value_kind(value):
    value = value.strip()
    if not value:
        return 'empty'
    if re.fullmatch(r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}', value):
        return 'ipv4'
    if value in ('Idle', 'Connected', 'Connecting', 'Reconnecting', 'true', 'false'):
        return value
    if re.fullmatch(r'[0-9]+', value):
        return 'number'
    return 'text'


def layout(output):
    """Each line of `trac info` as its key and the kind of its value."""
    lines = []
    for line in output.replace('\r\n', '\n').split('\n')[:200]:
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip())
        if re.match(r'(?i)conn[ \t]', stripped):
            lines.append(dict(indent=indent, key='Conn', value='site', colon=stripped.endswith(':')))
        elif ':' in stripped:
            key, _, value = stripped.partition(':')
            key = key.strip() if re.fullmatch(r'[A-Za-z][A-Za-z ._-]{0,40}', key.strip()) else 'other'
            lines.append(dict(indent=indent, key=key, value=value_kind(value)))
        else:
            lines.append(dict(indent=indent, key='line', value='text'))
    return lines


def signer(path):
    if not path.is_file():
        return dict(present=False)
    status, subject = cw.signature(path)
    organization = re.search(r'O="?([^,"]+)', subject or '')
    return dict(present=True, status=status, organization=organization[1].strip() if organization else None,
                accepted=status == 'Valid' and bool(cw.SIGNER.search(subject or '')))


def installs():
    found = []
    for root in cw.program_files():
        for folder in cw.CLIENT_FOLDERS:
            path = root / folder
            if path.is_dir():
                found.append(dict(folder=str(path), trac=signer(path / 'trac.exe'), gui=signer(path / 'TrGUI.exe'),
                                  executables=sorted(p.name for p in path.glob('*.exe'))[:60]))
    return found


def accepted_keys():
    """Both registry views: the documented WOW6432Node path and the 64-bit one."""
    import winreg
    views = {}
    for name, view in (('32-bit (WOW6432Node)', winreg.KEY_WOW64_32KEY), ('64-bit', winreg.KEY_WOW64_64KEY)):
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, cw.ACCEPTED_KEY, 0, winreg.KEY_READ | view)
        except OSError as exc:
            views[name] = dict(present=False, error=type(exc).__name__)
            continue
        entries = []
        with root:
            index = 0
            while index < 64:
                try:
                    cn = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                entry = dict(cn_id=tag(cn), values=[])
                try:
                    with winreg.OpenKey(root, cn) as key:
                        j = 0
                        while j < 32:
                            try:
                                value_name, value, kind = winreg.EnumValue(key, j)
                            except OSError:
                                break
                            j += 1
                            item = dict(name=value_name if value_name.startswith('--') else 'other', type=kind)
                            if value_name == '--Fingerprint--':
                                try:
                                    item['fingerprints'] = len(cw.parse_fingerprints([value]))
                                except Refused as refused:
                                    item['parse_error'] = str(refused)
                                    item['shape'] = re.sub(r'[A-Za-z]+', 'W', str(value))[:200]
                            entry['values'].append(item)
                except OSError as exc:
                    entry['error'] = type(exc).__name__
                entries.append(entry)
        views[name] = dict(present=True, sites=entries)
    return views


def processes():
    code, output = run(['tasklist', '/FO', 'CSV', '/NH'])
    names = [row.split('","')[0].strip('"') for row in output.splitlines() if row.startswith('"')]
    return sorted({name for name in names if re.search(r'trgui|trac|checkpoint|cpda|epwd|endpoint', name, re.I)})


def service():
    code, output = run(['sc', 'query', 'TracSrvWrapper'])
    state = re.search(r'STATE\s*:\s*\d+\s+(\w+)', output)
    return dict(code=code, state=state[1] if state else None)


def port_7779():
    code, output = run(['netstat', '-ano', '-p', 'TCP'])
    owners = sorted({line.split()[-1] for line in output.splitlines()
                     if re.search(r':7779\s', line) and 'LISTEN' in line.upper()})
    return dict(listeners=len(owners))


def versions():
    import winreg
    found = []
    for path in (r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'):
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
        except OSError:
            continue
        with root:
            for index in range(2048):
                try:
                    name = winreg.EnumKey(root, index)
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, name) as key:
                        display = winreg.QueryValueEx(key, 'DisplayName')[0]
                        if 'check point' in display.lower() or 'endpoint security' in display.lower():
                            found.append(dict(name=display, version=winreg.QueryValueEx(key, 'DisplayVersion')[0]))
                except OSError:
                    pass
    return found


def official():
    report = {}
    try:
        trac = cw.trac()
        report['trac'] = 'accepted'
    except Refused as refused:
        report['trac'] = str(refused)
        return report
    code, output = run([str(trac), 'info'])
    report.update(exit_code=code, layout=layout(output), profiles=profile_shape(output))
    from trust import official_info
    try:
        _, _, state = official_info()
        report['router_reads'] = dict(result='ok', state=state)
    except Refused as refused:
        report['router_reads'] = dict(result=str(refused))
    except Exception as exc:  # The point of this report is to see what breaks.
        report['router_reads'] = dict(result=type(exc).__name__)
    return report


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    report = dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(), windows=platform.version(),
                  machine=platform.machine())
    for name, probe in (('versions', versions), ('installs', installs), ('service', service), ('processes', processes),
                        ('port_7779', port_7779), ('accepted_cn', accepted_keys), ('official', official)):
        try:
            report[name] = probe()
        except Exception as exc:  # One failing probe must not hide the others.
            report[name] = dict(error=type(exc).__name__)
    path = Path(sys.argv[1])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(dict(report=str(path), official=report.get('official', {}).get('router_reads') or report.get('official', {}).get('trac'))))


if __name__ == '__main__':
    main()
