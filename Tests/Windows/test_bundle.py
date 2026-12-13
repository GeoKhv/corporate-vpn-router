"""Checks a packaged Windows app on a clean Windows machine (CI).

Usage: python test_bundle.py "path\\to\\Corporate VPN Router"
The engine must start from the bundled runtime, refuse without the Check Point
client instead of weakening the gateway check, and Router.exe must stay up.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main():
    sys.stdout.reconfigure(encoding='utf-8')
    app = Path(sys.argv[1])
    python = app / 'Runtime/python.exe'
    session = app / 'Engine/session.py'
    for path in (app / 'Router.exe', python, session, app / 'Engine/ocproxy.exe', app / 'Engine/cvr-ipsec.exe', app / 'Licenses/IPsec-AGPL-3.txt',
                 app / 'Licenses/IPsec-Windows-source/windows-bridge.patch', app / 'Engine/cpyvpn/client.py',
                 app / 'Engine/rules_windows.py', app / 'Engine/http_router.py', app / 'Engine/Selective/analyze.py'):
        assert path.is_file(), path

    # The same minimal environment PythonEngineLauncher gives the engine.
    data = Path(tempfile.mkdtemp())
    env = {key: os.environ[key] for key in ('SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'USERPROFILE', 'USERNAME', 'TEMP', 'TMP', 'APPDATA') if key in os.environ}
    env.update(LOCALAPPDATA=str(data), PATH=os.path.join(os.environ['SYSTEMROOT'], 'System32'))
    probe = subprocess.run([str(python), '-I', '-B', '-c',
                            'import ssl, asyncio, ctypes, winreg, sqlite3; print(ssl.OPENSSL_VERSION)'],
                           capture_output=True, text=True, env=env, timeout=60)
    assert probe.returncode == 0, probe.stderr
    print('runtime:', probe.stdout.strip())

    def engine():
        result = subprocess.run([str(python), '-I', '-B', '-u', str(session)], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, env=env, timeout=120)
        lines = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
        failed = [line for line in lines if line.get('stage') == 'failed']
        assert failed, (result.stdout, result.stderr)
        return failed[-1]['code']

    assert engine() == 'INVALID_DOMAINS'
    folder = data / 'Corporate VPN Router'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'work-sites.json').write_text(json.dumps(
        {'version': 1, 'sites': [{'domain': 'corp.example', 'scope': 'tree'}], 'beforeLogin': [], 'ports': [443]}))
    code = engine()
    assert code == 'OFFICIAL_CLIENT_MISSING', code
    print('engine refuses without Check Point:', code)

    report = data / 'checkpoint.json'
    result = subprocess.run([str(python), '-I', '-B', str(app / 'Engine/checkpoint_windows_diagnostic.py'), str(report)],
                            capture_output=True, text=True, env=env, timeout=180)
    assert result.returncode == 0, result.stderr
    found = json.loads(report.read_text(encoding='utf-8'))
    assert found['official'] == {'trac': 'OFFICIAL_CLIENT_MISSING'}, found['official']
    assert found['installs'] == [] and 'accepted_cn' in found, found
    print('Check Point report on a clean machine:', found['official'])

    def script(name, *args, stdin=None):
        # The same command line EngineScripts uses.
        result = subprocess.run([str(python), '-I', '-X', 'utf8', '-B', str(app / 'Engine' / name), *args], input=stdin,
                                capture_output=True, text=True, encoding='utf-8', env=env, timeout=120)
        return result.returncode, result.stdout.strip(), result.stderr

    code, out, err = script('checkpoint_sync.py')
    assert code == 0 and json.loads(out) == {'state': 'missing'}, (out, err)
    print('Check Point sync on a clean machine:', out)

    code, out, err = script('rules_windows.py', 'preview',
                            stdin=json.dumps({'text': 'https://jira.corp.example/x\nssh://git@git.corp.example\n', 'suffixes': []}))
    rows = json.loads(out)['rows']
    assert code == 0 and [(r['host'], r['port']) for r in rows] == [('jira.corp.example', 443), ('git.corp.example', 22)], (out, err)
    print('«Доступы» parser:', [(r['host'], r['port']) for r in rows])

    profile = {'version': 2, 'sites': [{'domain': 'corp.example', 'scope': 'tree', 'tcp': '*'},
               {'domain': 'git.corp.example', 'scope': 'exact', 'tcp': [22, 443], 'alias': 'git'}],
               'beforeLogin': [], 'ports': [443]}
    draft = data / 'draft.json'
    draft.write_text(json.dumps(profile))
    code, out, err = script('rules_windows.py', 'save', str(draft))
    assert code == 0, (out, err)
    assert json.loads((folder / 'work-sites.json').read_text())['sites'][1]['alias'] == 'git'
    print('«Доступы» save:', out)

    # The browser router: serves on 1091, answers the save barrier, refuses work names without a tunnel.
    router = subprocess.Popen([str(python), '-I', '-B', str(app / 'Engine/http_router.py')], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            try:
                with socket.create_connection(('127.0.0.1', 1091), timeout=1) as probe_socket:
                    probe_socket.sendall(b'CONNECT git:22 HTTP/1.1\r\nHost: git:22\r\n\r\n')
                    answer = probe_socket.recv(64)
                break
            except OSError:
                assert router.poll() is None, router.stderr.read()
                time.sleep(.2)
        else:
            raise AssertionError('http_router did not listen')
        assert answer.startswith(b'HTTP/1.1 502'), answer
        print('HTTP router refuses a short name without a tunnel:', answer.split(b'\r\n')[0])
        code, out, err = script('rules_windows.py', 'save', str(draft))
        assert code == 0, (out, err)
        print('save waits for the HTTP router:', out)
    finally:
        router.kill()
        router.wait()

    process = subprocess.Popen([str(app / 'Router.exe')])
    try:
        time.sleep(10)
        assert process.poll() is None, 'Router.exe exited with %s' % process.returncode
        print('Router.exe stays up')
    finally:
        process.kill()
        process.wait()


if __name__ == '__main__':
    main()
