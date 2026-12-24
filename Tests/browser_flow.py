"""Synthetic CCC and loopback callback tests. No browser profile data."""
import http.client
import threading
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
import browser_auth as flow
import chrome_peer
from trust import Refused


def refused(action, code):
    try: action()
    except Refused as error: assert str(error) == code
    else: raise AssertionError(code)


@patch.object(Path, 'resolve', lambda path: path)
@patch.object(Path, 'is_symlink', lambda path: False)
def check_browser_peers():
    ardia = Path('/Applications/Ardia.app')
    chrome = Path('/Applications/Google Chrome.app')
    main = ardia / 'Contents/MacOS/Ardia'
    helpers = ardia / 'Contents/Frameworks/Chromium Framework.framework/Versions/159.0/Helpers'

    def helper(name):
        return helpers / (name + '.app') / 'Contents/MacOS' / name

    def check(browser, path, *, valid=True, final_pid=42):
        def owner(pid):
            return SimpleNamespace(stdout=f'p{pid}\nn127.0.0.1:50001->127.0.0.1:7779\n'.encode())

        def pidpath(pid, buf, size):
            assert pid == 42
            buf.value = str(path).encode()
            return len(buf.value)

        with patch.object(chrome_peer.ctypes, 'CDLL') as lib, patch.object(chrome_peer.subprocess, 'run') as run:
            lib.return_value.proc_pidpath.side_effect = pidpath
            run.side_effect = [owner(42), SimpleNamespace(returncode=0 if valid else 1), owner(final_pid)]
            accepted = chrome_peer.signed_chrome_peer(50001, browser)
            if accepted:
                args = run.call_args_list[1].args[0]
                assert args[:3] == ['/usr/bin/codesign', '--verify', '--strict']
                assert args[-1] == str(path.resolve())
                return args[3]
            return None

    policy = '-R=anchor apple generic and certificate leaf[subject.OU] = "U5L5T3NGVV" and identifier '
    assert check(ardia, main) == policy + '"com.ardia.browser"'
    for name in ('Chromium Helper', 'Chromium Helper (Aperitif)'):
        assert check(ardia, helper(name)) == policy + '"com.ardia.browser.helper"'
    chrome_policy = ('-R=anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV" and '
                     '(identifier "com.google.Chrome" or identifier "com.google.Chrome.helper")')
    assert check(chrome, chrome / 'Contents/MacOS/Google Chrome') == chrome_policy
    other_chrome = Path('/Users/test/Applications/Google Chrome.app')
    chrome_helper = other_chrome / ('Contents/Frameworks/Google Chrome Framework.framework/Versions/'
                                    '158.0/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper')
    assert check(other_chrome, chrome_helper) == chrome_policy
    assert not check(chrome, chrome_helper)
    assert not check(None, main)
    assert not check(chrome, main)
    assert not check(ardia, chrome / 'Contents/MacOS/Google Chrome')
    assert not check(Path('/tmp/Ardia.app'), Path('/tmp/Ardia.app/Contents/MacOS/Ardia'))
    assert not check(ardia, helper('Chromium Helper (GPU)'))
    assert not check(ardia, helper('Chromium Helper (Renderer)'))
    assert not check(ardia, helper('Chromium Helper (GPU)').with_name('Chromium Helper'))
    assert not check(ardia, ardia / 'Nested' / main.relative_to(ardia))
    assert not check(ardia, main, valid=False)
    assert not check(ardia, main, final_pid=43)
    with patch.object(Path, 'is_symlink', return_value=True):
        assert not check(ardia, main)

    # A new browser needs only its own entry. Its rules cannot authorize Ardia.
    example = Path('/Applications/Example.app')
    executable = example / 'Contents/MacOS/Example'
    assert not check(example, executable)
    entry = chrome_peer.BrowserPolicy('EXAMPLE123', {'Contents/MacOS/Example': 'org.example.browser'})
    with patch.dict(chrome_peer.BROWSER_POLICIES, {example: entry}):
        assert check(example, executable) == ('-R=anchor apple generic and certificate leaf[subject.OU] = '
                                              '"EXAMPLE123" and identifier "org.example.browser"')
        assert not check(example, example / 'Contents/MacOS/Ardia')
        assert not check(ardia, ardia / 'Contents/MacOS/Example')


def check_listener(proof):
    server = flow.Callback(('127.0.0.1', 0), flow.ReturnHandler)
    server.proof, server.origin = None, 'https://gateway.invalid'
    server.report = lambda stage: None
    server.browser = None
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        port = server.server_port
        for method, path, host, origin, status in [
            ('GET','/sample','foreign.invalid','https://gateway.invalid',403),
            ('GET','/sample','127.0.0.1:7779','https://foreign.invalid',403),
            ('GET','/a/b','127.0.0.1:7779',server.origin,400),
            ('OPTIONS','/sample','127.0.0.1:7779',server.origin,204),
            ('GET','/'+proof,'127.0.0.1:7779',server.origin,204)]:
            conn = http.client.HTTPConnection('127.0.0.1',port)
            conn.request(method,path,headers={'Host':host,'Origin':origin})
            assert conn.getresponse().status == status
            conn.close()
            assert server.proof == (proof if method == 'GET' and status == 204 else None)
        for signed in [False, True]:
            server.proof = None
            with patch.object(flow, 'signed_chrome_peer', return_value=signed):
                conn = http.client.HTTPConnection('127.0.0.1', port)
                conn.request('GET', '/fixture', headers={'Host':'localhost:7779'})
                assert conn.getresponse().status == (204 if signed else 403)
                conn.close()
                assert server.proof == ('fixture' if signed else None)
    finally:
        server.shutdown(); worker.join(); server.server_close()


if __name__ == '__main__':
    url = 'https://gateway.invalid/saml-vpn/spPortal/ServiceProvider?session=fixture'
    assert flow.browser_origin(url, 'gateway.invalid', '127.0.0.1') == 'https://gateway.invalid'
    for bad in [url.replace('https:', 'http:'),url.replace('gateway.invalid','foreign.invalid'),
                url.replace('gateway.invalid','user@gateway.invalid'),url.replace('spPortal', '..') + '#foreign']:
        refused(lambda:flow.browser_origin(bad,'gateway.invalid','127.0.0.1'), 'UNEXPECTED_BROWSER_CHALLENGE')
    check_browser_peers()
    check_listener('fixture-proof')

    # Exercise the actual handshake, including its pending transaction ID.
    from cpyvpn import auth
    from cpyvpn.cfg import CPRR
    from unittest.mock import MagicMock
    gateway = MagicMock()
    listener = MagicMock()
    listener.__enter__.return_value = listener
    listener.wait.return_value = 'fixture-proof'
    session = SimpleNamespace()
    requests = []
    success = True
    def ccc(_, data):
        req = CPRR(data).find('RequestData')
        if 'auth_session_id' in req:
            assert req['auth_session_id'] == 'pending' and auth.dec(req['user_input']) == 'fixture-proof'
            assert CPRR(data).find('RequestHeader')['session_id'] == 'pending'
            reply = {'username':'test-user','authn_status':'done','is_authenticated':'true' if success else 'false',
                     'active_key':auth.enc('fixture-key'), 'session_id':'authenticated'}
        else:
            assert req['selectedLoginOption'] == 'browser' and not req['username'] and not req['password']
            reply = {'authn_status':'continue','session_id':'pending','prompt':auth.enc(url)}
        requests.append(req)
        gateway.find.return_value = reply
        return gateway
    with patch.object(flow,'Callback',return_value=listener),patch.object(flow.utils,'do_ccc_request',ccc):
        run = lambda:flow.authenticate(session,{'id':'browser'},'gateway.invalid','127.0.0.1',None,
                                        lambda opened:None, lambda stage:None)
        assert run() == 'test-user'; assert session.cookie == 'fixture-key' and session.auth_obj.sid == 'authenticated'
        success = False
        refused(run,'BROWSER_PROOF_REJECTED')
    assert len(requests) == 4
    print('PASS browser policies, callback host/origin and format, OPTIONS never consumes proof, exact pending session, gateway rejection.')
