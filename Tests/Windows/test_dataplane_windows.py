"""The engine's SSL tunnel on Windows, as in a real sign-in after the gateway accepts it:
session.dataplane with the cpyvpn tunnel protocol, the packet socket in the selector
event loop, proxy_supervisor and ocproxy.exe, engine.log installed, ConnectionResilience
on. Only the gateway is a stand-in: a local server speaking the same framing, plain TCP
instead of TLS (TLS to the real gateway is already in engine.log as tls_ok).

Needs OCPROXY (path to ocproxy.exe). Example names and documentation addresses only.
"""
import asyncio
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

DATA_ROOT = tempfile.mkdtemp(prefix='cvr-dataplane-')
os.environ['LOCALAPPDATA'] = DATA_ROOT
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'Backend'), str(ROOT / 'ThirdParty')]

HELLO_REPLY = {'hello_reply': {
    'version': 1, 'protocol_version': 1,
    'OM': {'ipaddr': '10.255.0.8', 'dns_servers': ['10.255.0.53'], 'dns_suffix': 'corp.example'},
    'range': [{'from': '10.0.0.0', 'to': '10.255.255.255'}],
    'timeouts': {'authentication': 43200, 'keepalive': 20},
    'optional': {'subnet': '255.255.255.255'}}}


class Gateway(threading.Thread):
    """Answers client_hello with an Office Mode address and DNS, then keepalives."""

    def __init__(self, cfg, utils):
        super().__init__(daemon=True)
        self.cfg, self.utils = cfg, utils
        self.server = socket.create_server(('127.0.0.1', 0))
        self.port = self.server.getsockname()[1]
        self.commands, self.packets = [], 0
        self.done = threading.Event()

    def frame(self, kind, body):
        return struct.pack('!II', len(body), kind) + body

    def run(self):
        conn, _ = self.server.accept()
        conn.settimeout(0.5)
        buffer = b''
        last_keepalive = 0
        keepalive = self.utils.as_bytes(self.cfg.CPRR({'keepalive': {'id': 0}}).serialize())
        replied = False
        try:
            while not self.done.is_set():
                # As a real gateway: keepalives only after the hello reply.
                if replied and time.monotonic() - last_keepalive > 1:
                    conn.sendall(self.frame(1, keepalive))
                    last_keepalive = time.monotonic()
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    return
                buffer += chunk
                while len(buffer) >= 8:
                    length, kind = struct.unpack('!II', buffer[:8])
                    if len(buffer) < 8 + length:
                        break
                    body, buffer = buffer[8:8 + length], buffer[8 + length:]
                    if kind == 2:
                        self.packets += 1
                        continue
                    root = self.cfg.CPRR(self.utils.as_text(body)).root()
                    self.commands.append(root)
                    if root == 'client_hello':
                        reply = self.utils.as_bytes(self.cfg.CPRR(HELLO_REPLY).serialize())
                        conn.sendall(self.frame(1, reply))
                        replied = True
        except OSError:
            return
        finally:
            conn.close()
            self.server.close()


@unittest.skipUnless(os.name == 'nt' and os.environ.get('OCPROXY'), 'Windows with OCPROXY set')
class WindowsTunnel(unittest.TestCase):
    def setUp(self):
        engine = ROOT / 'Backend' / 'ocproxy.exe'
        if not engine.exists():
            shutil.copy2(os.environ['OCPROXY'], engine)
            self.addCleanup(engine.unlink)
        folder = Path(DATA_ROOT) / 'Corporate VPN Router'
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'work-sites.json').write_text(json.dumps(
            {'version': 2, 'sites': [{'domain': 'corp.example', 'scope': 'tree', 'tcp': '*'}],
             'beforeLogin': [], 'ports': [443]}), encoding='utf-8')

    def test_tunnel_reaches_connected_and_stays_up(self):
        import engine_log
        engine_log.install(Path(DATA_ROOT) / 'Corporate VPN Router', version='test')
        import session
        from cpyvpn import cfg, utils, client
        gateway = Gateway(cfg, utils)
        gateway.start()
        stages, stops = [], []

        def status(stage, **values):
            session.STATE.update(stage=stage, **values)
            stages.append(stage)
            print('stage', stage, {key: value for key, value in values.items() if key != 'counters'}, flush=True)
            if stage == 'connected':
                # Stay connected a while, as a person does, then press «Отключить».
                asyncio.get_running_loop().call_later(6, stops[0])

        async def run():
            loop = asyncio.get_running_loop()
            real_dial = loop.sock_connect

            async def dial(raw, address):
                # Only the gateway's address goes to the fixture; the SOCKS check reaches ocproxy.
                return await real_dial(raw, ('127.0.0.1', gateway.port) if address == ('127.0.0.1', 443) else address)
            with patch.object(session, 'RESILIENT', True), patch.object(session, 'status', status), \
                    patch.object(session, 'require_strict', lambda context: None), \
                    patch.object(session, 'tls_name', lambda context, address: None), \
                    patch.object(session.SYSTEM, 'on_stop', lambda _loop, callback: stops.append(callback)), \
                    patch.object(loop, 'sock_connect', dial):
                await session.dataplane(SimpleNamespace(cookie='FIXTURE'), '127.0.0.1', None, client,
                                        [{'from': '10.0.0.0', 'to': '10.255.255.255'}])

        session.STATE.clear()
        started = time.monotonic()
        try:
            session.run_loop(run())
        finally:
            gateway.done.set()
            log = Path(DATA_ROOT) / 'Corporate VPN Router' / 'engine.log'
            if log.exists():
                print(log.read_text(encoding='utf-8'))
            print('stages:', stages, 'gateway commands:', gateway.commands)
        self.assertIn('connected', stages)
        self.assertEqual(session.STATE.get('close_reason'), 'local_signal')
        self.assertIn('client_hello', gateway.commands)
        self.assertGreater(time.monotonic() - started, 6)


if __name__ == '__main__':
    unittest.main()
