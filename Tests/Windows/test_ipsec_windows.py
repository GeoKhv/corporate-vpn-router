"""IPsec bridge glue on Windows: a real child process, the inherited packet socket,
the lifeline stop and the Job Object. Synthetic credentials and packets, no VPN.

With CVR_IPSEC_EXE set, the built cvr-ipsec.exe is also started once: it must take
the inherited handles, answer on its output and stop when its lifeline closes.
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'Backend'), str(ROOT / 'ThirdParty')]
import ipsec_session as ip  # noqa: E402
import oslayer  # noqa: E402
import session  # noqa: E402
from trust import Refused  # noqa: E402

BRIDGE = r'''
import json, os, socket, sys, time
from pathlib import Path
config = json.loads(sys.stdin.readline())
assert config['address'] == '192.0.2.1'
def emit(x): print(json.dumps(x), flush=True)
def rpc(op, fields):
    emit(dict(rpc=op, fields=fields))
    return json.loads(sys.stdin.readline())['value']
packets = socket.socket(fileno=int(os.environ['CVR_PACKET_SOCKET']))
lifeline = socket.socket(fileno=int(os.environ['CVR_LIFELINE']))
emit(dict(stage='ipsec_negotiating'))
emit(dict(stage='ipsec_gateway_verified'))
assert rpc('challenge', dict(prompt='OTP')) == 'fixture-otp'
assert rpc('challenge', dict(prompt='Password')) == 'fixture-password'
emit(dict(stage='authenticated'))
emit(dict(stage='ipsec_connected', address='192.0.2.8', dns=['192.0.2.53']))
packets.settimeout(5)
p = packets.recv(2048); assert len(p) == 28 and p[9] == 17
packets.send(p[:12] + p[16:20] + p[12:16] + p[20:22][::-1] + p[22:])
# Stay connected until Router closes the lifeline, then leave a mark and stop.
lifeline.settimeout(20)
try:
    lifeline.recv(1)
except OSError:
    pass
Path(sys.argv[1]).write_text('stopped by lifeline')
'''


@unittest.skipUnless(os.name == 'nt', 'the Windows start path: inherited handles and a Job Object')
class WindowsBridge(unittest.TestCase):
    def test_relay_and_lifeline_stop(self):
        with tempfile.TemporaryDirectory() as folder:
            script, mark = Path(folder) / 'bridge.py', Path(folder) / 'stopped.txt'
            script.write_text(BRIDGE, encoding='utf-8')
            adapter = session.PacketVNA()
            stages, state, received, workers = [], {}, [], []

            def status(stage, **fields):
                state.update(stage=stage, **fields)
                stages.append(stage)
                if stage == 'traffic' and received:
                    raise Refused('INPUT_CANCELLED')  # «Отключить»

            def up():
                adapter.is_up = True

                def traffic():
                    p = bytearray(28); p[0] = 0x45; p[9] = 17
                    p[12:16] = socket.inet_aton('192.0.2.8'); p[16:20] = socket.inet_aton('192.0.2.53')
                    p[22:24] = struct.pack('!H', 53)
                    peer = adapter.dev.channel._peer
                    peer.settimeout(5); peer.send(bytes(p)); received.append(peer.recv(2048))
                thread = threading.Thread(target=traffic); thread.start(); workers.append(thread)

            replies = iter(['fixture-otp', 'fixture-password'])
            snapshot = SimpleNamespace(find=lambda key: {'0': {'factors': {}}}, serialize=lambda: 'gateway-snapshot')
            started = time.monotonic()
            with patch.object(ip, 'BRIDGE_COMMAND', [sys.executable, '-I', str(script), str(mark)]), \
                    patch.object(adapter, 'up', up), patch.object(ip, 'socks_ready', return_value=True):
                with self.assertRaisesRegex(Refused, 'INPUT_CANCELLED'):
                    ip.run_ipsec('192.0.2.1', snapshot, 'fixture-user', 'fixture-realm', None, None, adapter,
                                 lambda *a: next(replies), status, state)
            for thread in workers:
                thread.join(5)
            self.assertEqual(len(received), 1)
            self.assertEqual(len(received[0]), 28)
            self.assertIn('connected', stages)
            # Graceful stop through the lifeline, not the Job Object's 4 s kill.
            self.assertTrue(mark.exists(), 'the bridge did not see its lifeline close')
            self.assertLess(time.monotonic() - started, 15)
            self.assertNotIn('fixture-password', json.dumps(stages))

    @unittest.skipUnless(os.environ.get('CVR_IPSEC_EXE'), 'cvr-ipsec.exe not built here')
    def test_built_bridge_takes_its_handles_and_stops(self):
        system = oslayer.current()
        channel, lifeline = system.packet_channel(), system.lifeline()
        end, life = channel.child_end(), lifeline.child_end()
        proc = system.spawn_worker([os.environ['CVR_IPSEC_EXE']],
                                   {'CVR_PACKET_SOCKET': str(end.native), 'CVR_LIFELINE': str(life.native)},
                                   [end, life], group=True, pipes=True)
        channel.release_child_end(); lifeline.release_child_end()
        try:
            time.sleep(2)
            if proc.poll() is not None:
                self.fail(f'cvr-ipsec.exe exited with {proc.returncode} before its configuration was sent: '
                          + proc.stdout.read().decode('utf-8', 'replace')[:500])
            lifeline.close()
            proc.wait(timeout=10)
            self.assertEqual(proc.returncode, 0, 'a closed lifeline must end the bridge cleanly')
        finally:
            proc.stdin.close()
            system.stop_worker(proc, 4)
            channel.close()


if __name__ == '__main__':
    unittest.main()
