"""Contract tests for Backend/oslayer. The same checks run on macOS and Windows."""
import os
import socket
import sys
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'Backend'))
import oslayer  # noqa: E402

# A stand-in for proxy_supervisor + ocproxy: echoes each datagram reversed and
# exits when the lifeline closes. Its stdio goes to DEVNULL, so it reports nothing.
ECHO_CHILD = textwrap.dedent('''
    import os, select, socket, sys
    sys.path.insert(0, sys.argv[2])
    import oslayer
    system = oslayer.current()
    life = system.adopt_lifeline(int(sys.argv[1]))
    packet = system.adopt_packet_end(int(os.environ['VPNFD']))
    link = socket.socket(fileno=packet.native)
    while True:
        ready, _, _ = select.select([life.fileno(), link.fileno()], [], [], 10)
        if not ready:
            sys.exit(4)
        if life.fileno() in ready and life.parent_gone():
            break
        if link.fileno() in ready:
            link.send(link.recv(65535)[::-1])
''')


class SystemContract(unittest.TestCase):
    def setUp(self):
        self.system = oslayer.current()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_data_dir_is_per_user_router_folder(self):
        self.assertEqual(self.system.data_dir.name, 'Corporate VPN Router')

    def test_instance_lock_is_exclusive(self):
        path = Path(self.tmp.name) / 'instance.lock'
        first = self.system.lock_instance(path)
        try:
            with self.assertRaises(OSError):
                self.system.lock_instance(path)
        finally:
            first.close()
        self.system.lock_instance(path).close()

    def test_worker_relays_packets_and_ends_with_lifeline(self):
        script = Path(self.tmp.name) / 'echo_child.py'
        script.write_text(ECHO_CHILD)
        channel = self.system.packet_channel()
        lifeline = self.system.lifeline()
        packet_end, life_end = channel.child_end(), lifeline.child_end()
        proc = self.system.spawn_worker(
            [sys.executable, '-I', '-B', str(script), str(life_end.token), str(ROOT / 'Backend')],
            {'VPNFD': str(packet_end.token)}, (packet_end, life_end), group=True)
        lifeline.release_child_end()
        channel.release_child_end()
        try:
            self.assertEqual(self.system.parent_pid(proc.pid), os.getpid())
            channel.local.send(b'\x45packet')
            reply = None
            for _ in range(100):
                reply = channel.receive()
                if reply:
                    break
                threading.Event().wait(0.05)
            self.assertEqual(reply, b'tekcap\x45')
            lifeline.close()
            self.assertEqual(proc.wait(timeout=10), 0)
        finally:
            lifeline.close()
            self.system.stop_worker(proc, timeout=3)
            channel.close()

    def test_listener_pids_finds_only_the_owner(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            me = str(os.getpid())
            self.assertEqual(self.system.listener_pids(port, loopback_only=True), [me])
            self.assertEqual(self.system.listener_pids(port, os.getpid(), loopback_only=True), [me])
            self.assertEqual(self.system.listener_pids(port, os.getpid() + 1_000_000, loopback_only=True), [])
        self.assertEqual(self.system.listener_pids(port, loopback_only=True), [])

    def test_control_endpoint_round_trip(self):
        previous = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, previous)
        server = self.system.control_server('control.sock')
        received = []

        def client():
            with self.system.control_client('control.sock', 5) as sock:
                sock.sendall(b'S')
                received.append(sock.recv(1))
        thread = threading.Thread(target=client)
        thread.start()
        try:
            connection = server.accept()
            self.assertIsNotNone(connection)
            with connection:
                connection.settimeout(5)
                self.assertEqual(connection.recv(1), b'S')
                connection.sendall(b'1')
            thread.join(5)
            self.assertEqual(received, [b'1'])
        finally:
            server.close()

    def test_missing_control_endpoint_reads_as_absent(self):
        previous = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, previous)
        with self.assertRaises((FileNotFoundError, ConnectionRefusedError)):
            self.system.control_client('absent.sock', 1)


@unittest.skipUnless(sys.platform == 'win32', 'Windows only')
class WindowsSpecific(unittest.TestCase):
    def test_control_rejects_a_wrong_key(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            previous = os.getcwd()
            os.chdir(tmp)
            try:
                server = oslayer.current().control_server('control.sock')
                port = json.loads(Path('control.sock').read_text())['port']
                with socket.create_connection(('127.0.0.1', port), 5) as intruder:
                    intruder.sendall(b'\0' * 32)
                    self.assertIsNone(server.accept())
                server.close()
                self.assertFalse(Path('control.sock').exists())
            finally:
                os.chdir(previous)

    def test_packet_channel_ignores_other_senders(self):
        channel = oslayer.current().packet_channel()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
                stranger.sendto(b'spoofed', channel.local.getsockname())
            threading.Event().wait(0.2)
            self.assertIsNone(channel.receive())
        finally:
            channel.close()


if __name__ == '__main__':
    unittest.main()
