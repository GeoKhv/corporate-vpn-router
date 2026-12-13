"""engine.log on a real network: DNS, TCP with the outgoing interface, TLS errors, the
macOS-release re-dial, sign-in shapes without values, and rotation to two files at most."""
import socket
import ssl
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'Backend'), str(ROOT / 'ThirdParty')]

import engine_log  # noqa: E402
import connection_resilience  # noqa: E402
import sign_in_log as auth  # noqa: E402

FOLDER = Path(tempfile.mkdtemp())
(FOLDER / 'engine.log').write_text('x' * (engine_log.MAX_BYTES + 1), encoding='utf-8')
engine_log.install(FOLDER, version='test')


def text():
    return (FOLDER / 'engine.log').read_text(encoding='utf-8')


class EngineLog(unittest.TestCase):
    def test_rotation_keeps_two_files(self):
        self.assertEqual(sorted(item.name for item in FOLDER.iterdir()), ['engine.log', 'engine.previous.log'])
        self.assertIn('engine_started version=test', text())

    def test_dns(self):
        engine_log.set_stage('gateway_dns_lookup')
        socket.getaddrinfo('example.com', 443)
        with self.assertRaises(OSError):
            socket.getaddrinfo('no-such-host.invalid', 443)
        self.assertIn('[gateway_dns_lookup] dns_ok host=example.com', text())
        self.assertIn('dns_error host=no-such-host.invalid', text())

    def test_tcp_with_interface_and_tls_error(self):
        engine_log.set_stage('verifying_gateway')
        raw = socket.create_connection(('example.com', 443), timeout=10)
        # A context with no trusted roots: the certificate check fails whatever the server is.
        untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with self.assertRaises(ssl.SSLCertVerificationError):
            untrusted.wrap_socket(raw, server_hostname='example.com')
        raw.close()
        log = text()
        line = next(item for item in log.splitlines() if ' tcp_ok ' in item)
        if sys.platform == 'win32':
            self.assertIn(' via=', line)
        failure = next(item for item in log.splitlines() if ' tls_error name=example.com ' in item)
        self.assertIn('error=SSLCertVerificationError verify="unable to get local issuer certificate"', failure)

    def test_redial_as_in_the_macos_release(self):
        engine_log.set_stage('gateway_recheck')
        with self.assertRaises(OSError):
            connection_resilience.connect(('192.0.2.1', 443), timeout=4)
        log = text()
        self.assertEqual(log.count('bounded_tcp_attempt'), 2, log)
        self.assertIn('tcp_error to=192.0.2.1:443', log)

    def test_sign_in_shapes_without_values(self):
        engine_log.set_stage('gateway_verified')
        auth.emit('auth_request', type='UserPass', login=auth.shape('U_A1BCD'), secret=auth.secret_shape('123456'))
        auth.emit('auth_request', type='MultiChallange', secret=auth.secret_shape('Pa ss w0rd'))
        log = text()
        self.assertIn('"length":7,"upper":5', log)
        for value in ('U_A1BCD', '123456', 'Pa ss w0rd'):
            self.assertNotIn(value, log)
        self.assertNotIn('"length":10', log)


if __name__ == '__main__':
    unittest.main()
