"""End-to-end check of a built ocproxy over the oslayer packet channel.

The test plays the gateway side: it answers ocproxy's DNS query with a crafted
packet and expects the TCP SYN to the resolved address. ocproxy does not exit by
itself when the channel closes; proxy_supervisor stops it with the lifeline.
The same test runs on macOS and Windows.

    OCPROXY=/path/to/ocproxy[.exe] python -B Tests/OSLayer/test_ocproxy_packets.py -v
"""
import os
import select
import socket
import struct
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'Backend'))
import oslayer  # noqa: E402

TUNNEL_IP = '10.0.0.2'
DNS_IP = '10.0.0.53'
RESOLVED_IP = '10.1.2.3'
ALLOWED = 'intranet.corp.example'


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def ipv4(source, destination, protocol, payload):
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 0x1234, 0, 64, protocol, 0,
                         socket.inet_aton(source), socket.inet_aton(destination))
    return header[:10] + struct.pack('!H', checksum(header)) + header[12:] + payload


def parse_ipv4(packet):
    if len(packet) < 20 or packet[0] >> 4 != 4:
        raise AssertionError('not an IPv4 packet')
    length = (packet[0] & 0x0f) * 4
    return packet[9], socket.inet_ntoa(packet[12:16]), socket.inet_ntoa(packet[16:20]), packet[length:]


def dns_answer(query, address):
    """A response with one A record for the single question of the query."""
    ident = query[:2]
    end = 12
    while query[end]:
        end += query[end] + 1
    question = query[12:end + 5]
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton(address)
    return ident + struct.pack('!HHHHH', 0x8180, 1, 1, 0, 0) + question + answer


class OcproxyPackets(unittest.TestCase):
    def setUp(self):
        path = os.environ.get('OCPROXY')
        if not path:
            self.skipTest('OCPROXY is not set')
        self.system = oslayer.current()
        self.channel = self.system.packet_channel()
        self.addCleanup(self.channel.close)
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            self.port = probe.getsockname()[1]
        packet_end = self.channel.child_end()
        env = {
            'VPNFD': str(packet_end.token),
            'INTERNAL_IP4_ADDRESS': TUNNEL_IP,
            'INTERNAL_IP4_MTU': '1400',
            'INTERNAL_IP4_DNS': DNS_IP,
            'CVR_DOMAINS': '|corp.example|',
            'CVR_PORTS': '|443|',
        }
        self.proc = self.system.spawn_worker([path, '-D', '127.0.0.1:%d' % self.port], env, (packet_end,), group=False)
        self.channel.release_child_end()
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 10
        while self.system.listener_pids(self.port, self.proc.pid, loopback_only=True, timeout=3) != [str(self.proc.pid)]:
            self.assertIsNone(self.proc.poll(), 'ocproxy exited during start')
            self.assertLess(time.monotonic(), deadline, 'ocproxy did not listen')
            time.sleep(.1)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=5)

    def socks(self, host, port):
        client = socket.create_connection(('127.0.0.1', self.port), timeout=5)
        client.sendall(b'\x05\x01\x00')
        self.assertEqual(client.recv(2), b'\x05\x00')
        name = host.encode()
        client.sendall(b'\x05\x01\x00\x03' + bytes([len(name)]) + name + struct.pack('!H', port))
        return client

    def next_packet(self, timeout=5):
        """The next IP packet from ocproxy, skipping its 1 s liveness datagrams."""
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            self.assertGreater(left, 0, 'no packet from ocproxy')
            select.select([self.channel.local], [], [], left)
            data = self.channel.receive()
            if data:
                return data

    def test_policy_refuses_before_any_packet(self):
        with self.socks('other.example', 443) as client:
            self.assertEqual(client.recv(10)[:2], b'\x05\x02')

    def test_dns_reply_and_syn_cross_the_channel(self):
        with self.socks(ALLOWED, 443):
            protocol, source, destination, udp = parse_ipv4(self.next_packet())
            self.assertEqual((protocol, source, destination), (17, TUNNEL_IP, DNS_IP))
            source_port, destination_port = struct.unpack('!HH', udp[:4])
            self.assertEqual(destination_port, 53)
            query = udp[8:]
            self.assertIn(b'\x08intranet\x04corp\x07example\x00', query)

            reply = dns_answer(query, RESOLVED_IP)
            udp_reply = struct.pack('!HHHH', 53, source_port, 8 + len(reply), 0) + reply
            self.channel.local.send(ipv4(DNS_IP, TUNNEL_IP, 17, udp_reply))

            while True:
                protocol, source, destination, segment = parse_ipv4(self.next_packet())
                if protocol == 6:
                    break
            self.assertEqual((source, destination), (TUNNEL_IP, RESOLVED_IP))
            self.assertEqual(struct.unpack('!H', segment[2:4])[0], 443)
            self.assertTrue(segment[13] & 0x02, 'expected a SYN')
            self.assertIsNone(self.proc.poll())


if __name__ == '__main__':
    unittest.main()
