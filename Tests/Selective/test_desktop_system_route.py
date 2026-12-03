"""Exercise the packaged DNS frontend with a wildcard, an exact exception and a local stand-in for network DNS."""
import asyncio
import ipaddress
import json
import os
import plistlib
from pathlib import Path
import socket
import struct
import sys
import tempfile
from unittest.mock import patch

engine = Path(sys.argv[1]).resolve()
sys.path[:0] = [str(engine), str(engine/'Selective')]
import horizon_routes
import http_router
import sparse_dns
import system_route_dns
from sites import allowed_tcp, gate, rdp_host_for_profile, validate


async def run():
    host = 'desktop.office.example'
    other = 'mail.office.example'
    broker = 'horizon.example'
    policy = validate(dict(version=2, sites=[dict(scope='tree',domain='office.example',tcp='*'),
                                             dict(scope='exact',domain=broker,tcp='*')],
                           ports=[443], beforeLogin=[], systemRouteHosts=[host], vdiWorkHost=broker))
    assert not allowed_tcp(policy, host, 3389, host) and rdp_host_for_profile(policy, host) is None
    assert not http_router.is_work(policy, host) and '!' + host in gate(policy,host)[0]
    assert allowed_tcp(policy, other, 443) and allowed_tcp(policy, broker, 8443)
    received, installed, stop = [], [], asyncio.Event()
    real = ipaddress.ip_address('192.0.2.21').packed

    class Upstream(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport
        def datagram_received(self, packet, addr):
            name, _ = sparse_dns.decode_name(packet, 12)
            received.append(name)
            reply = packet[:2] + struct.pack('!5H',0x8180,1,1,0,0) + packet[12:]
            reply += b'\xc0\x0c' + struct.pack('!HHIH',1,1,30,len(real)) + real
            self.transport.sendto(reply,addr)

    loop = asyncio.get_running_loop()
    upstream, _ = await loop.create_datagram_endpoint(Upstream,local_addr=('127.0.0.1',0))
    upstream_port = upstream.get_extra_info('sockname')[1]

    def native_config(port):
        return f"""DNS configuration
resolver #1
  nameserver[0] : 192.0.2.53
resolver #2
  domain : office.example
  nameserver[0] : 127.0.0.1
  port : {port}
resolver #3
  domain : office.example
  nameserver[0] : 127.0.0.1
  port : {upstream_port}
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 192.0.2.99
"""
    async def route(batch):
        installed.extend(batch)

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        internal = 'saved-broker.office.example'
        prefs = path / 'Library/Preferences'
        prefs.mkdir(parents=True)
        (prefs/'com.vmware.horizon.plist').write_bytes(plistlib.dumps({
            'defaultBroker':'https://' + broker, 'broker-history':['https://' + internal + ':443',
                'https://user:password@ignored.example', 'https://192.0.2.9'],
            'trustedServers':['https://unrelated.example']}))
        assert horizon_routes.read_brokers(path) == {broker, internal}
        previous = policy.copy()
        del policy['vdiWorkHost']
        with patch.dict(os.environ, HOME=tmp):
            assert not allowed_tcp(policy, internal, 8443) and not http_router.is_work(policy, broker)
            assert not sparse_dns.allowed(internal, policy) and '!' + internal in gate(policy)[0]
            assert allowed_tcp(policy, other, 3389, other)
            assert allowed_tcp(previous, internal, 8443) and allowed_tcp(previous, broker, 443)

        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            front = sock.getsockname()[1]
        (path/'trial-input.json').write_text(json.dumps(dict(mode='stable-map',dns_port=front)))
        dns = system_route_dns.SystemRouteDNS({front,53542})
        dns.config, dns.expires = native_config(front), float('inf')
        assert system_route_dns.resolvers(dns.config,host,dns.router_ports) == [(ipaddress.ip_address('127.0.0.1'),upstream_port,0)]
        with patch.dict(os.environ, HOME=tmp), patch.object(system_route_dns,'SystemRouteDNS',return_value=dns):
            task = asyncio.create_task(sparse_dns.serve(policy,path,stop.is_set,route_installer=route))
            try:
                for _ in range(100):
                    if task.done():
                        await task
                    try:
                        reader, writer = await asyncio.open_connection('127.0.0.1',front)
                        break
                    except ConnectionRefusedError:
                        await asyncio.sleep(.02)
                async def query(name):
                    question = b''.join(bytes([len(s)]) + s.encode() for s in name.split('.')) + b'\0'
                    packet = struct.pack('!6H',29,0x0100,1,0,0,0) + question + struct.pack('!HH',1,1)
                    writer.write(struct.pack('!H',len(packet)) + packet)
                    await writer.drain()
                    size = struct.unpack('!H',await reader.readexactly(2))[0]
                    return await asyncio.wait_for(reader.readexactly(size),4)
                logs = path / 'Library/Logs/VMware'
                logs.mkdir(parents=True)
                gateway = 'display.office.example'
                (logs/'vmware-mks-123.log').write_bytes(
                    ('now In(05) main SOCKET connect to https://' + gateway + ':8443/session?ticket=example\n' +
                     'unrelated URL https://unrelated.example\n').encode())
                display_reply = await query(gateway)
                assert display_reply.endswith(real) and received == [gateway] and not installed
                assert horizon_routes.display_hosts(path) == {gateway}
                received.clear()
                internal_reply = await query(internal)
                assert internal_reply.endswith(real) and received == [internal] and not installed
                received.clear()
                reply = await query(host)
                assert struct.unpack_from('!H',reply,6)[0] == 1 and reply.endswith(real) and not installed
                assert (await query('unknown.example'))[3] & 15 == 3
                assert received == [host] and not installed
                writer.close()
                await writer.wait_closed()
            finally:
                stop.set()
                await asyncio.wait_for(task,4)
                upstream.close()
    print('PASS system DNS within a work tree, ordinary address, no utun route, no forwarding unrelated queries, VPN sibling and broker')

asyncio.run(run())
