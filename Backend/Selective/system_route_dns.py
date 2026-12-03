"""Resolve a user-selected system-route host inside a Router DNS suffix.

Most system-route queries go directly to macOS. Inside an enrolled suffix the
local DNS frontend receives them first. Use the other unscoped macOS resolver
with the longest matching domain, including supplemental VPN resolvers.
"""
import asyncio
import ipaddress
import re
import secrets
import socket
import struct


def resolvers(output, host, router_ports):
    unscoped = output.split('DNS configuration (for ', 1)[0]
    matches = []
    for block in re.split(r'^resolver #\d+\s*$', unscoped, flags=re.M)[1:]:
        def field(name, fallback=''):
            match = re.search(r'^\s*' + name + r'\s*:\s*(.+)$', block, re.M)
            return match.group(1).strip() if match else fallback

        domain = field('domain').lower().rstrip('.')
        if domain and host != domain and not host.endswith('.' + domain):
            continue
        addresses = re.findall(r'^\s*nameserver\[\d+\]\s*:\s*(\S+)', block, re.M)
        port = int(field('port', '53'))
        if addresses and port in router_ports and all(ipaddress.ip_address(a).is_loopback for a in addresses):
            continue
        index = int(field('if_index', '0').split()[0])
        servers = []
        if 'mdns' not in field('options').lower() and 'not reachable' not in field('reach').lower():
            for value in addresses:
                addr = ipaddress.ip_address(value)
                if not addr.is_unspecified and not addr.is_multicast:
                    if addr.version == 6 and addr.is_link_local and not (addr.scope_id or index):
                        continue
                    servers.append((addr, port, index))
        matches.append((len(domain), int(field('order', '0')), servers))
    if not matches:
        return []
    longest = max(row[0] for row in matches)
    return [s for length, _, servers in sorted(matches, key=lambda row: row[1])
            if length == longest for s in servers]


async def exchange(packet, endpoint, tcp):
    address, port, index = endpoint
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    sock = socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    loop = asyncio.get_running_loop()
    try:
        sock.setblocking(False)
        if index:
            level, option = ((socket.IPPROTO_IP, 25) if address.version == 4 else (socket.IPPROTO_IPV6, 125))
            sock.setsockopt(level, option, index)  # Darwin IP_BOUND_IF / IPV6_BOUND_IF
        dest = (str(address), port)
        if address.version == 6 and address.is_link_local:
            dest = (str(address).split('%')[0], port, 0, index or socket.if_nametoindex(address.scope_id))
        await loop.sock_connect(sock, dest)
        if not tcp:
            await loop.sock_sendall(sock, packet)
            return await loop.sock_recv(sock, 65535)
        await loop.sock_sendall(sock, struct.pack('!H', len(packet)) + packet)

        async def read(size):
            data = bytearray()
            while len(data) < size:
                part = await loop.sock_recv(sock, size - len(data))
                if not part:
                    raise OSError('incomplete DNS response')
                data.extend(part)
            return bytes(data)
        return await read(struct.unpack('!H', await read(2))[0])
    finally:
        sock.close()


async def answer(name, kind, endpoints, decode_name):
    if kind not in (1, 28):
        return 0, []
    qname = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.split('.')) + b'\0'
    ident = secrets.randbits(16)
    packet = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + qname + struct.pack('!HH', kind, 1)
    for endpoint in endpoints:
        try:
            for tcp in (False, True):
                data = await asyncio.wait_for(exchange(packet, endpoint, tcp), 2)
                rid, flags, qd, an, _, _ = struct.unpack_from('!6H', data)
                asked, pos = decode_name(data, 12)
                if (rid != ident or not flags & 0x8000 or qd != 1 or asked != name
                        or struct.unpack_from('!HH', data, pos) != (kind, 1)):
                    raise ValueError('DNS question mismatch')
                if not flags & 0x0200:
                    break
            if flags & 0x0200:
                continue
            rcode = flags & 15
            if rcode == 3:
                return rcode, []
            if rcode:
                continue
            pos += 4
            aliases, addresses = {}, []
            for _ in range(an):
                owner, pos = decode_name(data, pos)
                typ, cls, ttl, size = struct.unpack_from('!HHIH', data, pos)
                pos += 10
                end = pos + size
                if end > len(data):
                    raise ValueError('short DNS record')
                if cls == 1 and typ == 5:
                    aliases[owner] = decode_name(data, pos)[0]
                elif cls == 1 and typ == kind and size == (4 if kind == 1 else 16):
                    addresses.append((owner, min(ttl, 10), data[pos:end]))
                pos = end
            target, seen = name, set()
            while target in aliases and target not in seen:
                seen.add(target)
                target = aliases[target]
            return 0, [(ttl, addr) for owner, ttl, addr in addresses if owner == target][:16]
        except (OSError, ValueError, UnicodeError, IndexError, struct.error, asyncio.TimeoutError):
            continue
    return 2, []


class SystemRouteDNS:
    def __init__(self, router_ports):
        self.router_ports = router_ports
        self.config = ''
        self.expires = 0
        self.lock = asyncio.Lock()

    async def lookup(self, host, kind, decode_name):
        async with self.lock:
            now = asyncio.get_running_loop().time()
            if now >= self.expires:
                proc = await asyncio.create_subprocess_exec('/usr/sbin/scutil', '--dns', stdout=asyncio.subprocess.PIPE)
                try:
                    output, _ = await asyncio.wait_for(proc.communicate(), 2)
                finally:
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
                self.config = output.decode() if proc.returncode == 0 else ''
                self.expires = now + 2
        return await answer(host, kind, resolvers(self.config, host, self.router_ports), decode_name)
