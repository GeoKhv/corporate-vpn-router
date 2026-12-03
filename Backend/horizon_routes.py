"""Names of saved Horizon connection servers on the current Mac."""
import functools
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import sys
import time
from xml.parsers.expat import ExpatError
from urllib.parse import urlsplit


def broker_host(value):
    if not isinstance(value, str) or not value or len(value) > 2048:
        return None
    try:
        url = urlsplit(value if '://' in value else 'https://' + value)
        host = (url.hostname or '').lower().rstrip('.')
        if url.scheme not in ('http', 'https') or url.username is not None or url.password is not None:
            return None
        if not host or '.' not in host or len(host) > 253 or host.rsplit('.', 1)[1].isdigit():
            return None
        if host.endswith(('.local', '.localhost', '.onion')) or not all(
                re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')):
            return None
        return host
    except ValueError:
        return None


@functools.lru_cache(maxsize=4)
def _broker_file(file, stamp):
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode) or info.st_size > 4 * 1024 * 1024:
            return frozenset()
        prefs = plistlib.loads(stream.read(4 * 1024 * 1024 + 1))
    if not isinstance(prefs, dict):
        return frozenset()
    history = prefs.get('broker-history', [])
    values = [prefs.get('defaultBroker')]
    if isinstance(history, list):
        values.extend(history)
    return frozenset(filter(None, map(broker_host, values)))


def read_brokers(home):
    hosts = set()
    for bundle in ('com.vmware.horizon', 'com.omnissa.horizon'):
        file = Path(home) / 'Library/Preferences' / (bundle + '.plist')
        try:
            info = file.lstat()
            hosts.update(_broker_file(file, (info.st_ino, info.st_mtime_ns, info.st_size)))
        except (OSError, ValueError, TypeError, OverflowError, ExpatError, plistlib.InvalidFileException):
            continue
    return frozenset(hosts)


# Horizon writes this line when Blast opens the remote display socket. Keep
# only the hostname, never the URL, ticket or other log text. IP targets
# already follow the Mac routing table without a synthetic DNS allocation.
_DISPLAY_LINE = re.compile(rb'(?m)^.{0,100}? main SOCKET connect to (https?|wss?)://([^/?#\s]+)')
_display_logs = {}


def display_hosts(home):
    directory = Path(home) / 'Library/Logs/VMware'
    try:
        files = []
        for file in directory.glob('vmware-mks-*.log'):
            info = file.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid():
                files.append((info.st_mtime_ns, file, info))
    except OSError:
        return frozenset()
    recent = sorted(files, reverse=True)[:4]
    active = {file for _, file, _ in recent}
    for stale in set(_display_logs) - active:
        del _display_logs[stale]
    hosts = set()
    for _, file, info in recent:
        try:
            inode, pos, names = _display_logs.get(file, (None, 0, set()))
            if inode != info.st_ino or info.st_size < pos:
                pos, names = 0, set()
            if pos != info.st_size:
                fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as stream:
                    opened = os.fstat(fd)
                    if opened.st_ino != info.st_ino or not stat.S_ISREG(opened.st_mode):
                        continue
                    # The initial connection is at the beginning, reconnects at the end.
                    if pos == 0:
                        data = stream.read(192 * 1024)
                    else:
                        data = b''
                    stream.seek(max(0, pos - 512, info.st_size - 96 * 1024))
                    data += b'\n' + stream.read(96 * 1024 + 512)
                    for match in _DISPLAY_LINE.finditer(data):
                        host = broker_host(match.group(2).decode('ascii', 'ignore'))
                        if host and len(names) < 64:
                            names.add(host)
                    _display_logs[file] = (info.st_ino, stream.tell(), names)
            hosts.update(names)
        except (OSError, ValueError):
            continue
    return frozenset(hosts)


@functools.lru_cache(maxsize=1)
def _snapshot(home, second):
    return read_brokers(home) | display_hosts(home)


@functools.lru_cache(maxsize=1)
def deployment_broker():
    try:
        hosts = json.loads((Path(__file__).resolve().parent.parent / 'StarterHTTPSAliases.json').read_bytes())
        return broker_host(hosts.get('retiredTreeHost'))
    except (OSError, ValueError, AttributeError):
        return None


def saved_brokers(refresh=False):
    home = Path.home()
    hosts = (read_brokers(home) | display_hosts(home)) if refresh else _snapshot(home, int(time.monotonic()))
    starter = deployment_broker()
    return hosts | {starter} if starter else hosts


if __name__ == '__main__':
    print(json.dumps(sorted(read_brokers(Path(sys.argv[1])))))
