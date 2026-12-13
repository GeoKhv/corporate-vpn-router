"""Windows engine log: what the network, the gateway and our own checks did, step by step.

One file, engine.log, next to router.log. When it passes MAX_BYTES it becomes
engine.previous.log and a new file starts, so at most two files ever exist.

Each line: local time, the engine stage, the event and its details. Recorded:
stages, DNS answers, TCP connects (address, interface, time, error), TLS
handshakes (version or the exact verification error), every CCC request to the
gateway and its reply type, the transport check, the official client handoff,
the realm and its factors, the questions shown and the shape of each answer.
Never recorded: typed logins, codes, passwords, cookies or session keys.
"""
import contextlib
import contextvars
import datetime
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import socket
import ssl
import subprocess
import sys
import threading
import time

MAX_BYTES = 1_000_000
_stage = contextvars.ContextVar('engine_stage', default='start')
_lock = threading.Lock()
_path = None
_installed = False
_connect = socket.socket.connect
_getaddrinfo = socket.getaddrinfo
_popen_init = subprocess.Popen.__init__


def _value(value):
    if isinstance(value, str):
        return value if re.fullmatch(r'[^\s=]{1,200}', value) else json.dumps(value[:300], ensure_ascii=False)
    if isinstance(value, float):
        return f'{value:.0f}'
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, separators=(',', ':'))[:600]
    return str(value)


def emit(event, **fields):
    if _path is None:
        return
    now = datetime.datetime.now().isoformat(sep=' ', timespec='milliseconds')
    details = ' '.join(f'{key}={_value(value)}' for key, value in fields.items() if value is not None)
    line = f'{now} [{_stage.get()}] {event}' + (' ' + details if details else '') + '\n'
    with _lock:
        try:
            with open(_path, 'a', encoding='utf-8') as file:
                file.write(line)
        except OSError:
            pass  # A full disk or a locked file never stops the connection.


def attach(directory, stage):
    """A helper process (the SOCKS supervisor) adds its lines to the engine's log: no rotation, no hooks."""
    global _path
    _path = Path(directory) / 'engine.log'
    _stage.set(stage)


def set_stage(value):
    _stage.set(value)


def _rotate(path):
    with contextlib.suppress(OSError):
        if path.stat().st_size > MAX_BYTES:
            os.replace(path, path.with_name('engine.previous.log'))


def _interface(ip):
    """The interface Windows sends this address through (GetBestInterface)."""
    try:
        import ctypes
        if os.name != 'nt' or ipaddress.ip_address(ip).version != 4:
            return None
        index = ctypes.c_ulong()
        packed = int.from_bytes(socket.inet_aton(ip), 'little')
        if ctypes.windll.iphlpapi.GetBestInterface(ctypes.c_ulong(packed), ctypes.byref(index)) != 0:
            return None
        try:
            return f'{index.value}:{socket.if_indextoname(index.value)}'
        except OSError:
            return str(index.value)
    except Exception:
        return None


def _error(error):
    """The error class, its errno and the system's own words; no user data is in these."""
    fields = {'error': type(error).__name__}
    if isinstance(error, ssl.SSLCertVerificationError):
        fields['verify'] = error.verify_message
    elif isinstance(error, ssl.SSLError):
        fields['reason'] = error.reason
    if getattr(error, 'errno', None) is not None:
        fields['errno'] = error.errno
    if getattr(error, 'winerror', None) is not None:
        fields['winerror'] = error.winerror
    text = getattr(error, 'strerror', None)
    if isinstance(text, str):
        fields['text'] = text[:200]
    return fields


def _tcp_target(sock, address):
    if sock.type != socket.SOCK_STREAM or sock.family not in (socket.AF_INET, socket.AF_INET6):
        return None
    try:
        ip = str(ipaddress.ip_address(address[0]))
    except (ValueError, TypeError, IndexError):
        return None
    if ipaddress.ip_address(ip).is_loopback:
        return None  # Router's own SOCKS, proxy and control channels are not the network.
    return ip, address[1]


def _logged_connect(self, address):
    target = _tcp_target(self, address)
    if target is None:
        return _connect(self, address)
    started = time.monotonic()
    try:
        result = _connect(self, address)
    except BlockingIOError:
        # A non-blocking connect (asyncio) starts here and finishes later: not a failure.
        emit('tcp_pending', to=f'{target[0]}:{target[1]}', via=_interface(target[0]))
        raise
    except OSError as error:
        emit('tcp_error', to=f'{target[0]}:{target[1]}', via=_interface(target[0]),
             ms=(time.monotonic() - started) * 1000, timeout=self.gettimeout(), **_error(error))
        raise
    emit('tcp_ok', to=f'{target[0]}:{target[1]}', via=_interface(target[0]), ms=(time.monotonic() - started) * 1000)
    return result


def _logged_getaddrinfo(host, port, *args, **kwargs):
    started = time.monotonic()
    try:
        result = _getaddrinfo(host, port, *args, **kwargs)
    except OSError as error:
        if host not in (None, 'localhost') and not str(host).startswith('127.'):
            emit('dns_error', host=host, ms=(time.monotonic() - started) * 1000, **_error(error))
        raise
    try:
        literal = ipaddress.ip_address(host)
    except (ValueError, TypeError):
        literal = None
    if literal is None and host not in (None, 'localhost'):
        emit('dns_ok', host=host, ms=(time.monotonic() - started) * 1000,
             addresses=sorted({item[4][0] for item in result})[:8])
    return result


def _logged_popen(self, args, *rest, **kwargs):
    started = time.monotonic()
    _popen_init(self, args, *rest, **kwargs)
    if isinstance(args, (list, tuple)) and args:
        program = Path(str(args[0])).name
        # Only plain command words: an argument with a value (a user or a path) is left out.
        words = [str(item) for item in args[1:8] if re.fullmatch(r'[A-Za-z][A-Za-z_-]{0,23}', str(item))]
        emit('program_started', program=program, words=words, pid=self.pid,
             ms=(time.monotonic() - started) * 1000)


def install(directory, version=''):
    """Starts the log for this engine process. Returns its path."""
    global _path, _installed
    if _installed:
        return _path
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / 'engine.log'
    _rotate(path)
    _path = path
    _installed = True
    emit('engine_started', version=version, pid=os.getpid(), python=sys.version.split()[0],
         windows=platform.version(), mode='browser' if '--browser' in sys.argv else 'code_password')
    socket.socket.connect = _logged_connect
    socket.getaddrinfo = _logged_getaddrinfo
    subprocess.Popen.__init__ = _logged_popen

    original_wrap = ssl.SSLContext.wrap_socket
    def wrap_socket(context, sock, *args, **kwargs):
        name = kwargs.get('server_hostname')
        started = time.monotonic()
        try:
            result = original_wrap(context, sock, *args, **kwargs)
        except (OSError, ssl.SSLError) as error:
            emit('tls_error', name=name, ms=(time.monotonic() - started) * 1000, **_error(error))
            raise
        if not kwargs.get('do_handshake_on_connect', True):
            return result
        emit('tls_ok', name=name, version=result.version(), ms=(time.monotonic() - started) * 1000)
        return result
    ssl.SSLContext.wrap_socket = wrap_socket

    # asyncio (the data channel) handshakes through MemoryBIO, not wrap_socket.
    from asyncio.sslproto import SSLProtocol
    start, complete = SSLProtocol._start_handshake, SSLProtocol._on_handshake_complete
    def tls_start(protocol):
        protocol._log_started = time.monotonic()
        return start(protocol)
    def tls_complete(protocol, error):
        ms = (time.monotonic() - getattr(protocol, '_log_started', time.monotonic())) * 1000
        if error:
            emit('tls_error', channel='data', ms=ms, **_error(error))
        else:
            emit('tls_ok', channel='data', ms=ms)
        return complete(protocol, error)
    SSLProtocol._start_handshake, SSLProtocol._on_handshake_complete = tls_start, tls_complete

    from cpyvpn import utils
    original_ccc = utils.do_ccc_request
    def ccc_request(url, *args, **kwargs):
        body = kwargs.get('data', args[0] if args else b'')
        text = body.decode('utf-8', 'replace') if isinstance(body, bytes) else str(body)
        kind = re.search(r'\(type "?([A-Za-z]{1,40})', text) or re.search(r'\(([A-Za-z_]{1,40})', text)
        path = re.sub(r'^https?://[^/]+', '', str(url))[:80]
        started = time.monotonic()
        try:
            reply = original_ccc(url, *args, **kwargs)
        except Exception as error:
            emit('gateway_request_failed', request=kind.group(1) if kind else None, path=path,
                 ms=(time.monotonic() - started) * 1000, **_error(error))
            raise
        root = None
        with contextlib.suppress(Exception):
            root = reply.root()
        emit('gateway_request', request=kind.group(1) if kind else None, path=path, reply=root,
             ms=(time.monotonic() - started) * 1000)
        return reply
    utils.do_ccc_request = ccc_request
    return path


def engine_status(status, directory, version=''):
    """Starts the log and returns the engine's status function, writing each stage to it as well."""
    install(directory, version=version)

    def logged(stage, **values):
        set_stage(stage)
        details = {key: values.get(key) for key in ('code', 'errno', 'failed_phase', 'server_code', 'server_words', 'socks_port')}
        emit('stage' if stage != 'failed' else 'session_failed', **details)
        return status(stage, **values)
    return logged
