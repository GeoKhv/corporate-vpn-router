# SPDX-License-Identifier: GPL-3.0-or-later
"""Windows peer of DarwinSystem.

Winsock replaces AF_UNIX, Job Objects replace process groups, and the IP
Helper API replaces lsof. Where an exact check is impossible the call
raises, so the engine refuses instead of skipping the check.
"""
from __future__ import annotations

import ctypes
import hmac
import json
import os
import secrets
import signal
import socket
import subprocess
import threading
from ctypes import wintypes
from pathlib import Path
from typing import Optional

from .contracts import (ControlServer, Inherited, Lifeline, LifelineEnd,
                        PacketChannel, System)

WSAEWOULDBLOCK = 10035
WSAENOBUFS = 10055
WSAECONNRESET = 10054
SO_EXCLUSIVEADDRUSE = getattr(socket, 'SO_EXCLUSIVEADDRUSE', ~4)
CONTROL_KEY_BYTES = 32


def _kernel32():
    return ctypes.WinDLL('kernel32', use_last_error=True)


def _iphlpapi():
    return ctypes.WinDLL('iphlpapi', use_last_error=True)


def _loopback_socket(kind: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, kind)
    # No other process may bind the same port while we hold it.
    sock.setsockopt(socket.SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)
    sock.bind(('127.0.0.1', 0))
    return sock


class LoopbackPacketChannel(PacketChannel):
    """Two UDP sockets on 127.0.0.1, each connected only to the other.

    A connected UDP socket drops datagrams from any other source, so the
    link stays private to the two processes that hold the ends.
    """

    def __init__(self):
        self._local = _loopback_socket(socket.SOCK_DGRAM)
        self._peer = _loopback_socket(socket.SOCK_DGRAM)
        try:
            self._local.connect(self._peer.getsockname())
            self._peer.connect(self._local.getsockname())
            for endpoint in (self._local, self._peer):
                endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
                endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
        except BaseException:
            self.close()
            raise
        self._local.setblocking(False)

    @property
    def local(self):
        return self._local

    def receive(self) -> Optional[bytes]:
        try:
            return self._local.recv(65535)
        except BlockingIOError:
            return None
        except ConnectionResetError:
            # ICMP port-unreachable after the worker closed its end. The worker's
            # exit is detected separately; this is not a packet.
            return None

    def child_end(self):
        self._peer.set_inheritable(True)
        handle = self._peer.fileno()
        return Inherited(handle, handle)

    def release_child_end(self):
        self._peer.close()

    def would_block(self, error):
        return isinstance(error, BlockingIOError) or getattr(error, 'winerror', None) in (WSAEWOULDBLOCK, WSAENOBUFS)

    def close(self):
        self._local.close()
        self._peer.close()


class SocketLifeline(Lifeline):
    """A connected stream pair: the child reads b'' once the parent end closes."""

    def __init__(self):
        self._parent, self._child = socket.socketpair()

    def child_end(self):
        self._child.set_inheritable(True)
        handle = self._child.fileno()
        return Inherited(handle, handle)

    def release_child_end(self):
        self._child.close()

    def close(self):
        if self._parent is not None:
            self._parent.close()
            self._parent = None


class SocketLifelineEnd(LifelineEnd):
    def __init__(self, handle: int):
        self._sock = socket.socket(fileno=handle)

    def fileno(self):
        return self._sock.fileno()

    def parent_gone(self):
        try:
            return not self._sock.recv(1)
        except ConnectionResetError:
            return True

    def close(self):
        self._sock.close()


class LoopbackControlServer(ControlServer):
    """Loopback TCP plus a fresh key in a per-user file.

    The file ``name`` holds the port and key. Only the user can read the data
    folder, so only the user's processes can authenticate.
    """

    def __init__(self, name: str):
        self._name = Path(name)
        self._key = secrets.token_bytes(CONTROL_KEY_BYTES)
        self._listener = _loopback_socket(socket.SOCK_STREAM)
        self._listener.listen(4)
        port = self._listener.getsockname()[1]
        temporary = self._name.with_name(self._name.name + '.tmp')
        temporary.write_text(json.dumps({'port': port, 'key': self._key.hex()}))
        os.replace(temporary, self._name)

    def fileno(self):
        return self._listener.fileno()

    def accept(self):
        client = self._listener.accept()[0]
        try:
            client.settimeout(0.5)
            key = _receive_exactly(client, CONTROL_KEY_BYTES)
        except OSError:
            client.close()
            return None
        if not hmac.compare_digest(key, self._key):
            client.close()
            return None
        return client

    def close(self):
        self._listener.close()
        self._name.unlink(missing_ok=True)


def _receive_exactly(sock: socket.socket, size: int) -> bytes:
    data = b''
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


class _BasicLimits(ctypes.Structure):
    _fields_ = [('PerProcessUserTimeLimit', ctypes.c_int64), ('PerJobUserTimeLimit', ctypes.c_int64),
                ('LimitFlags', wintypes.DWORD), ('MinimumWorkingSetSize', ctypes.c_size_t),
                ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', wintypes.DWORD),
                ('Affinity', ctypes.c_size_t), ('PriorityClass', wintypes.DWORD),
                ('SchedulingClass', wintypes.DWORD)]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in
                ('ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount',
                 'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [('BasicLimitInformation', _BasicLimits), ('IoInfo', _IoCounters),
                ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]


class JobObject:
    """Every process assigned here, and its descendants, ends when the job closes."""

    _EXTENDED_LIMIT_INFORMATION = 9
    _KILL_ON_JOB_CLOSE = 0x2000
    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_TERMINATE = 0x0001

    def __init__(self):
        self._k = _kernel32()
        self._k.CreateJobObjectW.restype = wintypes.HANDLE
        self._k.OpenProcess.restype = wintypes.HANDLE
        self.handle = self._k.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = self._KILL_ON_JOB_CLOSE
        if not self._k.SetInformationJobObject(wintypes.HANDLE(self.handle), self._EXTENDED_LIMIT_INFORMATION,
                                               ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(error)

    def assign(self, pid: int) -> None:
        process = self._k.OpenProcess(self._PROCESS_SET_QUOTA | self._PROCESS_TERMINATE, False, pid)
        if not process:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not self._k.AssignProcessToJobObject(wintypes.HANDLE(self.handle), wintypes.HANDLE(process)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            self._k.CloseHandle(wintypes.HANDLE(process))

    def terminate(self) -> None:
        self._k.TerminateJobObject(wintypes.HANDLE(self.handle), 1)

    def close(self) -> None:
        if self.handle:
            self._k.CloseHandle(wintypes.HANDLE(self.handle))
            self.handle = None


class _ProcessEntry(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                ('th32ProcessID', wintypes.DWORD), ('th32DefaultHeapID', ctypes.c_size_t),
                ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
                ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', wintypes.LONG),
                ('dwFlags', wintypes.DWORD), ('szExeFile', wintypes.WCHAR * 260)]


class _Tcp4Row(ctypes.Structure):
    _fields_ = [('dwState', wintypes.DWORD), ('dwLocalAddr', wintypes.DWORD),
                ('dwLocalPort', wintypes.DWORD), ('dwRemoteAddr', wintypes.DWORD),
                ('dwRemotePort', wintypes.DWORD), ('dwOwningPid', wintypes.DWORD)]


class _Tcp6Row(ctypes.Structure):
    _fields_ = [('ucLocalAddr', ctypes.c_ubyte * 16), ('dwLocalScopeId', wintypes.DWORD),
                ('dwLocalPort', wintypes.DWORD), ('ucRemoteAddr', ctypes.c_ubyte * 16),
                ('dwRemoteScopeId', wintypes.DWORD), ('dwRemotePort', wintypes.DWORD),
                ('dwState', wintypes.DWORD), ('dwOwningPid', wintypes.DWORD)]


def _tcp_listeners(family: int):
    """(local address bytes, port, pid) for every TCP listener of ``family``."""
    TCP_TABLE_OWNER_PID_LISTENER = 3
    for entry in _tcp_rows(family, TCP_TABLE_OWNER_PID_LISTENER):
        port = socket.ntohs(entry.dwLocalPort & 0xFFFF)
        if family == socket.AF_INET:
            address = entry.dwLocalAddr.to_bytes(4, 'little')
        else:
            address = bytes(entry.ucLocalAddr)
        yield address, port, entry.dwOwningPid


def loopback_connection_owner(local_port: int, remote_port: int):
    """PID of the established IPv4 loopback connection local_port -> remote_port, or None."""
    TCP_TABLE_OWNER_PID_CONNECTIONS, ESTABLISHED = 4, 5
    loopback = int.from_bytes(socket.inet_aton('127.0.0.1'), 'little')
    owners = {entry.dwOwningPid for entry in _tcp_rows(socket.AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS)
              if entry.dwState == ESTABLISHED and entry.dwLocalAddr == loopback and entry.dwRemoteAddr == loopback
              and socket.ntohs(entry.dwLocalPort & 0xFFFF) == local_port
              and socket.ntohs(entry.dwRemotePort & 0xFFFF) == remote_port}
    return owners.pop() if len(owners) == 1 else None


def process_image(pid: int):
    """Full path of a process image, or None."""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    k = _kernel32()
    k.OpenProcess.restype = wintypes.HANDLE
    handle = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not k.QueryFullProcessImageNameW(wintypes.HANDLE(handle), 0, buffer, ctypes.byref(size)):
            return None
        return buffer.value
    finally:
        k.CloseHandle(wintypes.HANDLE(handle))


def _tcp_rows(family: int, table_class: int):
    NO_ERROR, ERROR_INSUFFICIENT_BUFFER = 0, 122
    api = _iphlpapi()
    size = wintypes.DWORD(0)
    for _ in range(5):
        buffer = ctypes.create_string_buffer(max(size.value, 4))
        result = api.GetExtendedTcpTable(buffer, ctypes.byref(size), False, family,
                                         table_class, 0)
        if result == NO_ERROR:
            break
        if result != ERROR_INSUFFICIENT_BUFFER:
            raise OSError(result, 'GetExtendedTcpTable failed')
    else:
        raise OSError(ERROR_INSUFFICIENT_BUFFER, 'GetExtendedTcpTable kept growing')
    count = ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD))[0]
    row = _Tcp4Row if family == socket.AF_INET else _Tcp6Row
    rows = ctypes.cast(ctypes.addressof(buffer) + ctypes.sizeof(wintypes.DWORD), ctypes.POINTER(row))
    for i in range(count):
        yield rows[i]


class WindowsSystem(System):
    name = 'windows'
    exe_suffix = '.exe'
    _CREATE_NEW_PROCESS_GROUP = 0x00000200
    _CREATE_NO_WINDOW = 0x08000000

    def __init__(self):
        self._jobs: dict[int, JobObject] = {}

    @property
    def data_dir(self):
        base = os.environ.get('LOCALAPPDATA')
        return (Path(base) if base else Path.home() / 'AppData/Local') / 'Corporate VPN Router'

    def lock_instance(self, path):
        import msvcrt
        lock = Path(path).open('a+b')
        try:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except BaseException:
            lock.close()
            raise
        return lock

    def packet_channel(self):
        return LoopbackPacketChannel()

    def lifeline(self):
        return SocketLifeline()

    def adopt_lifeline(self, token):
        return SocketLifelineEnd(token)

    def adopt_packet_end(self, token):
        return Inherited(token, token)

    def close_inherited(self, value):
        socket.socket(fileno=value.native).close()

    def spawn_worker(self, argv, env, inherited, *, group, pipes=False):
        startup = subprocess.STARTUPINFO()
        # Only the listed handles cross into the child, not every inheritable one.
        startup.lpAttributeList = {'handle_list': [i.native for i in inherited]}
        flags = self._CREATE_NO_WINDOW | (self._CREATE_NEW_PROCESS_GROUP if group else 0)
        environment = dict(env)
        # Windows cannot start Python without SYSTEMROOT in the environment. The worker also
        # needs the user's folders: without LOCALAPPDATA and USERPROFILE it cannot find the
        # data folder (work-sites.json, engine.log) and Python cannot find a home directory.
        environment.setdefault('SYSTEMROOT', os.environ.get('SYSTEMROOT', r'C:\Windows'))
        for name in ('LOCALAPPDATA', 'USERPROFILE', 'TEMP', 'TMP'):
            if name in os.environ:
                environment.setdefault(name, os.environ[name])
        proc = subprocess.Popen([str(a) for a in argv], env=environment, close_fds=True,
                                startupinfo=startup, creationflags=flags,
                                stdin=subprocess.PIPE if pipes else subprocess.DEVNULL,
                                stdout=subprocess.PIPE if pipes else subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        if group:
            job = JobObject()
            try:
                job.assign(proc.pid)
            except BaseException:
                proc.kill()
                job.close()
                raise
            self._jobs[proc.pid] = job
        return proc

    def stop_worker(self, proc, timeout):
        job = self._jobs.pop(proc.pid, None)
        try:
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if job is None:
                    proc.kill()
                else:
                    job.terminate()
                proc.wait(timeout=timeout)
        finally:
            if job is not None:
                # Closing the job also ends any grandchild that outlived the worker.
                job.close()

    def watch_parent(self, on_lost):
        SYNCHRONIZE, PROCESS_QUERY_LIMITED_INFORMATION, INFINITE = 0x00100000, 0x1000, 0xFFFFFFFF
        k = _kernel32()
        k.OpenProcess.restype = wintypes.HANDLE
        parent = k.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, os.getppid())
        # A PID is reused after its process ends. Only a parent created before us
        # can be the real one.
        if not parent or not _created_before(k, parent, os.getpid()):
            on_lost()
            return

        def watch():
            k.WaitForSingleObject(wintypes.HANDLE(parent), INFINITE)
            on_lost()
        threading.Thread(target=watch, daemon=True).start()

    def on_stop(self, loop, callback):
        # asyncio has no signal handlers on Windows. The tray app sends
        # CTRL_BREAK_EVENT to the engine's process group.
        def deliver(_signal, _frame):
            loop.call_soon_threadsafe(callback)
        signal.signal(signal.SIGINT, deliver)
        signal.signal(signal.SIGBREAK, deliver)

    def event_loop_factory(self):
        import asyncio
        return asyncio.SelectorEventLoop

    def handle_stop_signals(self, handler):
        def stop(_signal, _frame):
            handler()
        signal.signal(signal.SIGINT, stop)
        signal.signal(signal.SIGBREAK, stop)

    def listener_pids(self, port, pid=None, *, loopback_only=False, timeout=8):
        loopback = {socket.AF_INET: socket.inet_aton('127.0.0.1')}
        families = (socket.AF_INET,) if loopback_only else (socket.AF_INET, socket.AF_INET6)
        found = []
        for family in families:
            for address, local_port, owner in _tcp_listeners(family):
                if local_port != port or (pid is not None and owner != pid):
                    continue
                if loopback_only and address != loopback[family]:
                    continue
                if str(owner) not in found:
                    found.append(str(owner))
        return found

    def parent_pid(self, pid):
        TH32CS_SNAPPROCESS = 0x2
        k = _kernel32()
        k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        snapshot = k.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snapshot or snapshot == wintypes.HANDLE(-1).value:
            return None
        try:
            entry = _ProcessEntry()
            entry.dwSize = ctypes.sizeof(entry)
            more = k.Process32FirstW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
            while more:
                if entry.th32ProcessID == pid:
                    return entry.th32ParentProcessID
                more = k.Process32NextW(wintypes.HANDLE(snapshot), ctypes.byref(entry))
            return None
        finally:
            k.CloseHandle(wintypes.HANDLE(snapshot))

    def control_server(self, name):
        return LoopbackControlServer(name)

    def control_client(self, name, timeout):
        record = json.loads(Path(name).read_text())
        key = bytes.fromhex(record['key'])
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(timeout)
        try:
            client.connect(('127.0.0.1', int(record['port'])))
            client.sendall(key)
        except BaseException:
            client.close()
            raise
        return client


def _created_before(k, parent_handle, own_pid: int) -> bool:
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    def created(handle) -> Optional[int]:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not k.GetProcessTimes(wintypes.HANDLE(handle), *[ctypes.byref(t) for t in times]):
            return None
        return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime

    own = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, own_pid)
    if not own:
        return False
    try:
        mine, theirs = created(own), created(parent_handle)
    finally:
        k.CloseHandle(wintypes.HANDLE(own))
    return mine is not None and theirs is not None and theirs <= mine


class IpsecBridgeLink:
    """cvr-ipsec.exe and its packet socket, for ipsec_session.run_ipsec on Windows.

    The bridge inherits one end of the loopback UDP pair the SSL worker also uses, and a
    lifeline socket: closing our end asks it to sign out and stop, as SIGTERM does on
    macOS. A Job Object ends it with the engine. select() on Windows waits only on
    sockets, so a thread copies the bridge's stdout into a socket pair.
    """

    def __init__(self, command, words):
        self.command = [str(part) for part in command]
        self.words = words
        self.system = WindowsSystem()
        self.channel = self.system.packet_channel()
        self.lifeline = self.system.lifeline()
        self.packet = self.channel.local
        self.output, self._writer = socket.socketpair()
        self.output.setblocking(False)

    def start(self):
        end, life = self.channel.child_end(), self.lifeline.child_end()
        return self.system.spawn_worker(self.command, {'CVR_PACKET_SOCKET': str(end.native),
                                                       'CVR_LIFELINE': str(life.native)},
                                        [end, life], group=True, pipes=True)

    def started(self, proc):
        self.channel.release_child_end()
        self.lifeline.release_child_end()
        writer = self._writer

        def copy_output():
            try:
                while True:
                    chunk = proc.stdout.read1(65536)
                    if not chunk:
                        break
                    writer.sendall(chunk)
            except OSError:
                pass
            finally:
                writer.close()
        threading.Thread(target=copy_output, daemon=True).start()

    def read(self):
        try:
            return self.output.recv(65536)
        except BlockingIOError:
            return None

    def stop(self, proc):
        # The bridge signs out and stops when its lifeline closes; the job ends it after 4 s.
        self.lifeline.close()
        self.system.stop_worker(proc, 4)

    def close(self):
        self.channel.close()
        self.lifeline.close()
        self.output.close()
        self._writer.close()
