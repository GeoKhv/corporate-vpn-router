# SPDX-License-Identifier: GPL-3.0-or-later
"""macOS: the calls the engine has always made, moved here unchanged."""
from __future__ import annotations

import errno
import fcntl
import os
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Callable, Mapping, Optional, Sequence

from .contracts import (ControlServer, Inherited, Lifeline, LifelineEnd,
                        PacketChannel, System)


class UnixPacketChannel(PacketChannel):
    def __init__(self):
        self._local, self._peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        # Darwin defaults to only 2 KiB per message / 4 KiB receive queue.
        # A short TLS-certificate burst can produce ENOBUFS after two packets.
        # These options apply to this socketpair only, never system sysctls.
        for endpoint in (self._local, self._peer):
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
        self._local.setblocking(False)

    @property
    def local(self):
        return self._local

    def receive(self) -> Optional[bytes]:
        try:
            return self._local.recv(65535)
        except BlockingIOError:
            return None

    def child_end(self):
        fd = self._peer.fileno()
        return Inherited(fd, fd)

    def release_child_end(self):
        self._peer.close()

    def would_block(self, error):
        return error.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS)

    def close(self):
        self._local.close()
        self._peer.close()


class PipeLifeline(Lifeline):
    def __init__(self):
        self._read, self._write = os.pipe()

    def child_end(self):
        return Inherited(self._read, self._read)

    def release_child_end(self):
        os.close(self._read)

    def close(self):
        if self._write is not None:
            os.close(self._write)
            self._write = None


class PipeLifelineEnd(LifelineEnd):
    def __init__(self, fd: int):
        self._fd = fd

    def fileno(self):
        return self._fd

    def parent_gone(self):
        return not os.read(self._fd, 1)

    def close(self):
        os.close(self._fd)


class UnixControlServer(ControlServer):
    def __init__(self, name: str):
        # The service lifetime lock must already be held. Relative addresses fit sun_path
        # even when the user's home path is long.
        Path(name).unlink(missing_ok=True)
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(name)
        os.chmod(name, 0o600)
        self._listener.listen(4)

    def fileno(self):
        return self._listener.fileno()

    def accept(self):
        return self._listener.accept()[0]

    def close(self):
        self._listener.close()


class DarwinSystem(System):
    name = 'darwin'
    exe_suffix = ''

    @property
    def data_dir(self):
        return Path.home() / 'Library/Application Support/Corporate VPN Router'

    def lock_instance(self, path):
        lock = Path(path).open('a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            lock.close()
            raise
        return lock

    def packet_channel(self):
        return UnixPacketChannel()

    def lifeline(self):
        return PipeLifeline()

    def adopt_lifeline(self, token):
        return PipeLifelineEnd(token)

    def adopt_packet_end(self, token):
        return Inherited(token, token)

    def close_inherited(self, value):
        os.close(value.native)

    def spawn_worker(self, argv, env, inherited, *, group, pipes=False):
        stdio = subprocess.PIPE if pipes else subprocess.DEVNULL
        return subprocess.Popen(list(argv), pass_fds=tuple(i.native for i in inherited), env=dict(env),
                                start_new_session=group, stdin=stdio,
                                stdout=stdio, stderr=subprocess.DEVNULL)

    def stop_worker(self, proc, timeout):
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=timeout)

    def watch_parent(self, on_lost):
        parent = os.getppid()
        if parent == 1:
            on_lost()
            return

        def watch():
            while os.getppid() == parent:
                time.sleep(0.25)
            on_lost()
        threading.Thread(target=watch, daemon=True).start()

    def on_stop(self, loop, callback):
        loop.add_signal_handler(signal.SIGINT, callback)
        loop.add_signal_handler(signal.SIGTERM, callback)

    def event_loop_factory(self):
        return None

    def handle_stop_signals(self, handler):
        def stop(_signal, _frame):
            handler()
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGHUP, stop)

    def listener_pids(self, port, pid=None, *, loopback_only=False, timeout=8):
        address = '-iTCP@127.0.0.1:%d' % port if loopback_only else '-iTCP:%d' % port
        scope = ['-p', str(pid)] if pid is not None else []
        proc = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', *scope, address, '-sTCP:LISTEN', '-Fp'],
                              capture_output=True, timeout=timeout)
        return [line[1:].decode() for line in proc.stdout.splitlines() if line.startswith(b'p')]

    def parent_pid(self, pid):
        proc = subprocess.run(['/bin/ps', '-o', 'ppid=', '-p', str(pid)], capture_output=True, timeout=4)
        value = proc.stdout.strip()
        return int(value) if value.isdigit() else None

    def control_server(self, name):
        return UnixControlServer(name)

    def control_client(self, name, timeout):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(timeout)
        try:
            client.connect(name)
        except BaseException:
            client.close()
            raise
        return client
