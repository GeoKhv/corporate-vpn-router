"""A successful save is a barrier for both the HTTP router and an active SOCKS worker."""
import os
import socket
from pathlib import Path

HTTP_CONTROL = 'http-router.sock'
SOCKS_CONTROL = 'socks-worker.sock'


def bind_control(name):
    # macOS only: http_router serves this socket with asyncio. The SOCKS worker
    # uses oslayer.System.control_server, which also exists on Windows.
    # The service lifetime lock must already be held. Relative addresses fit sun_path
    # even when the user's home path is long.
    Path(name).unlink(missing_ok=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(name)
    os.chmod(name, 0o600)
    listener.listen(4)
    return listener


def synchronize(name, required=False):
    import oslayer
    try:
        client = oslayer.current().control_client(name, 6)
    except (ConnectionRefusedError, FileNotFoundError):
        if required:
            raise
        return
    with client:
        client.sendall(b'S')
        if client.recv(1) != b'1':
            raise OSError('policy reload failed')
