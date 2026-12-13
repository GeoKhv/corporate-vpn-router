"""Windows: the HTTP router's control endpoint and start, a keyed loopback socket instead of a Unix one.

http_router.py stays the same on both systems; it calls here on Windows.
"""
import asyncio
import os

import oslayer
from policy_control import HTTP_CONTROL, SOCKS_CONTROL

SYSTEM = oslayer.current()


def _windows_worker_identity():
    with SYSTEM.control_client(SOCKS_CONTROL, 4) as client:
        client.sendall(b'P')
        return client.recv(32)


async def worker_identity():
    # The SOCKS worker's control endpoint is a keyed loopback socket on Windows.
    try:
        pid = await asyncio.wait_for(asyncio.to_thread(_windows_worker_identity), 5)
    except (OSError, ValueError, KeyError) as exc:
        raise OSError('no verified tunnel') from exc
    if not pid.isdigit() or int(pid) < 2:
        raise OSError('no verified tunnel')
    return pid


def windows_control(router, loop, stop):
    """The save barrier ('S') over the keyed loopback control endpoint."""
    import select
    control = SYSTEM.control_server(HTTP_CONTROL)
    try:
        while not stop.is_set():
            ready, _, _ = select.select([control.fileno()], [], [], .5)
            if not ready:
                continue
            client = control.accept()
            if client is None:
                continue
            with client:
                try:
                    client.settimeout(2)
                    if client.recv(1) == b'S':
                        ok = asyncio.run_coroutine_threadsafe(router.barrier(), loop).result(6)
                        client.sendall(b'1' if ok else b'0')
                except (OSError, TimeoutError, asyncio.TimeoutError):
                    pass
    finally:
        control.close()


async def main(router_class, data, address, port, limit):
    import threading
    os.chdir(data)
    lock = SYSTEM.lock_instance(data / 'http-router.lock')
    router = router_class(data / 'work-sites.json')
    router.refresh()
    server = await asyncio.start_server(router.handle, address, port, limit=limit)
    stop = threading.Event()
    thread = threading.Thread(target=windows_control, args=(router, asyncio.get_running_loop(), stop), daemon=True)
    thread.start()
    try:
        async with server:
            await asyncio.gather(router.watch(), server.serve_forever())
    finally:
        stop.set()
        del lock
