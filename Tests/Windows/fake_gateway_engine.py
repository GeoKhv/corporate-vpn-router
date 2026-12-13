# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for session.py in the user walkthrough: the gateway's questions without a gateway.

The walkthrough copies it over the installed Engine\\session.py, so Router.exe starts it
exactly as it starts the real engine. It speaks the same JSON lines and writes every answer
it gets to fake-replies.txt beside itself, so the walkthrough can compare them with what
was typed. fake-mode.txt beside it picks the scenario:

  signin   the gateway check, login, SMS code, password, then a working tunnel
  silent   the gateway check starts and the gateway never answers
  rejected login and code, then the gateway refuses them with its own reason
  ipsec    the gateway answers the transport check with 205: only IPsec, before any question
  ipsec_signin  205 with the IPsec module present: IPsec stages, the same questions, a working tunnel

The working tunnel is a real SOCKS5 server on 127.0.0.1:1090 with the worker's control
endpoint, as the real engine has, so Router's browser routing (http_router.py) carries
traffic through it. Every work site leads to a small page served here, whose title
says which address the browser asked for.
"""
import json
import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
PAGE_PORT = 18080


def say(message):
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + '\n')
    sys.stdout.flush()


def answer():
    line = sys.stdin.readline()
    if not line:
        raise SystemExit(0)
    with open(HERE / 'fake-replies.txt', 'a', encoding='utf-8') as replies:
        replies.write(line.rstrip('\r\n') + '\n')
    return json.loads(line)


def site_page():
    """The page every work site shows through the stand-in tunnel."""
    server = socket.socket()
    server.bind(('127.0.0.1', PAGE_PORT))
    server.listen(8)

    def serve(client):
        with client:
            client.settimeout(5)
            request = b''
            while b'\r\n\r\n' not in request:
                chunk = client.recv(4096)
                if not chunk:
                    return
                request += chunk
            host = next((line.split(b':', 1)[1].strip().decode('ascii', 'replace')
                         for line in request.split(b'\r\n') if line.lower().startswith(b'host:')), '?')
            with open(HERE / 'fake-sites.txt', 'a', encoding='utf-8') as seen:
                seen.write(host + '\n')
            body = (f'<!doctype html><meta charset="utf-8"><title>Router tunnel OK {host}</title>'
                    f'<h1>Router tunnel OK</h1><p>{host} через рабочий туннель</p>').encode()
            client.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: '
                           + str(len(body)).encode() + b'\r\nConnection: close\r\n\r\n' + body)

    def loop():
        while True:
            client, _ = server.accept()
            threading.Thread(target=serve, args=(client,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return server


def pump(source, target):
    try:
        while data := source.recv(65536):
            target.sendall(data)
    except OSError:
        pass
    finally:
        for side in (source, target):
            try:
                side.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def socks_client(client):
    """SOCKS5 CONNECT to any name leads to the site page; 0xF0 resolves any name."""
    try:
        client.settimeout(10)
        if client.recv(3) != b'\x05\x01\x00':
            return client.close()
        client.sendall(b'\x05\x00')
        version, command, _, kind = client.recv(4)
        if kind == 3:
            name = client.recv(client.recv(1)[0])
        else:
            name = client.recv({1: 4, 4: 16}[kind])
        client.recv(2)
        client.sendall(b'\x05\x00\x00\x01' + socket.inet_aton('127.0.0.1') + struct.pack('!H', PAGE_PORT))
        if command == 0xF0:
            return client.close()
        upstream = socket.create_connection(('127.0.0.1', PAGE_PORT), 5)
        client.settimeout(None)
        threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
        pump(upstream, client)
    except (OSError, KeyError, IndexError, ValueError):
        client.close()


def tunnel():
    """What the real SOCKS worker offers Router: the proxy port and its control endpoint."""
    import oslayer
    from policy_control import SOCKS_CONTROL
    system = oslayer.current()
    socks = socket.socket()
    socks.bind(('127.0.0.1', 1090))
    socks.listen(16)

    def accept():
        while True:
            client, _ = socks.accept()
            threading.Thread(target=socks_client, args=(client,), daemon=True).start()

    control = system.control_server(str(Path(system.data_dir) / SOCKS_CONTROL))

    def answer_control():
        while True:
            client = control.accept()
            if client is None:
                continue
            with client:
                try:
                    command = client.recv(1)
                    if command == b'P':
                        client.sendall(str(os.getpid()).encode())
                    elif command == b'S':
                        client.sendall(b'1')
                except OSError:
                    pass

    threading.Thread(target=accept, daemon=True).start()
    threading.Thread(target=answer_control, daemon=True).start()
    return socks, control


def wait_for_stop():
    try:
        while sys.stdin.readline():
            pass
    except KeyboardInterrupt:
        pass


def main():
    sys.stdin.reconfigure(encoding='utf-8')
    sys.stdout.reconfigure(encoding='utf-8')
    mode = (HERE / 'fake-mode.txt').read_text(encoding='utf-8').strip()
    say({'stage': 'verifying_gateway'})
    if mode == 'silent':
        try:
            time.sleep(600)
        except KeyboardInterrupt:
            pass
        return 0
    time.sleep(1)
    say({'stage': 'gateway_dns_verified'})
    time.sleep(1)
    if mode == 'ipsec':
        say({'stage': 'transport_preflight'})
        time.sleep(1)
        say({'stage': 'failed', 'code': 'IPSEC_REQUIRED', 'failed_phase': 'transport_preflight'})
        return 1
    transport = 'ssl'
    if mode == 'ipsec_signin':
        # The order the engine uses when the gateway answers 205 and cvr-ipsec.exe is present.
        transport = 'ipsec'
        say({'stage': 'transport_preflight'})
        time.sleep(1)
        say({'stage': 'official_handoff'})
        say({'stage': 'gateway_verified'})
    say({'request': 'username', 'prompt': 'Логин', 'site': 'vpn.corp.example', 'pin': 'ab', 'realm': 'otp', 'transport': transport})
    answer()
    if transport == 'ipsec':
        say({'stage': 'ipsec_negotiating'})
        time.sleep(1.5)
        say({'stage': 'ipsec_gateway_verified'})
        time.sleep(2)
    time.sleep(1)
    say({'request': 'secret', 'prompt': 'Введите код из SMS', 'factor': 'otp'})
    answer()
    if mode == 'rejected':
        time.sleep(1)
        say({'stage': 'failed', 'code': 'AUTHENTICATION_REJECTED', 'failed_phase': 'gateway_verified',
             'server_code': 101, 'server_words': ['access', 'denied', 'wrong', 'user', 'name', 'or', 'password']})
        return 1
    time.sleep(1)
    say({'request': 'secret', 'prompt': 'password:', 'factor': 'password'})
    answer()
    time.sleep(1)
    say({'stage': 'authenticated'})
    page = site_page()
    socks, control = tunnel()
    say({'stage': 'connected', 'socks_port': 1090})
    wait_for_stop()
    control.close()
    socks.close()
    page.close()
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
