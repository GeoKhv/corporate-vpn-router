#!/usr/bin/env python3
"""Own the packet-only child and rebuild its pre-DNS gate on a policy change."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from policy_control import SOCKS_CONTROL
from sites import approved, gate
from horizon_routes import saved_brokers
import engine_log
import oslayer


def main():
    system = oslayer.current()
    lifetime = system.adopt_lifeline(int(sys.argv[1]))
    packet = system.adopt_packet_end(int(os.environ['VPNFD']))
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 1090
    if port in (1088, 1089):
        raise RuntimeError('PROTECTED_PORT')
    os.chdir(system.data_dir)
    policy = Path('work-sites.json')
    child = None
    current = None
    verified_pid = None
    previous_bytes = None
    approved_status = None

    def stop_child():
        nonlocal child, verified_pid
        verified_pid = None
        if child is None:
            return
        child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        child = None

    def reload_policy():
        nonlocal child, current, previous_bytes, approved_status
        try:
            content = policy.read_bytes()
            snapshot = (content, saved_brokers())
            if snapshot == previous_bytes and child is not None:
                return True
            cfg = json.loads(content)
            # Windows has no privileged route helper: there is no system route to approve,
            # and the ocproxy gate below is the whole enforcement of the TCP rules.
            if system.name != 'windows' and (cfg.get('version') == 2 or approved_status is not None):
                if approved_status is None:
                    result = subprocess.run([ROOT.parent/'RouteHelper/RouteClient'],
                        input=b'{"op":"status"}\n', capture_output=True, timeout=5, check=True)
                    approved_status = json.loads(result.stdout)
                if not approved(cfg, approved_status):
                    raise ValueError('Unapproved TCP rules')
            new = gate(cfg, os.environ.get('CVR_RDP_HOST'))
            previous_bytes = snapshot
        except (KeyError, ValueError, TypeError, OSError, subprocess.SubprocessError) as error:
            if current is not None or child is None:
                engine_log.emit('socks_policy_refused', error=type(error).__name__, errno=getattr(error, 'errno', None),
                                winerror=getattr(error, 'winerror', None), detail=str(error)[:120] if isinstance(error, ValueError) else None)
            stop_child()
            current = None
            return False
        if new != current:
            stop_child()
            env = dict(os.environ, CVR_DOMAINS=new[0], CVR_PORTS=new[1])
            child = system.spawn_worker([ROOT / ('ocproxy' + system.exe_suffix), '-D', '127.0.0.1:%d' % port],
                                        env, (packet,), group=False)
            engine_log.emit('socks_worker_started', pid=child.pid, port=port)
            current = new
        return True

    def owner():
        nonlocal verified_pid
        if child is None or child.poll() is not None:
            return b'0'
        if verified_pid != child.pid:
            if system.listener_pids(port, child.pid, loopback_only=True, timeout=3) != [str(child.pid)]:
                return b'0'
            verified_pid = child.pid
        return str(verified_pid).encode()

    def stop():
        raise SystemExit(0)

    system.handle_stop_signals(stop)
    control = system.control_server(SOCKS_CONTROL)
    try:
        while child is None or child.poll() is None:
            reload_policy()
            ready, _, _ = select.select([lifetime.fileno(), control.fileno()], [], [], .2)
            if lifetime.fileno() in ready and lifetime.parent_gone():
                break
            if control.fileno() in ready:
                client = control.accept()
                if client is None:
                    continue
                with client:
                    try:
                        client.settimeout(.5)
                        command = client.recv(1)
                        if command == b'P':
                            client.sendall(owner())
                        elif command == b'S':
                            client.sendall(b'1' if reload_policy() else b'0')
                    except (OSError, subprocess.TimeoutExpired):
                        pass
    finally:
        if child is not None and child.poll() is not None:
            engine_log.emit('socks_worker_exited', pid=child.pid, code=child.returncode)
        control.close()
        stop_child()
        lifetime.close()
        system.close_inherited(packet)


if __name__ == '__main__':
    try:
        if oslayer.current().name == 'windows':
            # engine.log is the Windows engine's journal; macOS keeps its own diagnostics.
            engine_log.attach(oslayer.current().data_dir, 'socks')
        main()
    except BaseException as error:
        if not isinstance(error, SystemExit):
            import traceback
            where = [f'{Path(f.filename).name}:{f.lineno}:{f.name}' for f in traceback.extract_tb(error.__traceback__)[-4:]]
            engine_log.emit('socks_supervisor_failed', error=type(error).__name__, errno=getattr(error, 'errno', None),
                            winerror=getattr(error, 'winerror', None), where=where)
        raise
