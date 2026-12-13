# SPDX-License-Identifier: GPL-3.0-or-later
"""Single interactive SLIM session, using anonymous pipes to the menu app."""
import asyncio
from collections import deque
import ipaddress, json, logging, os, re, socket, struct, sys, time
from pathlib import Path
from types import SimpleNamespace
ROOT = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from trust import DATA, anchor, Refused
from tls_policy import install as install_tls_policy, require_strict, close_control, tls_name
import oslayer
SYSTEM = oslayer.current()
RESILIENT = (ROOT.parent/'ConnectionResilience.json').exists()
RUN=DATA/'SSL'
STATE={}
def status(stage, **values):
    STATE.update(stage=stage, **values)
    print(json.dumps({'stage':stage,**values}),flush=True)
def error_place(error):
    """Where an error was raised: file, line and function of the last frames. Code only, no values."""
    import traceback
    frames = traceback.extract_tb(error.__traceback__)[-4:] if error is not None else []
    return [f'{Path(frame.filename).name}:{frame.lineno}:{frame.name}' for frame in frames]
def trace(event, **fields):
    """Diagnostic log, when this process has one; never values typed by the user."""
    for name in ('engine_log', 'connection_trace'):
        module = sys.modules.get(name)
        if module is not None:
            module.emit(event, **fields)
def request(kind,prompt, **fields):
    # No idle persistent control socket waits alongside a human MFA prompt.
    close_control()
    trace('engine_question', kind=kind, factor=fields.get('factor'), transport=fields.get('transport'))
    print(json.dumps({'request':kind,'prompt':str(prompt)[:300], **fields}),flush=True)
    line=sys.stdin.buffer.readline(8193)
    if not line or len(line)>8192: raise Refused('INPUT_CANCELLED')
    answer=json.loads(line)
    if not isinstance(answer,str): raise Refused('INPUT_CANCELLED')
    trace('answer_received', kind=kind, factor=fields.get('factor'))
    return answer
def factor_role(label):
    import re
    if not isinstance(label, str):
        return 'unknown'
    value = label.strip().rstrip(':').strip().casefold()
    if value in {'account password', 'domain password', 'windows password', 'рабочий пароль',
                 'доменный пароль', 'enter your account password', 'enter account password',
                 'введите рабочий пароль'}:
        return 'password'
    if (value.startswith('otp from your indeed') or value in {'otp', 'one-time password', 'one-time code', 'одноразовый код', 'код indeed'}
            or re.fullmatch(r'(enter |введите )?(indeed )?(otp|code|код|токен)( indeed)?', value)):
        return 'otp'
    return 'unknown'


def mfa_event(name):
    # Only fixed categories from ccc_context and the policy below. Opt in
    # for the lifetime of one diagnostic launch, using the bounded journal.
    if os.environ.get('CVR_MFA_DIAGNOSTICS') == '1':
        print(json.dumps({'transport_event':'mfa_' + name}), flush=True)


class FactorRequests:
    """The initial prompt is a ClientHello label. Subsequent SSL prompts
    are dynamic CCC challenges. Never advance by counting responses."""
    def __init__(self, realm, user, transport):
        self.user, self.transport = user, transport
        factors = realm.get('factors', {})
        labels = [(factors.get(str(i), {}).get('custom_display_labels') or {}).get('password') for i in range(2)]
        self.roles = [factor_role(label) for label in labels]
        self.indeed = isinstance(labels[0], str) and labels[0].strip().casefold().startswith('otp from your indeed')
        self.uncertain = (sorted(self.roles) != ['otp','password'] or set(factors) != {'0','1'}
                          or any(f.get('factor_type') != 'password' for f in factors.values()))
        self.password_prompt_ids = {'CPSC_NTLM_ENTER_PASSWORD','CPSC_WIN_ENTER_PASS'}
        if self.indeed and self.roles == ['otp','password']:
            self.password_prompt_ids.add('CPSC_INTERNAL_ENTER_PASSWORD')
        self.current = None
        self.ambiguous_after_otp = False
        self.context = None
        mfa_event('ssl' if transport == 'ssl' else 'ipsec')

    def ccc_response(self, context):
        self.context = context
        for key in ('status','authenticated','state','account'):
            mfa_event(key + '_' + context[key])
        for key in ('prompt_id','error_id'):
            if key in context['diagnostic_fields']:
                mfa_event(key + '_' + context[key].lower().removeprefix('cpsc_'))
        for key in context['diagnostic_fields']:
            mfa_event('field_' + key)
        for key in ('error','factor_hint','extra'):
            if context[key]:
                mfa_event(key)

    def __call__(self, kind, prompt):
        ctx, self.context = self.context, None
        role = factor_role(prompt)
        text = prompt.strip().casefold() if isinstance(prompt, str) else ''
        generic = text.removesuffix(':').rstrip() in ('password', 'пароль')
        radius = bool(self.user) and text.removesuffix('.') == f'User {self.user} authenticated by Radius authentication'.casefold()
        mfa_event('prompt_' + ('radius_ok' if radius else 'generic' if generic else
                              'radius_other' if 'radius' in text else role))
        first = self.current is None
        if self.transport == 'ipsec' and kind == 'challenge':
            # bridge_capabilities removes positional labels. A named IKE prompt
            # can guide manual input; only SSL secret requests use Keychain.
            factor = role
        elif self.uncertain or kind != 'secret' or self.transport != 'ssl':
            factor = 'unknown'
        elif first:
            factor = role if ctx is None and role == self.roles[0] else 'unknown'
        elif not ctx or ctx['status'] != 'continue' or ctx['authenticated'] not in ('absent','false') or (
                ctx['account'] == 'different' or ctx['factor_hint'] or ctx['state'] == 'other'):
            factor = 'unknown'
        elif (generic and ctx['prompt_id'] in self.password_prompt_ids and
              (self.current == 'password' or (self.current == 'otp' and self.roles == ['otp','password']))):
            # In the Indeed -> domain password realm, the gateway used the
            # internal password ID for the successful domain-password step.
            if self.current == 'otp' and ctx['state'] == 'failed_attempt':
                factor = 'unknown'
            else:
                factor = 'password'
                prompt = ctx['prompt_id']  # provider-specific Keychain identity
        elif self.current == 'otp' and self.roles == ['otp','password']:
            state = ctx['state']
            message_id = ctx['prompt_id']
            if generic and message_id.startswith('CPSC_DID_OTP_REQUIRED'):
                role = 'otp'
                generic = False
            # A bare password prompt can request either secret. A state
            # transition is meaningful only while the previous factor is known.
            known_otp = not self.ambiguous_after_otp
            if (role == 'otp' and state != 'new_factor') or (
                    generic and known_otp and state == 'failed_attempt'):
                factor = 'otp_retry'
                self.ambiguous_after_otp = False
            elif not ctx['error'] and (
                    ((radius or role == 'password') and state in ('absent','new_factor')) or
                    (generic and known_otp and state == 'new_factor')):
                factor = 'password'
            elif generic:
                self.ambiguous_after_otp = True
                factor = 'ambiguous_after_otp'
            else:
                factor = 'unknown'
        elif self.current == 'password' and ctx['state'] == 'failed_attempt' and (generic or role == 'password'):
            factor = 'password'
        elif (self.current == 'password' and self.roles == ['password','otp'] and role == 'otp'
              and ctx['state'] != 'failed_attempt' and not ctx['error']):
            factor = 'otp'
        else:
            factor = 'unknown'
        if factor == 'unknown':
            self.uncertain = True
        if factor not in ('otp_retry','ambiguous_after_otp'):
            self.current = factor
        mfa_event('ask_' + factor)
        if factor == 'unknown' and (role != 'unknown' or 'radius' in text):
            # A conflicting label or a status message is not a user instruction.
            prompt = ''
        retry = bool(ctx and ctx['status'] == 'continue' and (ctx['error'] or ctx['state'] == 'failed_attempt'))
        return request(kind, prompt, factor=factor, indeed=self.indeed and factor in ('otp','otp_retry'), retry=retry)


class PrivateUI:
    def print_header(self, header): pass
    # Every dynamic challenge is secret, including SMS prompts via ask_str.
    ask = staticmethod(request)
    def ccc_response(self, context): self.ask.ccc_response(context)
    def ask_str(self,prompt): return self.ask('challenge',prompt)
    def ask_pwd(self,prompt): return self.ask('secret',prompt)
    def wait_input(self,values): return values
    def ask_sel(self,*args): raise Refused('AMBIGUOUS_REALM')
def approve(receipt):
    if request('trust', receipt['site']+' ('+receipt['ip']+')\nSHA-256 CA: '+receipt['ca_sha256'])!='accept':
        raise Refused('TRUST_CANCELLED')
def confirm_other_ca(host,digest):
    # The independently obtained SHA-256 is never logged or suggested by the app.
    value=request('gateway_fingerprint', 'Для '+host+' нужен другой удостоверяющий центр. Введите SHA-256 сертификата CA шлюза из доверенного канала ИТ. Если его нет, отмените вход.')
    return value.strip().replace(':','').replace(' ','').lower()==digest

def run_loop(coroutine):
    factory = SYSTEM.event_loop_factory()
    return asyncio.run(coroutine) if factory is None else asyncio.run(coroutine, loop_factory=factory)
def guard_parent():
    SYSTEM.watch_parent(lambda: os._exit(2))
class PacketDevice:
    def __init__(self):
        # A private datagram link to the SOCKS worker; see oslayer.PacketChannel.
        self.channel = SYSTEM.packet_channel()
        self.sock = self.channel.local
        self.pending = deque()
        self.pending_bytes = 0
        self.retry = None
        self.transport = None
        self.addresses = set()
        self.counts = {'out_packets': 0, 'in_packets': 0, 'out_dns': 0, 'in_dns': 0,
                       'empty_liveness_messages_ignored': 0, 'backpressure_events': 0,
                       'max_in_packet_bytes': 0, 'max_out_packet_bytes': 0}

    def count(self, data, outgoing):
        direction = 'out' if outgoing else 'in'
        self.counts[direction + '_packets'] += 1
        key = 'max_' + direction + '_packet_bytes'
        self.counts[key] = max(self.counts[key], len(data))
        if len(data) >= 20 and data[0] >> 4 == 4:
            # Private diagnostic addresses only; never packet payloads or tokens.
            self.addresses.add(socket.inet_ntoa(data[16:20] if outgoing else data[12:16]))
        if len(data) >= 28 and data[0] >> 4 == 4 and data[9] == 17:
            offset = (data[0] & 15) * 4
            if len(data) >= offset + 4:
                ports = struct.unpack('!HH', data[offset:offset + 4])
                if ports[1 if outgoing else 0] == 53:
                    self.counts[direction + '_dns'] += 1

    def read(self):
        data = self.channel.receive()
        if data is None:
            return None
        # ocproxy cb_housekeeping writes a zero-length datagram every second
        # to test the parent fd. It is not an IP packet. Upstream SocketPairDev
        # also maps it to None; forwarding it creates an invalid SLIM record.
        if not data:
            self.counts['empty_liveness_messages_ignored'] += 1
            return None
        self.count(data, True)
        return data

    def write(self, data):
        self.count(data, False)
        # The reviewed ocproxy build has a 2048-byte packet read buffer.
        # Refuse oversize packets explicitly instead of silently truncating.
        if len(data) > 2048:
            raise RuntimeError('INCOMING_PACKET_EXCEEDS_OCPROXY_BUFFER')
        self.pending.append(data)
        self.pending_bytes += len(data)
        if self.pending_bytes > 4 * 1024 * 1024:
            raise RuntimeError('PACKET_QUEUE_LIMIT')
        if self.retry is None:
            self.flush()
        return len(data)

    def flush(self):
        self.retry = None
        while self.pending:
            packet = self.pending[0]
            try:
                written = self.sock.send(packet)
            except OSError as error:
                if not self.channel.would_block(error):
                    raise
                self.counts['backpressure_events'] += 1
                if self.transport:
                    self.transport.pause_reading()
                self.retry = asyncio.get_running_loop().call_later(0.002, self.flush)
                return
            if written != len(packet):
                raise RuntimeError('PARTIAL_DATAGRAM_WRITE')
            self.pending.popleft()
            self.pending_bytes -= written
        if self.transport:
            self.transport.resume_reading()

    def close(self):
        if self.retry:
            self.retry.cancel()
        self.pending.clear()
        self.channel.close()

    def fileno(self):
        return self.sock.fileno()


class PacketVNA:
    def __init__(self):
        self.dev = PacketDevice()
        self.addr = None
        self.dns = []
        self.is_up = False
        self.proc = None
        self.lifetime = None

    def set_routes(self, _routes):
        pass

    def set_dns(self, servers, domains):
        from sites import hostname
        self.search_domains = list(dict.fromkeys(s.lower().rstrip('.') for s in (domains or [])
                                    if isinstance(s, str) and hostname(s.lower().rstrip('.'))))[:12]
        self.dns = [str(ipaddress.IPv4Address(value)) for value in servers]
        if not self.dns:
            raise RuntimeError('CORPORATE_DNS_REQUIRED')

    def set_ips(self, address, _gateway, _netmask=None):
        self.addr = str(ipaddress.IPv4Address(address))

    def om_ip(self):
        return self.addr

    def tun_up(self):
        return self.is_up

    def tundev(self):
        return self.dev

    def up(self):
        if self.is_up or not self.dns or not self.addr:
            raise RuntimeError('INVALID_PACKET_CONFIGURATION')
        self.lifetime = SYSTEM.lifeline()
        lifetime_end, packet_end = self.lifetime.child_end(), self.dev.channel.child_end()
        env = {'VPNFD': str(packet_end.token), 'INTERNAL_IP4_ADDRESS': self.addr,
               'INTERNAL_IP4_DNS': ' '.join(self.dns), 'INTERNAL_IP4_MTU': '1400'}
        if 'CVR_RDP_HOST' in os.environ:
            env['CVR_RDP_HOST'] = os.environ['CVR_RDP_HOST']
        self.proc = SYSTEM.spawn_worker([sys.executable, '-I', '-B', str(ROOT / 'proxy_supervisor.py'), str(lifetime_end.token)],
            env, (packet_end, lifetime_end), group=True)
        self.lifetime.release_child_end()
        self.dev.channel.release_child_end()
        self.is_up = True
        status('socks_starting', socks_port=1090, corporate_dns_count=len(self.dns), search_domains=getattr(self, "search_domains", []))

    def close(self):
        self.is_up = False
        if self.lifetime is not None:
            self.lifetime.close()
            self.lifetime = None
        if self.proc:
            SYSTEM.stop_worker(self.proc, timeout=3)
        self.dev.close()


async def dataplane(session, address, context, client, ranges):
    stop = asyncio.Event()
    adapter = PacketVNA()
    transport = None
    closing = False
    loop = asyncio.get_running_loop()
    def signal_stop():
        STATE['close_reason'] = 'local_signal'
        stop.set()
    SYSTEM.on_stop(loop, signal_stop)
    def safe_async_error(_loop, details):
        error = details.get('exception')
        trace('dataplane_error', error=type(error).__name__ if error else None, errno=getattr(error, 'errno', None),
              where=error_place(error), callback=str(details.get('handle') or details.get('message') or '')[:120].split(' at ')[0])
        status('dataplane_error', error_type=type(error).__name__ if error else 'ASYNC_ERROR')
        stop.set()
    loop.set_exception_handler(safe_async_error)
    class Handler(client.SNXHandler):
        def on_connection_lost(self, error):
            if not closing:
                status('transport_lost', close_reason='peer_eof' if error is None else 'transport_error',
                       transport_error_type=type(error).__name__ if error else None,
                       transport_errno=getattr(error, 'errno', None))
            super().on_connection_lost(error)

        def disconnect(self, reply):
            from gateway_disconnect import disconnect_details
            status('server_disconnect', close_reason='server_disconnect', **disconnect_details(reply))
            self.reconnect = False
            self.evt.set()

    try:
        status('dataplane_opening')
        async def open_transport():
            if not RESILIENT:
                return await loop.create_connection(
                    lambda: Handler(adapter, session.cookie, 2, ranges, stop),
                    host=address, port=443, ssl=require_strict(context), server_hostname=tls_name(context,address))
            from connection_resilience import connect_async
            raw=await connect_async((address,443))
            try:
                return await loop.create_connection(
                    lambda: Handler(adapter, session.cookie, 2, ranges, stop),
                    sock=raw, ssl=require_strict(context), server_hostname=tls_name(context,address))
            except BaseException:
                raw.close()
                raise
        transport, protocol = await asyncio.wait_for(open_transport(), timeout=15)
        status('ssl_dataplane_connected')
        adapter.dev.transport = transport
        protocol.send_client_hello()
        status('ssl_hello_waiting')
        start = time.monotonic()
        ready = False
        probe_errors = set()
        next_stats=0
        while not stop.is_set():
            if ready and (protocol.is_ka_timeout() or protocol.is_auth_timeout()):
                raise Refused('SESSION_TIMED_OUT')
            if ready and loop.time() >= next_stats:
                status('traffic', counters=adapter.dev.counts)
                next_stats=loop.time()+2
            if not ready and time.monotonic() - start > 20:
                raise Refused('SSL_HELLO_TIMEOUT')
            if adapter.proc and adapter.proc.poll() is not None:
                trace('socks_supervisor_exited', code=adapter.proc.returncode)
                raise Refused('PROXY_EXITED')
            if adapter.is_up and not ready:
                try:
                    reader, writer = await asyncio.open_connection('127.0.0.1', 1090)
                    try:
                        writer.write(b'\x05\x01\x00')
                        await writer.drain()
                        greeting = await asyncio.wait_for(reader.readexactly(2), 2)
                    finally:
                        writer.close()
                    if greeting != b'\x05\x00':
                        raise RuntimeError('BAD_SOCKS_GREETING')
                    ids=SYSTEM.listener_pids(1090,timeout=8)
                    if len(ids)!=1 or not ids[0].isdigit(): raise Refused('SOCKS_OWNER_NOT_VERIFIED')
                    if SYSTEM.parent_pid(int(ids[0]))!=adapter.proc.pid: raise Refused('SOCKS_OWNER_NOT_VERIFIED')
                    ready = True
                    status('connected', socks_port=1090)
                except (ConnectionError, TimeoutError, asyncio.IncompleteReadError) as error:
                    # ocproxy is still starting: on Windows a refused or half-open loopback
                    # connect can take seconds and end in a reset or timeout. Retried until
                    # the hello window above runs out; each reason is written once.
                    reason = type(error).__name__
                    if reason not in probe_errors:
                        probe_errors.add(reason)
                        trace('socks_probe_retry', error=reason, errno=getattr(error, 'errno', None),
                              ms=round((time.monotonic() - start) * 1000))
            try:
                await asyncio.wait_for(stop.wait(), 0.5)
            except asyncio.TimeoutError:
                pass
        if STATE.get('close_reason') != 'local_signal':
            raise Refused('TRANSPORT_LOST' if ready else 'SSL_SESSION_REFUSED')
    except BaseException:
        STATE.setdefault('failure_stage', STATE.get('stage'))
        raise
    finally:
        closing = True
        if transport:
            transport.abort()
        # The packet socket is still in the loop's wait list (cpyvpn adds it and never removes it).
        # Closing it there makes Windows select() fail with WinError 10038 on the next turn and
        # hides the real reason the session ended, so it leaves the loop first.
        sock = getattr(adapter.dev, 'sock', None)
        if sock is not None:
            try:
                loop.remove_reader(sock)
            except (OSError, ValueError):
                pass
        adapter.close()
        STATE['packet_counters'] = adapter.dev.counts
        status('dataplane_closed', socks_port=None)



def main():
    global anchor, status
    os.umask(0o077)
    if SYSTEM.name == 'windows':
        # Windows: engine.log beside router.log, always on (engine_log.py).
        import engine_log
        status = engine_log.engine_status(status, DATA, os.environ.get('ROUTER_VERSION', ''))
    # Only a separately signed private diagnostic candidate contains this marker.
    # Normal builds retain their existing network behavior and logging policy.
    if (ROOT.parent/'ConnectionDiagnostic.json').exists():
        import connection_trace, trust
        connection_trace.install(DATA/'Selective'/'ConnectionDiagnostics')
        anchor = trust.anchor
        original_status = status
        def traced_status(stage, **values):
            connection_trace.set_phase(stage)
            if stage in ('server_disconnect', 'ipsec_error'):
                connection_trace.emit(stage, server_code=values.get('server_code'),
                    server_words=values.get('server_words'))
            if stage == 'failed':
                connection_trace.emit('session_failure', code=values.get('code'),
                    errno=values.get('errno'), failed_phase=values.get('failed_phase'),
                    server_code=values.get('server_code'), server_words=values.get('server_words'))
            return original_status(stage, **values)
        status = traced_status
    guard_parent()
    RUN.mkdir(parents=True,mode=0o700,exist_ok=True)
    lock=SYSTEM.lock_instance(RUN/'instance.lock')
    if RESILIENT:
        import connection_resilience
        def report_transport(name, fields):
            metrics = {k:fields[k] for k in ('attempt','errno','http_status','allowance_ms','budget_ms','reusable')
                       if type(fields.get(k)) in (int,float,bool)}
            print(json.dumps(dict(transport_event=name,**metrics)),flush=True)
        connection_resilience.observer = report_transport
    from sites import validate
    try:
        validate(json.loads((DATA/'work-sites.json').read_bytes()))
    except (ValueError, TypeError, KeyError, OSError) as e:
        raise Refused('INVALID_DOMAINS') from e
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as check:
        check.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try: check.bind(('127.0.0.1',1090))
        except OSError: raise Refused('SOCKS_PORT_OCCUPIED')
    logging.disable(logging.CRITICAL)
    browser = sys.argv[1:] == ['--browser']
    status('verifying_gateway')
    # Check real gateway capabilities over the existing pinned TLS policy while
    # an official session can still be active. No credential or disconnect yet.
    address,context=anchor(approve, confirm_other_ca=confirm_other_ca, require_idle=False, report_dns=status, resilient=RESILIENT)
    status('gateway_anchor_verified')
    from cpyvpn import auth,client,utils,ssl_ctx,cfg
    import sign_in_log
    sign_in_log.install(utils, auth, cfg)
    install_tls_policy(ssl_ctx,utils,address,context,resilient=RESILIENT)
    options=SimpleNamespace(server=address,nocert=False,mode='a',realm='',user='',
        os='Darwin',ct='TRAC',force_logout=False,cookies=None,support_saml=browser)
    try:
        status('gateway_capabilities')
        ui = PrivateUI()
        session=auth.SNXAuth(options,ui)
    except Exception as error:
        if browser:
            raise Refused('BROWSER_CAPABILITY_UNKNOWN') from error
        raise
    factors = ['identity_provider'] if browser else ['password','password']
    realms = [r for r in session.gw_info.realms if
              [v.get('factor_type') for _,v in sorted(r.get('factors',{}).items())] == factors]
    if len(realms) != 1:
        raise Refused(('BROWSER_NOT_ADVERTISED' if not realms else 'BROWSER_REALM_AMBIGUOUS') if browser else 'EXPECTED_TWO_FACTOR_REALM_NOT_FOUND')
    realm = realms[0]
    trace('realms', offered=len(session.gw_info.realms), matching=len(realms), wanted=factors,
          realm=realm.get('id') if isinstance(realm.get('id'), str) else None,
          labels=[str((v.get('custom_display_labels') or {}).get('password', ''))[:60]
                  for _, v in sorted(realm.get('factors', {}).items())],
          roles=[factor_role((v.get('custom_display_labels') or {}).get('password'))
                 for _, v in sorted(realm.get('factors', {}).items())])
    from ipsec_session import select_transport, gateway_snapshot, run_ipsec
    status('transport_preflight')
    transport = select_transport(address, context, cfg, utils)
    trace('transport_chosen', transport=transport)
    if transport == 'ipsec' and browser:
        raise Refused('IPSEC_BROWSER_UNSUPPORTED')
    from official_handoff import prepare
    status('official_handoff')
    prepare(request, browser=browser)
    # Recheck Idle and the same pinned identity following an accepted switch.
    status('gateway_recheck')
    close_control()
    first_identity=tls_name(context,address)
    checked_address,context=anchor(approve, confirm_other_ca=confirm_other_ca, report_dns=status, resilient=RESILIENT)
    if checked_address != address or tls_name(context,address) != first_identity:
        raise Refused('SAVED_SITE_OR_PIN_CHANGED')
    install_tls_policy(ssl_ctx,utils,address,context,resilient=RESILIENT)
    options.realm = realm['id']
    receipt = json.loads((DATA/'ssl-site.json').read_text())
    status('gateway_verified')
    try:
        if browser:
            from browser_auth import authenticate
            def launch(url):
                handler = request('browser', '', url=url)
                if SYSTEM.name == 'windows':
                    # The browser executable the app opened, as an absolute path.
                    if not re.fullmatch(r'[A-Za-z]:\\[^<>"|?*\n]+\.exe', handler, re.I):
                        raise Refused('BROWSER_OPEN_FAILED')
                elif not handler.startswith('/') or not handler.endswith('.app'):
                    raise Refused('BROWSER_OPEN_FAILED')
                return handler
            username = authenticate(session, realm, receipt['site'], address, context, launch, status)
            # Only the typed, successfully authenticated CCC username is eligible.
            # Keep identity out of diagnostics, stderr and the public status file.
            print(json.dumps({'identity':username, 'site':receipt['site'],
                              'pin':receipt['ca_sha256'], 'realm':realm['id']}), flush=True)
        else:
            # Supply the explicit UserPass username. Prompt strings and subsequent
            # challenges never determine which value can be remembered.
            options.user = request('username', 'Логин', site=receipt['site'],
                                   pin=receipt['ca_sha256'], realm=realm['id'], transport=transport)
            if not options.user.strip():
                raise Refused('USERNAME_REQUIRED')
            ui.ask = FactorRequests(realm, options.user, transport)
            if transport == 'ipsec':
                snapshot = gateway_snapshot(utils, cfg, address)
                run_ipsec(address, snapshot, options.user, realm['id'], utils, cfg,
                          PacketVNA(), ui.ask, status, STATE)
                return
            try:
                session.init()
            except auth.AuthenticationRejected:
                # The gateway's own reason, as words from a fixed list (sign_in_log).
                STATE.update(sign_in_log.refusal())
                raise Refused('AUTHENTICATION_REJECTED') from None
        status('authenticated')
        session.auth_obj.login=session.auth_obj.pwd=None
        status('ranges_request')
        ranges=utils.get_ranges(session.auth_obj.url,session.auth_obj.sid)
        status('ranges_received')
        close_control()
        run_loop(dataplane(session,address,context,client,ranges))
    except BaseException:
        STATE.setdefault('failure_stage', STATE.get('stage'))
        raise
    finally:
        if session.auth_obj and session.auth_obj.sid:
            try: session.close()
            except Exception: pass
        close_control()
if __name__=='__main__':
    try:
        main()
        status('disconnected')
    except BaseException as error:
        if not isinstance(error, Refused):
            trace('error_place', error=type(error).__name__, errno=getattr(error, 'errno', None), where=error_place(error))
        cause = error.__cause__ if isinstance(error.__cause__, socket.gaierror) else error
        status('failed',code=str(error) if isinstance(error,Refused) else type(error).__name__,errno=getattr(cause,'errno',None),failed_phase=STATE.get('failure_stage',STATE.get('stage')),
               server_code=STATE.get('server_code'), server_words=STATE.get('server_words'))
        sys.exit(1)
