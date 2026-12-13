"""The sign-in exchange with the gateway, observed from outside cpyvpn.

cpyvpn/auth.py stays as it is: this module wraps utils.do_ccc_request and reads the
UserPass and MultiChallange requests and their replies. Only shapes and fixed words
are written: the length and character kinds of the login, whether a code is digits,
the gateway's status, numeric error code and the words of its message that are on
the fixed list in gateway_disconnect. A login, code or password never leaves here.

refusal() keeps the last refused reply, so a rejected sign-in can show the gateway's
own reason.
"""
import re
import sys

SIGN_IN = ('UserPass', 'MultiChallange')
_refusal = {}


def emit(event, **fields):
    for name in ('engine_log', 'connection_trace'):
        module = sys.modules.get(name)
        if module is not None:
            module.emit(event, **fields)


def shape(value):
    """What was sent, without the value: length, character kinds and stray spaces."""
    if not isinstance(value, str):
        return None
    return {'length': len(value), 'upper': sum(c.isupper() for c in value),
            'lower': sum(c.islower() for c in value), 'digits': sum(c.isdigit() for c in value),
            'other': sum(not c.isalnum() for c in value), 'outer_space': value != value.strip(),
            'non_ascii': any(ord(c) > 127 for c in value)}


def secret_shape(value):
    """Of a code or password only what cannot help guess it; the length only for a code of digits."""
    if not isinstance(value, str):
        return None
    digits = value.isdigit()
    return {'empty': not value, 'all_digits': digits, 'length': len(value) if digits else None,
            'outer_space': value != value.strip(), 'non_ascii': any(ord(c) > 127 for c in value)}


def refusal():
    """server_code and server_words of the last refused sign-in reply."""
    return dict(_refusal)


def _decoded(auth, value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return auth.dec(value)
    except ValueError:
        return None


def _request(data, auth, cfg, utils):
    """The request type, after writing its shapes; None for anything but a sign-in."""
    try:
        request = cfg.CPRR(utils.as_text(data))
        kind = request.find('RequestHeader').get('type')
        fields = request.find('RequestData')
    except Exception:
        return None
    if kind not in SIGN_IN or fields is None:
        return None
    if kind == 'UserPass':
        _refusal.clear()
        option = fields.get('selectedLoginOption')
        emit('auth_request', type=kind,
             login_option=option if isinstance(option, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', option) else None,
             login=shape(_decoded(auth, fields.get('username'))),
             secret=secret_shape(_decoded(auth, fields.get('password'))))
    else:
        emit('auth_request', type=kind, secret=secret_shape(_decoded(auth, fields.get('user_input'))))
    return kind


def _reply(reply, auth):
    from gateway_disconnect import diagnostic_words, AUTHENTICATION_WORDS
    fields = reply.find('ResponseData') or {}
    message = fields.get('error_message') or ''
    message = _decoded(auth, message) if message else fields.get('error_msg', '')
    code = fields.get('error_code', '')
    code = int(code) if isinstance(code, str) and re.fullmatch(r'-?\d{1,9}', code) else None
    words = diagnostic_words(message, AUTHENTICATION_WORDS)
    status, authenticated = fields.get('authn_status'), fields.get('is_authenticated')
    emit('gateway_auth_reply', authn_status=status, is_authenticated=authenticated, error_code=code,
         words=words, has_prompt=bool(fields.get('prompt')), has_active_key=bool(fields.get('active_key')))
    if status in ('failed', 'denied') or (status == 'done' and authenticated == 'false'):
        _refusal.update(server_code=code, server_words=words)


def install(utils, auth, cfg):
    """Wraps utils.do_ccc_request once; auth.py calls it through the module, so it sees every exchange."""
    original = utils.do_ccc_request
    if getattr(original, 'sign_in_log', False):
        return

    def observed(url, data=None, *args, **kwargs):
        try:
            kind = _request(data, auth, cfg, utils) if data else None
        except Exception:
            kind = None
        reply = original(url, data, *args, **kwargs)
        if kind:
            try:
                _reply(reply, auth)
            except Exception:
                pass  # The log never stops a sign-in.
        return reply
    observed.sign_in_log = True
    utils.do_ccc_request = observed
