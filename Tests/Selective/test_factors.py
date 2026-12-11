"""Synthetic wire exchange. Only the HTTP boundary and the human are replaced."""
import contextlib, io, json, os, sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
sys.path.append(str(Path(__file__).resolve().parents[2] / 'ThirdParty'))
import session
from ipsec_session import bridge_capabilities
from cpyvpn import auth, utils
from cpyvpn.cfg import CPRR

otp, password = 'OTP from your Indeed', 'Domain password'
radius = 'User FIXTURE authenticated by Radius authentication'
def profile(labels):
    return dict(id='test', show_realm='1', factors={
        str(i):dict(factor_type='password', custom_display_labels=dict(password=v))
        for i,v in enumerate(labels)})

def challenge(text, **extra):
    return dict(authn_status='continue', prompt=auth.enc(text), is_authenticated='false', **extra)

done = dict(authn_status='done', is_authenticated='true', active_key=auth.enc('fixture-only'),
            active_key_timeout='60',session_id='final')
denied = dict(authn_status='done', is_authenticated='false', error_message=auth.enc('fixture-denied'))

transcripts = []
def exchange(responses, expected, labels=(otp,password), failure=None, cancel=False):
    wire = []
    questions, sent, observations = [], [], io.StringIO()
    realm = profile(labels)
    hello = dict(login_options_data=dict(login_options_list={'0':realm}))
    def http(url, data, **kwargs):
        packet = CPRR(data)
        kind = packet.find('RequestHeader')['type']
        body = packet.find('RequestData')
        if kind == 'ClientHello':
            rd = hello
        else:
            if not sent:
                assert kind == 'UserPass' and body['selectedLoginOption'] == 'test'
                sent.append(auth.dec(body['password']))
            else:
                assert kind == 'MultiChallange' and body['auth_session_id'] == 'transaction'+str(len(sent))
                sent.append(auth.dec(body['user_input']))
            rd = responses[len(sent)-1]
            if isinstance(rd,Exception): raise rd
            rd = dict(rd)
            rd.setdefault('session_id','transaction'+str(len(sent)))
        return CPRR({'CCCserverResponse':dict(ResponseHeader=dict(return_code='600'),ResponseData=rd)}).serialize()
    def answer(kind, prompt, factor, indeed, retry):
        assert kind == 'secret'
        wire.append(dict(request=kind, prompt=prompt, factor=factor, indeed=indeed, retry=retry))
        questions.append(factor)
        if cancel and len(questions)>1: raise session.Refused('INPUT_CANCELLED')
        return 'manual-fixture'
    opts = SimpleNamespace(server='gateway.invalid',mode='a',realm='test',ct='TRAC',os='Darwin',
                           user='fixture',nocert=False)
    with patch.object(auth.ssl_ctx,'check_ssl_mode'), patch.object(utils,'do_https_request',http), \
         patch.object(session,'request',answer), patch.dict(os.environ,CVR_MFA_DIAGNOSTICS='1'), \
         contextlib.redirect_stdout(observations):
        ui = session.PrivateUI()
        client = auth.SNXAuth(opts,ui)
        ui.ask = session.FactorRequests(client.gw_info.realms[0],opts.user,'ssl')
        try: client.init()
        except Exception as exc:
            if not failure or type(exc) is not failure: raise
            if cancel: assert str(exc)=='INPUT_CANCELLED'
        else: assert not failure and client.cookie == 'fixture-only'
    assert questions == expected, questions
    assert sent == ['manual-fixture'] * len(sent)
    transcripts.append(wire)
    assert len(sent)==len(responses)
    for line in observations.getvalue().splitlines():
        event = json.loads(line)
        assert list(event)==['transport_event'] and event['transport_event'].startswith('mfa_')
    for text in ('fixture','FIXTURE','transaction','password:',auth.enc(radius),'masked-value'):
        assert text not in observations.getvalue()

exchange([challenge(radius),done],['otp','password'])
exchange([challenge(otp),challenge(radius),done],['otp','otp_retry','password'])
exchange([challenge('password:'),challenge(radius),done],['otp','ambiguous_after_otp','password'])
# Explicit state disambiguates two otherwise identical prompts.
exchange([challenge('password:',authentication_state='failed_attempt'),
          challenge('password:',authentication_state='failed_attempt'),
          challenge('password:',authentication_state='new_factor'), done],
         ['otp','otp_retry','otp_retry','password'])
# The Mac observed generic continue twice; only the second included an error.
# Extra field names and values here are deliberately synthetic.
generic = dict(authn_status='continue',prompt=auth.enc('password:'),unlisted_fixture='masked-value')
again = dict(generic,error_message=auth.enc('fixture-error'))
exchange([generic,again,again,challenge(radius),done],
         ['otp','ambiguous_after_otp','ambiguous_after_otp','ambiguous_after_otp','password'])
assert [q['retry'] for q in transcripts[-1]] == [False,False,True,True,False]
exchange([challenge('password:'),challenge('password:',authentication_state='new_factor'),denied],
         ['otp','ambiguous_after_otp','ambiguous_after_otp'],failure=auth.AuthenticationRejected)
exchange([challenge('password:'),challenge(otp),challenge(radius),done],
         ['otp','ambiguous_after_otp','otp_retry','password'])
exchange([generic,again,denied],['otp','ambiguous_after_otp','ambiguous_after_otp'],failure=auth.AuthenticationRejected)
exchange([challenge('password:',authentication_state='failed_attempt'),denied],
         ['otp','otp_retry'],failure=auth.AuthenticationRejected)
exchange([challenge(radius),challenge('password:',authentication_state='failed_attempt'),done],['otp','password','password'])
exchange([challenge(radius),denied],['otp','password'],failure=auth.AuthenticationRejected)
exchange([challenge(radius)],['otp','password'],failure=session.Refused,cancel=True)
exchange([TimeoutError()],['otp'],failure=TimeoutError)
exchange([dict(is_authenticated='false')],['otp'],failure=Exception)
for invalid in [challenge('Recovery challenge'),challenge(''),challenge(radius.replace('FIXTURE','other')),
                challenge(radius,username='masked-value'),challenge(radius,error_code='1'),
                challenge(radius,authentication_state='failed_attempt'),challenge(radius,factor_id='masked-value'),
                challenge('password:',authentication_state='new_factor',username='other'),
                challenge(otp,authentication_state='new_factor')]:
    exchange([invalid,done],['otp','unknown'])
for key in ('CPSC_NTLM_ENTER_PASSWORD','CPSC_WIN_ENTER_PASS'):
    exchange([challenge('password:',prompt_id=auth.enc(key)),done],['otp','password'])
    assert transcripts[-1][1]['prompt'] == key
exchange([challenge('password:',prompt_id='CPSC_DID_OTP_REQUIRED'),done],['otp','otp_retry'])
exchange([challenge('password:',prompt_id='CPSC_RADIUS_ENTER_PASSWORD'),done],['otp','ambiguous_after_otp'])
assert auth.ccc_message_id('CPSC_UNLISTED_PRIVATE') == 'other'
assert auth.ccc_message_id(auth.enc('private-value')) == 'other'
exchange([challenge(otp),done],['password','otp'],labels=(password,otp))
exchange([challenge(password),done],['unknown','unknown'],labels=('Password','Password'))
snapshot = CPRR({'CCCserverResponse':dict(ResponseData=dict(login_options_list={'0':profile((otp,password))}))})
assert password not in bridge_capabilities(snapshot) and password in snapshot.serialize()
ike = session.FactorRequests(profile((otp,password)),'fixture','ipsec')
with patch.object(session, 'request', lambda kind,prompt,**fields: fields['factor']):
    assert [ike('challenge', text) for text in [otp,'password:',otp,password]] == ['otp','unknown','otp','password']
# Observed SSL continue after Indeed, including absent authentication state.
internal_id = 'CPSC_INTERNAL_ENTER_PASSWORD'
internal = dict(authn_status='continue',prompt=auth.enc('password:'),prompt_id=internal_id,error_id='',error_message='')
exchange([internal,done],['otp','password'])
internal_login = transcripts[-1]
assert internal_login[-1]['prompt'] == internal_id
internal_retry = dict(internal,prompt_id=auth.enc(internal_id),error_message=auth.enc('fixture-error'))
exchange([internal,internal_retry,done],['otp','password','password'])
internal_reentry = transcripts[-1]
assert internal_reentry[-1]['retry'] and internal_reentry[-1]['prompt'] == internal_id
exchange([internal,done],['otp','ambiguous_after_otp'],labels=('OTP',password))
exchange([dict(internal,username='other'),done],['otp','unknown'])
exchange([dict(internal,authentication_state='failed_attempt'),done],['otp','unknown'])
if len(sys.argv) == 3:
    # Input to Tests/Menu. Contains only static, synthetic challenges.
    Path(sys.argv[2]).write_text(json.dumps(transcripts[:5] + [internal_login, internal_reentry]))
print('PASS CCC ClientHello, UserPass, MultiChallange, retry, ambiguity, cancellation, denial, timeout, diagnostics, IKE label isolation')
