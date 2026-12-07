"""Controlled MFA transcripts only. No live login or saved credentials."""
import sys
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
sys.path.append(str(Path(__file__).resolve().parents[2] / "ThirdParty"))
import session
from ipsec_session import independent_prompt
from cpyvpn import auth

def realm(*labels):
    return {'factors':{str(i):{'factor_type':'password','custom_display_labels':{'password':v}}
                       for i,v in enumerate(labels)}}

otp, password = 'OTP from your Indeed', 'Domain password'
radius = 'User FIXTURE authenticated by Radius authentication'
def transcript(labels, questions, transport='ssl'):
    flow = session.FactorRequests(realm(*labels), 'fixture', transport)
    with patch.object(session, 'request', side_effect=lambda kind,prompt,factor:factor):
        return [flow('secret',x) for x in questions]

assert transcript([otp,password],[otp,radius]) == ['otp','password']
assert transcript([otp,password],[otp,otp,password]) == ['otp','otp_retry','password']
assert transcript([otp,password],[otp,'password:',radius]) == ['otp','ambiguous_after_otp','password']
for repeat in (otp, 'password:'):
    flow = session.FactorRequests(realm(otp,password), 'fixture', 'ssl')
    with patch.object(session, 'request', return_value='fixture') as send:
        flow('secret',otp)
        flow('secret',repeat)
        try: flow('secret',repeat)
        except session.Refused as exc: assert str(exc) == 'MFA_REPEAT_STOPPED'
        else: raise AssertionError('continued repeated challenge')
        assert send.call_count == 2
assert transcript(['OTP',password],['OTP','Password:']) == ['otp','unknown']
assert transcript([otp,password],[otp,'Recovery code',password]) == ['otp','unknown','unknown']
assert transcript([otp,password],[otp,radius.replace('FIXTURE','OTHER')]) == ['otp','unknown']
assert transcript([password,otp],[password,otp]) == ['password','otp']
assert transcript([password,otp],[password,password]) == ['password','unknown']
assert transcript([otp,password],[otp,radius],'ipsec') == ['otp','unknown']
assert transcript([otp,password],[otp,password],'ipsec') == ['otp','password']
assert transcript(['Password','Password'],[otp,password]) == ['unknown','unknown']
snap = SimpleNamespace(find=lambda key:{'0':realm(otp,password)})
assert not independent_prompt(snap,password) and independent_prompt(snap,'Enter your account password')
assert not independent_prompt(None,password)
with patch.object(auth.utils,'do_ccc_request') as send:
    send.return_value.find.return_value={'authn_status':'failed','is_authenticated':'false'}
    try: auth.AuthHelper(('TRAC','Darwin'))._extract_ac('fixture','')
    except auth.AuthenticationRejected: pass
    else: raise AssertionError('missing rejection signal')
    send.side_effect=TimeoutError()
    try: auth.AuthHelper(('TRAC','Darwin'))._extract_ac('fixture','')
    except TimeoutError: pass
    else: raise AssertionError('misclassified timeout')
print('PASS explicit factors, repeated OTP/password, reversed order, unknown, RADIUS, IPsec fallback, refusal and timeout')
