"""sign_in_log watches cpyvpn's sign-in from outside: shapes and the gateway's reason, no values."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'Backend'), str(ROOT / 'ThirdParty')]

from cpyvpn import auth, cfg, utils  # noqa: E402
import sign_in_log  # noqa: E402


class Log:
    lines = []

    @classmethod
    def emit(cls, event, **fields):
        cls.lines.append((event, fields))


def reply(**data):
    return cfg.CPRR({'CCCserverResponse': {'ResponseHeader': {'return_code': '600'}, 'ResponseData': data}})


class SignInLog(unittest.TestCase):
    def setUp(self):
        Log.lines.clear()
        sys.modules['engine_log'] = Log
        self.original = utils.do_ccc_request

    def tearDown(self):
        utils.do_ccc_request = self.original
        sys.modules.pop('engine_log', None)

    def sign_in(self, last):
        def gateway(url, data=None, *args, **kwargs):
            kind = cfg.CPRR(utils.as_text(data)).find('RequestHeader').get('type')
            return reply(authn_status='continue', prompt=auth.enc('password:'), session_id='s') if kind == 'UserPass' else last
        utils.do_ccc_request = gateway
        sign_in_log.install(utils, auth, cfg)

        class Ui:
            def ask_pwd(self, prompt):
                return prompt

            def wait_input(self, questions):
                return ['Pa ss w0rd']
        helper = auth.AuthHelper(('TRAC', 'Windows'), {'id': 'vpn_example'}, login='U_A1BCD', pwd='123456',
                                 url='https://gateway.example', ui=Ui())
        return helper.do_login()

    def test_refusal_keeps_the_gateway_reason_and_no_values(self):
        refused = reply(authn_status='failed', error_code='101',
                        error_message=auth.enc('Wrong password, try again for user ivanov'))
        with self.assertRaises(auth.AuthenticationRejected):
            self.sign_in(refused)
        self.assertEqual(sign_in_log.refusal(), {'server_code': 101,
                                                 'server_words': ['wrong', 'password', 'try', 'again', 'for', 'user']})
        kinds = [(event, fields.get('type') or fields.get('authn_status')) for event, fields in Log.lines]
        self.assertEqual(kinds, [('auth_request', 'UserPass'), ('gateway_auth_reply', 'continue'),
                                 ('auth_request', 'MultiChallange'), ('gateway_auth_reply', 'failed')])
        self.assertEqual(Log.lines[0][1]['login']['length'], 7)
        self.assertEqual(Log.lines[0][1]['secret']['length'], 6)
        self.assertIsNone(Log.lines[2][1]['secret']['length'])
        text = repr(Log.lines)
        for value in ('U_A1BCD', '123456', 'Pa ss w0rd', 'ivanov'):
            self.assertNotIn(value, text)

    def test_success_leaves_no_refusal(self):
        done = reply(authn_status='done', is_authenticated='true', active_key=auth.enc('key'),
                     active_key_timeout='60', session_id='s')
        self.assertEqual(self.sign_in(done), 'key')
        self.assertEqual(sign_in_log.refusal(), {})

    def test_installed_once(self):
        sign_in_log.install(utils, auth, cfg)
        first = utils.do_ccc_request
        sign_in_log.install(utils, auth, cfg)
        self.assertIs(utils.do_ccc_request, first)


if __name__ == '__main__':
    unittest.main()
