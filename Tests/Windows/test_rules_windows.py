"""«Доступы» engine side on Windows: Backend/rules_windows.py. Runs on any OS."""
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'Backend'), str(ROOT / 'Backend/Selective')]
import rules_windows  # noqa: E402


PROFILE = {'version': 2, 'sites': [{'domain': 'corp.example', 'scope': 'tree', 'tcp': '*'}],
           'beforeLogin': ['vpn.example'], 'ports': [443]}


class RulesTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.data = Path(self.folder.name)
        # Cleanups run last first: leave the folder before Windows is asked to delete it.
        self.addCleanup(self.folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        patcher = mock.patch.object(rules_windows, 'DATA', self.data)
        patcher.start()
        self.addCleanup(patcher.stop)
        (self.data / 'ssl-site.json').write_text(json.dumps({'site': 'vpn.example'}))

    def draft(self, profile):
        path = self.data / 'draft.json'
        path.write_text(json.dumps(profile))
        return str(path)

    def test_save_validates_writes_and_keeps_the_previous_profile(self):
        self.assertEqual(rules_windows.save(self.draft(PROFILE)), 'Список сохранён. Новые правила применены.')
        first = (self.data / 'work-sites.json').read_bytes()
        changed = dict(PROFILE, sites=[{'domain': 'other.example', 'scope': 'exact', 'tcp': [22], 'alias': 'other'}])
        rules_windows.save(self.draft(changed))
        self.assertEqual(json.loads((self.data / 'work-sites.json').read_bytes())['sites'][0]['domain'], 'other.example')
        self.assertEqual((self.data / 'previous-work-sites.json').read_bytes(), first)

    def test_gateway_covered_by_a_rule_must_be_listed_before_login(self):
        bad = dict(PROFILE, beforeLogin=[], sites=[{'domain': 'vpn.example', 'scope': 'exact'}])
        with self.assertRaises(rules_windows.Conflict) as raised:
            rules_windows.save(self.draft(bad))
        self.assertIn('шлюза', str(raised.exception))
        self.assertFalse((self.data / 'work-sites.json').exists())

    def test_a_slow_or_broken_check_point_does_not_block_saving(self):
        import subprocess
        import trust
        (self.data / 'ssl-site.json').unlink()
        for failure in (subprocess.TimeoutExpired('powershell.exe', 30), OSError('no service'), trust.Refused('OFFICIAL_CLIENT_MISSING')):
            with mock.patch.object(trust, 'official_info', side_effect=failure):
                self.assertEqual(rules_windows.save(self.draft(PROFILE)), 'Список сохранён. Новые правила применены.')

    def test_check_point_gateway_is_checked_when_it_answers(self):
        import trust
        (self.data / 'ssl-site.json').unlink()
        covered = dict(PROFILE, sites=[{'domain': 'example', 'scope': 'tree'}], beforeLogin=[])
        with mock.patch.object(trust, 'official_info', return_value=('vpn.example', '192.0.2.1', 'Idle')):
            with self.assertRaises(rules_windows.Conflict):
                rules_windows.save(self.draft(covered))

    def test_invalid_profile_is_refused_with_a_message(self):
        bad = dict(PROFILE, sites=[{'domain': 'git.example', 'scope': 'exact', 'alias': 'other'}])
        with self.assertRaises(rules_windows.Conflict) as raised:
            rules_windows.save(self.draft(bad))
        self.assertTrue(str(raised.exception).startswith('Не сохранено: '))

    def test_preview_parses_lines_without_a_profile(self):
        request = {'text': 'https://jira.corp.example/browse/X-1\nssh://git@git.corp.example\nbad name\n', 'suffixes': []}
        with mock.patch.object(sys, 'stdin', io.StringIO(json.dumps(request))):
            result = rules_windows.preview()
        rows = result['rows']
        self.assertEqual((rows[0]['host'], rows[0]['port']), ('jira.corp.example', 443))
        self.assertEqual((rows[1]['host'], rows[1]['port'], rows[1]['scheme']), ('git.corp.example', 22, 'ssh'))
        self.assertIn('error', rows[2])


if __name__ == '__main__':
    unittest.main()
