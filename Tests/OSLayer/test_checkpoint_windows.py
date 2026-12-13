"""Rules for the Windows Check Point trust source. Pure parts run on any OS."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'Backend'))
import checkpoint_windows as cw  # noqa: E402
from trust import Refused, fingerprint  # noqa: E402

WORDS = 'ABE ACE ACT ADD AGO AID AIM AIR ALL ALP AND ANT'
OTHER = 'BAD BAG BAH BAM BAN BAR BAT BAY BED BEE BEG BEN'


class Fingerprints(unittest.TestCase):
    def test_one_value_with_one_or_more_fingerprints(self):
        self.assertEqual(cw.parse_fingerprints([WORDS]), [WORDS])
        self.assertEqual(cw.parse_fingerprints([WORDS + ';' + OTHER]), [WORDS, OTHER])
        self.assertEqual(cw.parse_fingerprints(['  ' + WORDS.replace(' ', '  ') + ' ']), [WORDS])

    def test_missing_duplicate_or_damaged_values_are_refused(self):
        for values, code in (([], 'OFFICIAL_PIN_MISSING'), ([WORDS, WORDS], 'OFFICIAL_PIN_MISMATCH'),
                             ([WORDS + ';'], 'OFFICIAL_PIN_MISMATCH'), (['ABE ACE'], 'OFFICIAL_PIN_MISMATCH'),
                             ([WORDS.lower()], 'OFFICIAL_PIN_MISMATCH')):
            with self.subTest(values=values), self.assertRaises(Refused) as raised:
                cw.parse_fingerprints(values)
            self.assertEqual(str(raised.exception), code)

    def test_fingerprint_format_matches_what_trust_computes(self):
        cw.parse_fingerprints([fingerprint(b'any certificate')])


class Signer(unittest.TestCase):
    def test_only_check_point_as_organization(self):
        good = 'CN=Check Point Software Technologies Ltd., O=Check Point Software Technologies Ltd., L=Tel Aviv, C=IL'
        self.assertTrue(cw.SIGNER.search(good))
        self.assertTrue(cw.SIGNER.search('O="Check Point Software Technologies Ltd.", C=IL'))
        self.assertFalse(cw.SIGNER.search('CN=Check Point Software Technologies Ltd., O=Someone Else, C=IL'))
        self.assertFalse(cw.SIGNER.search('O=Not Check Point Software Technologies Ltd., C=IL'))


class Locate(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        cw._verified.clear()

    def install(self, folder):
        path = self.root / folder / 'trac.exe'
        path.parent.mkdir(parents=True)
        path.write_bytes(b'MZ')
        return path

    def test_exactly_one_signed_client(self):
        path = self.install('CheckPoint/Endpoint Connect')
        with mock.patch.object(cw, 'program_files', return_value=[self.root]), \
                mock.patch.object(cw, 'signature', return_value=('Valid', 'O=Check Point Software Technologies Ltd.')) as check:
            self.assertEqual(cw.trac(), path)
            self.assertEqual(cw.trac(), path)
        check.assert_called_once()

    def test_missing_two_or_unsigned_clients_are_refused(self):
        with mock.patch.object(cw, 'program_files', return_value=[self.root]):
            with self.assertRaises(Refused) as raised:
                cw.trac()
            self.assertEqual(str(raised.exception), 'OFFICIAL_CLIENT_MISSING')
            self.install('CheckPoint/Endpoint Connect')
            for status, subject in (('NotSigned', ''), ('Valid', 'O=Other Ltd.'), ('HashMismatch', 'O=Check Point Software Technologies Ltd.')):
                with self.subTest(status=status), mock.patch.object(cw, 'signature', return_value=(status, subject)), \
                        self.assertRaises(Refused) as raised:
                    cw.trac()
                self.assertEqual(str(raised.exception), 'OFFICIAL_SIGNATURE_INVALID')
            self.install('CheckPoint/Endpoint Security/Endpoint Connect')
            with self.assertRaises(Refused) as raised:
                cw.trac()
            self.assertEqual(str(raised.exception), 'OFFICIAL_CLIENT_AMBIGUOUS')


@unittest.skipUnless(sys.platform == 'win32', 'Windows only')
class WindowsMachine(unittest.TestCase):
    def test_program_files_come_from_the_registry(self):
        folders = cw.program_files()
        self.assertTrue(folders and all(folder.is_dir() for folder in folders))

    def test_signature_reads_a_signed_system_file(self):
        status, subject = cw.signature(cw.system_root() / 'System32/WindowsPowerShell/v1.0/powershell.exe')
        self.assertEqual(status, 'Valid')
        self.assertIn('Microsoft', subject)

    def test_a_hung_tool_and_its_children_end_at_the_limit(self):
        import subprocess
        import time
        # The child starts a grandchild that keeps the output pipes open and sleeps.
        child = ('import subprocess, sys, time; '
                 'subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"]); time.sleep(120)')
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            cw.bounded([sys.executable, '-c', child], timeout=2)
        self.assertLess(time.monotonic() - started, 20)

    def test_bounded_returns_what_the_tool_printed(self):
        result = cw.bounded([sys.executable, '-c', 'print("ok")'], timeout=30)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, b'ok'))

    def test_no_official_client_on_a_clean_machine(self):
        with self.assertRaises(Refused):
            cw.trac()


if __name__ == '__main__':
    unittest.main()
