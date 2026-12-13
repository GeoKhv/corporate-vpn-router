"""The official Check Point client on Windows as a source of trust.

The macOS build trusts the signed trac binary and the client's accepted CA
fingerprints in HKLM_registry.data. On Windows the same facts come from:

- trac.exe under Program Files, with a valid Authenticode signature by
  Check Point Software Technologies. Program Files and HKLM are writable by
  administrators only, as /Library is by root on macOS.
- HKLM\\SOFTWARE\\WOW6432Node\\CheckPoint\\accepted_cn\\<CN>, value
  "--Fingerprint--": the words the user accepted in the official client.
  After a certificate renewal the client may keep several, separated by ";".

Anything unexpected is refused; nothing here weakens the macOS checks.
"""
import json
import os
import re
import subprocess
import socket
import ssl
from pathlib import Path

from trust import Refused

SIGNER = re.compile(r'(?:^|,\s*)O="?Check Point Software Technologies Ltd\.?"?(?:,|$)')
CLIENT_FOLDERS = (
    Path('CheckPoint/Endpoint Connect'),                       # Remote Access VPN client
    Path('CheckPoint/Endpoint Security/Endpoint Connect'),     # Endpoint Security full suite
)
ACCEPTED_KEY = r'SOFTWARE\CheckPoint\accepted_cn'
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
_verified = {}


def _machine_value(path, name):
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        value, kind = winreg.QueryValueEx(key, name)
    if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) or not value:
        raise OSError(name)
    return value


def program_files():
    """Both Program Files folders, from HKLM rather than the inherited environment."""
    folders = []
    for name in ('ProgramFilesDir (x86)', 'ProgramFilesDir'):
        try:
            folders.append(Path(_machine_value(r'SOFTWARE\Microsoft\Windows\CurrentVersion', name)))
        except OSError:
            pass
    return list(dict.fromkeys(folders))


def system_root():
    return Path(_machine_value(r'SOFTWARE\Microsoft\Windows NT\CurrentVersion', 'SystemRoot'))


def bounded(command, timeout, env=None):
    """subprocess.run with a hard bound: on timeout the whole process tree is ended.

    subprocess.run kills only the direct child and then waits for its pipes without a
    limit, which never returns if a grandchild inherited them.
    """
    import sys
    import time
    name = Path(command[0]).name
    if name.lower() == 'powershell.exe':
        name = 'signature check'
    elif len(command) > 1:
        name += ' ' + command[1]
    started = time.monotonic()
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=env, creationflags=NO_WINDOW)
    try:
        out, err = process.communicate(timeout=timeout)
        # Timings only, for the journal: no output of the tool.
        print('check point: %s %.1f s, exit %s' % (name, time.monotonic() - started, process.returncode),
              file=sys.stderr, flush=True)
    except subprocess.TimeoutExpired:
        print('check point: %s timed out after %d s' % (name, timeout), file=sys.stderr, flush=True)
        taskkill = system_root() / 'System32/taskkill.exe'
        try:
            subprocess.run([str(taskkill), '/T', '/F', '/PID', str(process.pid)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, creationflags=NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            pass
        process.kill()
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        raise subprocess.TimeoutExpired(command, timeout) from None
    return subprocess.CompletedProcess(command, process.returncode, out, err)


def signature(path):
    """Authenticode status and signer subject, as Windows itself reports them."""
    shell = system_root() / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    script = ('$s = Get-AuthenticodeSignature -LiteralPath $env:CVR_SIGNED_FILE; '
              '[pscustomobject]@{status = [string]$s.Status; subject = [string]$s.SignerCertificate.Subject} '
              '| ConvertTo-Json -Compress')
    # A PSModulePath inherited from PowerShell 7 hides the built-in Security module of 5.1.
    env = {key: value for key, value in os.environ.items() if key.upper() != 'PSMODULEPATH'}
    env['CVR_SIGNED_FILE'] = str(path)
    try:
        result = bounded([str(shell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                          '-Command', script], timeout=30, env=env)
        report = json.loads(result.stdout.decode('utf-8', 'replace').strip())
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None, ''
    return report.get('status'), report.get('subject') or ''


def trac():
    """The one installed trac.exe, verified as signed by Check Point."""
    found = [folder / name / 'trac.exe' for folder in program_files() for name in CLIENT_FOLDERS]
    found = [path for path in found if path.is_file()]
    if not found:
        raise Refused('OFFICIAL_CLIENT_MISSING')
    if len(found) != 1:
        raise Refused('OFFICIAL_CLIENT_AMBIGUOUS')
    path = found[0]
    meta = path.stat()
    stamp = (meta.st_size, meta.st_mtime_ns)
    if _verified.get(path) != stamp:
        status, subject = signature(path)
        if status != 'Valid' or not SIGNER.search(subject):
            raise Refused('OFFICIAL_SIGNATURE_INVALID')
        _verified[path] = stamp
    return path


def run_trac(*arguments, timeout):
    return bounded([str(trac()), *arguments], timeout=timeout)


def accepted_fingerprints(cn):
    """Fingerprint word lists the official client accepted for this exact CN."""
    import winreg
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ACCEPTED_KEY, 0,
                              winreg.KEY_READ | winreg.KEY_WOW64_32KEY)
    except OSError:
        raise Refused('OFFICIAL_PIN_MISSING') from None
    matches = []
    with root:
        index = 0
        while True:
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            if name.casefold() != cn.casefold():
                continue
            try:
                with winreg.OpenKey(root, name) as entry:
                    value, kind = winreg.QueryValueEx(entry, '--Fingerprint--')
            except OSError:
                raise Refused('OFFICIAL_PIN_MISMATCH') from None
            if kind != winreg.REG_SZ or not isinstance(value, str):
                raise Refused('OFFICIAL_PIN_MISMATCH')
            matches.append(value)
    return parse_fingerprints(matches)


def parse_fingerprints(values):
    """The registry values found for one CN, as lists of twelve fingerprint words."""
    if not values:
        raise Refused('OFFICIAL_PIN_MISSING')
    if len(values) != 1:
        raise Refused('OFFICIAL_PIN_MISMATCH')
    words = [' '.join(item.split()) for item in values[0].split(';')]
    # A partly readable value is not evidence: every item must be twelve upper-case words.
    if not all(re.fullmatch(r'[A-Z]+(?: [A-Z]+){11}', item) for item in words):
        raise Refused('OFFICIAL_PIN_MISMATCH')
    return words


def installed():
    """Whether the official client is installed; a signature or registry problem is reported later."""
    try:
        trac()
    except Refused as error:
        if str(error) == 'OFFICIAL_CLIENT_MISSING':
            return False
    return True


def presented_chain(ip, host):
    """The chain exactly as the gateway sends it, like openssl s_client -showcerts.

    Windows has no openssl binary. Certificate inventory only: the handshake is
    not trusted here and no application data is sent; anchor() verifies below.
    """
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname=False
    context.verify_mode=ssl.CERT_NONE
    try:
        with socket.create_connection((ip,443),timeout=12) as raw, context.wrap_socket(raw,server_hostname=host) as tls:
            chain=tls.get_unverified_chain() or []
    except (OSError, ssl.SSLError):
        return []
    der=[c.public_bytes(ssl._ssl.ENCODING_DER) if hasattr(c,'public_bytes') else bytes(c) for c in chain]
    return [ssl.DER_cert_to_PEM_cert(item).strip().encode() for item in der]
