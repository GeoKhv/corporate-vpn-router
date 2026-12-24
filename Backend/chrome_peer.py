"""Identify the macOS process on the other end of a live loopback callback."""
import ctypes
from dataclasses import dataclass
from pathlib import Path
import subprocess


@dataclass(frozen=True)
class BrowserPolicy:
    team_id: str
    executables: dict[str, str]  # bundle-relative path pattern -> signing identifier

    def requirement(self, browser, path):
        for pattern, identifier in self.executables.items():
            # An absolute pattern anchors the match at the selected app bundle.
            if path.match(str(browser / pattern)):
                return (f'anchor apple generic and certificate leaf[subject.OU] = "{self.team_id}" '
                        f'and identifier "{identifier}"')
        return None


def _chromium_helper(framework, name):
    return (f'Contents/Frameworks/{framework}.framework/Versions/*/Helpers/'
            f'{name}.app/Contents/MacOS/{name}')


# Add new browsers here. Only the framework version may vary. GPU helpers
# can share a signing identifier with the network helper, so name each one.
BROWSER_POLICIES = {
    Path('/Applications/Ardia.app'): BrowserPolicy(
        team_id='U5L5T3NGVV',
        executables={
            'Contents/MacOS/Ardia': 'com.ardia.browser',
            _chromium_helper('Chromium Framework', 'Chromium Helper'): 'com.ardia.browser.helper',
            _chromium_helper('Chromium Framework', 'Chromium Helper (Aperitif)'): 'com.ardia.browser.helper',
        },
    ),
}

# Preserve Chrome's existing support for installations outside /Applications.
CHROME_REQUIREMENT = ('anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV" and '
                      '(identifier "com.google.Chrome" or identifier "com.google.Chrome.helper")')


def signed_chrome_peer(port, expected_browser):
    # Called only for a browser request without a usable HTTPS Origin/Referer.
    # Resolve BOTH ends of the established socket, then verify the client code.
    policy = BROWSER_POLICIES.get(expected_browser)
    if policy is not None:
        if expected_browser.is_symlink():
            return False
    elif not expected_browser or expected_browser.name != 'Google Chrome.app':
        return False
    peer = 'n127.0.0.1:%d->127.0.0.1:7779' % port
    def owner():
        result = subprocess.run(['/usr/sbin/lsof','-nP','-a','-iTCP:7779','-sTCP:ESTABLISHED','-Fpn'],
                                capture_output=True, timeout=4)
        pid = None
        for line in result.stdout.decode().splitlines():
            if line.startswith('p') and line[1:].isdigit():
                pid = int(line[1:])
            if pid and line == peer:
                return pid
        return None
    pid = owner()
    if not pid:
        return False
    buf = ctypes.create_string_buffer(4096)
    if ctypes.CDLL('/usr/lib/libproc.dylib').proc_pidpath(pid, buf, len(buf)) <= 0:
        return False
    path = Path(buf.value.decode()).resolve()
    if not path.is_relative_to(expected_browser.resolve()):
        return False
    requirement = policy.requirement(expected_browser, path) if policy is not None else CHROME_REQUIREMENT
    if not requirement:
        return False
    verified = subprocess.run(['/usr/bin/codesign','--verify','--strict','-R='+requirement,str(path)],
                              capture_output=True,timeout=5)
    return verified.returncode == 0 and owner() == pid
