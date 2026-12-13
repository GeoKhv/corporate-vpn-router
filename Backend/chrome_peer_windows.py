"""Windows: the browser on the other end of a loopback request is the one Router opened, signed by its vendor."""
from pathlib import Path


# Windows: the browser the app opened and its Authenticode signer.
WINDOWS_BROWSERS = {'chrome.exe': 'Google LLC', 'msedge.exe': 'Microsoft Corporation'}


def signed_windows_peer(port, expected_browser):
    from oslayer.windows import loopback_connection_owner, process_image
    import checkpoint_windows
    if not expected_browser or expected_browser.name.lower() not in WINDOWS_BROWSERS:
        return False
    try:
        pid = loopback_connection_owner(port, 7779)
        path = process_image(pid) if pid else None
    except OSError:
        return False
    if not path or Path(path).resolve() != expected_browser.resolve():
        return False
    status, subject = checkpoint_windows.signature(Path(path))
    signer = WINDOWS_BROWSERS[expected_browser.name.lower()]
    organization = [part.strip().strip('"') for part in subject.split(',') if part.strip().startswith('O=')]
    return status == 'Valid' and organization == ['O=' + signer] and loopback_connection_owner(port, 7779) == pid
