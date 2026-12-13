# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only check before the first login: does Router need one Check Point sign-in?

Only reads the signed official client's `trac info`, the bundled gateway
manifest and the saved binding. Never writes, connects or changes Check Point.
Prints one JSON object: {"state": ..., "code": ...}.

  ready       nothing to do: binding saved, bundled site, or a generic build
  sign_in     a site outside the bundle has no binding: sign in once in Check Point
  connected   that site is connected in Check Point: Router can bind it now
  missing     Check Point Endpoint Security is not installed
  attention   Check Point needs attention; `code` explains (gatewaySetupMessage)
"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import trust

QUIET = {'OFFICIAL_SITE_AMBIGUOUS', 'OFFICIAL_STATE_UNKNOWN', 'OFFICIAL_OTHER_SITE_ACTIVE'}


def installed():
    if trust.WINDOWS:
        import checkpoint_windows
        return checkpoint_windows.installed()
    return (trust.CP/'trac').exists()


def status():
    if not installed():
        return dict(state='missing')
    saved = (trust.DATA/'ssl-site.json').exists()
    try:
        output = trust.official_output()
        records = trust.official_records(output, trust.GatewayDNS())
        host = trust.choose_site_name({n: r.state for n, r in records.items()}, output)
        state = records[host].state
    except trust.Refused as error:
        code = str(error)
        if code == 'OFFICIAL_CONNECT_ASSIGNED_SITE':
            return dict(state='sign_in')
        # Several sites and none connected: only a sign-in tells which one is the user's.
        if code == 'OFFICIAL_SITE_AMBIGUOUS' and not saved:
            return dict(state='sign_in')
        # The connection flow already asks to choose a site or switch Check Point off.
        if code in QUIET:
            return dict(state='ready')
        return dict(state='attention', code=code)
    except Exception as error:
        return dict(state='attention', code=type(error).__name__)
    if saved:
        return dict(state='ready')
    primary, pin = trust.approved_receipt(), trust.approved_site_pin()
    if primary is None or host == primary['site'] or (pin and host == pin['site']):
        return dict(state='ready')
    return dict(state='connected' if state == 'Connected' else 'sign_in')


if __name__ == '__main__':
    print(json.dumps(status()), flush=True)
