"""The first-login Check Point check is read-only and asks for a sign-in only when needed."""
import json,sys,tempfile
from pathlib import Path
from unittest.mock import patch
engine=Path(sys.argv[1]).resolve()
sys.path[:0]=[str(engine)]
import checkpoint_sync,trust
first='primary.example.invalid';second='alternate.example.invalid'
def native(site,state='Idle'):
 return f'Conn {site}:\n gw: 192.0.2.2\n status: {state}\n active site: true\n'
with tempfile.TemporaryDirectory() as tmp:
 data=Path(tmp)/'data';cp=Path(tmp)/'cp';data.mkdir();cp.mkdir()
 def check(output,primary={'site':first},pin=None):
  with (patch.object(trust,'DATA',data),patch.object(trust,'CP',cp),
        patch.object(trust,'approved_receipt',return_value=primary),
        patch.object(trust,'approved_site_pin',return_value=pin),
        patch.object(trust,'official_output',side_effect=[output] if isinstance(output,str) else output)):
   return checkpoint_sync.status()
 assert check(native(second))=={'state':'missing'}
 (cp/'trac').write_text('')
 assert check(native(first))=={'state':'ready'}
 assert check(native(second))=={'state':'sign_in'}
 assert check(native(second,'Connected'))=={'state':'connected'}
 assert check(native(second),pin={'site':second})=={'state':'ready'}
 assert check(native(second),primary=None)=={'state':'ready'}
 assert check(trust.Refused('OFFICIAL_SERVICE_NOT_STARTED'))=={'state':'attention','code':'OFFICIAL_SERVICE_NOT_STARTED'}
 # Two sites, none connected, nothing saved: the sign-in tells which one.
 two=native(first)+native(second)
 assert check(two,primary={'site':'third.example.invalid'})=={'state':'sign_in'}
 (data/'ssl-site.json').write_text(json.dumps({'site':second,'cn':second,'ca_sha256':'0'*64,'dns_name':second}))
 assert check(native(second))=={'state':'ready'}
 assert check(native(first))=={'state':'attention','code':'SAVED_SITE_OR_PIN_CHANGED'}
 assert check(two)=={'state':'ready'},'with a saved binding the choice is asked at connection as before'
 assert sorted(p.name for p in data.iterdir())==['ssl-site.json'],'the check must not write'
print('PASS checkpoint sync: ready for bundled or saved site, one sign-in for a new site, problems reported, nothing written')
