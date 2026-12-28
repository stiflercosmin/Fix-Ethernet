import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

import privacy
from panel import PrivacyPanel

def fake(args,timeout):
    tool=Path(args[0]).name
    if tool=='resolvectl':
        return 'Link 2 (eth0): '+('192.0.2.1 2001:db8::1' if args[1]=='dns' else 'opportunistic')
    if tool=='ip':
        if 'neigh' in args: return '[{"lladdr":"00:11:22:33:44:55","state":["STALE"]}]'
        return '[]' if '-6' in args else '[{"dst":"default","gateway":"192.0.2.1"}]'
    if tool=='kreadconfig6': return '1' if 'ProxyType' in args else 'http://user:SECRET@host:80'
    if tool=='trust': return 'pkcs11:id=abc;type=cert\n    label: Test CA\n    trust: anchor'
    if tool=='ss': return '0 0 192.0.2.2:90 203.0.113.1:443 users:(("browser",pid=10,fd=1))\nESTAB 0 0 [::1]:90 [::1]:91'
    raise RuntimeError()

class Tests(unittest.TestCase):
    def setUp(self):
        self.data=privacy.collect(fake,'eth0','KDE')
    def test_parser(self):
        d=self.data
        self.assertEqual(d['apps'],['browser'])
        self.assertEqual(len(d['peers']),2)
        self.assertEqual(d['dns'],['192.0.2.1','2001:db8::1'])
        self.assertEqual(d['mac']['192.0.2.1'],'00:11:22:33:44:55')
        self.assertEqual(d['dot'],'opportunistic')
        self.assertEqual(d['proxy']['mode'],'Manual')
        self.assertNotIn('SECRET',repr(d))
        self.assertEqual(list(d['roots'].values()),['Test CA'])
    def test_baseline(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'check.json'
            privacy.save(p,self.data)
            self.assertEqual(p.stat().st_mode & 0o777,0o600)
            self.assertNotIn('203.0.113.1',p.read_text())
            self.assertNotIn('SECRET',p.read_text())
            base=privacy.load(p)['values']
            self.assertFalse(privacy.changes(self.data,base))
            p.write_text('broken')
            with self.assertRaises(ValueError): privacy.load(p)
    def test_changes(self):
        new=dict(self.data,dns=['192.0.2.2'],dot='no',gateway=[],mac={'g':'new'},proxy=dict(self.data['proxy'],targets='changed'),apps=['new'],roots={'2':'Another CA'})
        changes=privacy.changes(new,self.data)
        self.assertEqual(set(changes),set(privacy.TITLES))
        self.assertIn('Another CA',changes['roots'])
        self.assertIn('Test CA',changes['roots'])
        self.assertFalse(privacy.changes(dict(self.data,apps=[]),self.data))
    def test_unavailable(self):
        d=privacy.collect(Mock(side_effect=RuntimeError()),'eth0','KDE')
        self.assertTrue(all(v is None for v in d.values()))
        self.assertFalse(privacy.changes(d,self.data))
    def test_dedup(self):
        p=PrivacyPanel.__new__(PrivacyPanel)
        p.base={'values':self.data,'saved':'today'}
        p.data=dict(self.data,dns=['192.0.2.2'])
        p.seen={};p.unreadable=False;p.when='10:00'
        p.window=Mock();p.caption=Mock();p.head=Mock()
        for attr in ['lines','extra','expanders','diffs']:
            setattr(p,attr,{k:Mock() for k in privacy.TITLES})
        notify=p.window.get_application.return_value.send_notification
        p.render();p.render()
        self.assertEqual(notify.call_count,1)
        p.data=self.data;p.render()
        p.data=dict(self.data,dns=['192.0.2.2']);p.render()
        self.assertEqual(notify.call_count,2)
    def test_ss_error(self):
        e=runpy.run_path('fix-ethernet')
        with patch('subprocess.run',return_value=Mock(returncode=0,stderr='Cannot open socket',stdout='')):
            with self.assertRaises(RuntimeError): e['run'](['/usr/bin/ss','-Hntp','state','established'])
    def test_no_adapter(self):
        d=privacy.collect(fake,'no-adapter','KDE')
        self.assertIsNone(d['gateway'])
        self.assertTrue(d['roots'])
    def test_skip_stale(self):
        p=PrivacyPanel.__new__(PrivacyPanel)
        p.serial=2
        p.show_result(1,self.data)
        self.assertFalse(hasattr(p,'data'))
    def test_gnome_and_dns_fallback(self):
        def runner(args,timeout):
            if args[0].endswith('gsettings'): return "'none'"
            if args[0].endswith('resolvectl'): raise RuntimeError()
            if args[0].endswith('nmcli'): return '192.0.2.1'
            return fake(args,timeout)
        d=privacy.collect(runner,'eth0','GNOME')
        self.assertEqual(d['dns'],['192.0.2.1'])
        self.assertEqual(d['proxy']['mode'],'none')
        self.assertIsNone(d['dot'])
if __name__=='__main__': unittest.main()
