#!/usr/bin/env python3
import json
import pathlib
import subprocess
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
class PAC(unittest.TestCase):
 def test_selective(self):
  with tempfile.TemporaryDirectory() as td:
   p=pathlib.Path(td); exe=p/'engine'; cfg=p/'policy'
   subprocess.run(['clang','-std=c11','-Wall','-Wextra','-Werror','-O2',str(ROOT/'source/engine.c'),'-o',str(exe)],check=True)
   cfg.write_text('version\t1\nactive\t1\ndefault\tsystem\nrule\tdirect\t*.example.com\nrule\tdirect\t203.0.113.0/24\nrule\tdirect\t2001:db8::/32\nrule\tblock\tbad.example.net\nrule\tdirect\txn--mgbh0fb.example\n')
   js=subprocess.check_output([str(exe),str(cfg),'pac'],text=True)
   cases={'a.example.com':1,'deep.a.example.com':1,'WWW.Example.COM.':1,'example.com':0,'notexample.com':0,'bad.example.net':1,'example.net':0,'203.0.113.1':1,'203.0.114.1':0,'[2001:db8::1]':1,'2001:db9::1':0,'xn--mgbh0fb.example':1,'127.0.0.1':0,'::1':0,'2001:db8:0:0:0:0:192.0.2.1':1,'2001:db8::abcd':1}
   script=js+'\nvar cases='+json.dumps(cases)+';for(var h in cases){var expected=cases[h]?"SOCKS5 127.0.0.1:18764":"DIRECT";if(FindProxyForURL("https://"+h,h)!==expected)throw Error(h);}\n'
   subprocess.run(['node','-e',script],check=True)
   for h,want in cases.items():
    host=h.strip('[]');r=subprocess.check_output([str(exe),str(cfg),'match',host],text=True).strip();self.assertEqual(r!='system',bool(want),h)
   cfg.write_text('version\t1\nactive\t0\ndefault\tsystem\n');js=subprocess.check_output([str(exe),str(cfg),'pac'],text=True);subprocess.run(['node','-e',js+'\nif(FindProxyForURL("https://example.com","example.com")!=="SOCKS5 127.0.0.1:18764")throw Error("inactive");'],check=True)
if __name__=='__main__':unittest.main(verbosity=2)
