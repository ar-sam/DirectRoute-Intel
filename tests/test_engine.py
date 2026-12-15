#!/usr/bin/env python3
import os
import pathlib
import socket
import subprocess
import tempfile
import time
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
class Engine(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory(); cls.dir=pathlib.Path(cls.tmp.name); cls.dir.chmod(0o755); cls.exe=cls.dir/'engine'; cls.cfg=cls.dir/'policy'; subprocess.run(['clang','-std=c11','-Wall','-Wextra','-Werror','-O2',str(ROOT/'source/engine.c'),'-o',str(cls.exe)],check=True)
  cls.cfg.write_text('version\t1\nactive\t1\ndefault\tblock\ninterface\ten0\ndns\t192.168.1.1\nupstream\t10808\nrule\tblock\tsecret.example.com\nrule\tdirect\t*.example.com\nrule\tdirect\t203.0.113.0/24\nrule\tdirect\t2001:db8::/32\nrule\tupstream\tother.example.org\n'); cls.cfg.chmod(0o644)
 def match(self,h): return subprocess.check_output([str(self.exe),str(self.cfg),'match',h],text=True).strip()
 def test_rules(self):
  for h,a in [('www.example.com','direct'),('deep.a.example.com','direct'),('WWW.Example.COM.','direct'),('example.com','block'),('notexample.com','block'),('secret.example.com','block'),('203.0.113.255','direct'),('203.0.114.1','block'),('2001:db8:ffff::1','direct'),('2001:db9::1','block'),('other.example.org','upstream')]:
   with self.subTest(h=h): self.assertEqual(self.match(h),a)
 def test_invalid(self):
  for line in ['rule\tdirect\t*.bad..com','rule\tdirect\t1.2.3.4/33','rule\tdirect\t2001:db8::/129','rule\tbogus\texample.com','interface\tutun0','upstream\t18764','dns\texample.com','rule\tdirect\texample.com;id','rule\tdirect\t*.example.com\textra']:
   with self.subTest(line=line):
    p=self.dir/'bad';p.write_text('version\t1\n'+line+'\n');self.assertNotEqual(subprocess.run([str(self.exe),str(p),'validate'],check=False).returncode,0)
 def test_paused(self):
  p=self.dir/'paused';p.write_text('version\t1\nactive\t0\nrule\tdirect\texample.com\n');self.assertEqual(subprocess.check_output([str(self.exe),str(p),'match','example.com'],text=True).strip(),'block')
 def test_proxy(self):
  cmd=[str(self.exe),str(self.cfg)];
  if os.geteuid()==0: cmd=['runuser','-u','nobody','--']+cmd
  proc=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
  try:
   for _ in range(40):
    if proc.poll() is not None:self.fail(proc.stderr.read().decode())
    try:
     with socket.create_connection(('127.0.0.1',18764),timeout=.2):break
    except OSError:time.sleep(.05)
   def request(host,command=1):
    with socket.create_connection(('127.0.0.1',18764),timeout=2) as s:
     s.sendall(b'\x05\x01\x00');self.assertEqual(s.recv(2),b'\x05\x00');h=host.encode();s.sendall(bytes([5,command,0,3,len(h)])+h+b'\x01\xbb');return s.recv(10)[1]
   self.assertEqual(request('notexample.com'),2);self.assertEqual(request('secret.example.com'),2);self.assertEqual(request('www.example.com',3),7)
   if os.uname().sysname!='Darwin':self.assertEqual(request('www.example.com'),4) # non-Apple direct socket must fail closed
   with socket.create_connection(('127.0.0.1',18764),timeout=2) as s:
    s.sendall(b'GET /proxy.pac HTTP/1.1\r\nHost: localhost\r\n\r\n');out=b''
    while True:
     x=s.recv(4096)
     if not x:break
     out+=x
    self.assertIn(b'200 OK',out);self.assertIn(b'SOCKS5 127.0.0.1:18764',out);self.assertNotIn(b"'DIRECT'",out)
  finally:proc.terminate();proc.wait(timeout=8);proc.stderr.close()
 @classmethod
 def tearDownClass(cls):cls.tmp.cleanup()
if __name__=='__main__':unittest.main(verbosity=2)
