"""One transient retry, fixed endpoint/installation and mandatory policy gate.

The retry lives inside cli._get (direct http.client GET; PREFLIGHT/SOURCE
were renamed PREFLIGHT_URL/SERVERS_URL and build_opener is gone), so these
tests fake http.client.HTTPSConnection instead of a urllib opener.
"""
import unittest
from pathlib import Path
from unittest.mock import patch
from decoders.Python.apps.CATNET_VPN import server_catalog_decoder as cli
FIX=Path(__file__).resolve().parents[1]/'analysis/net.catnet.vpn/27/tests/fixtures'
class Reply:
    def __init__(self,status,data):self.status=status;self.data=data
    def getheader(self,name,default=None):return 'identity' if name=='Content-Encoding' else default
    def read(self,n):return self.data[:n]
class CatnetRetryTests(unittest.TestCase):
    def invoke(self,answers):
        # answers: list of (status, body) per HTTP attempt, in order.
        self.calls=[]
        calls=self.calls
        class Conn:
            def __init__(s,host,port,timeout=None):
                s.host=host;s.timeout=timeout;s.headers={};s.path=None
            def putrequest(s,method,path,skip_host=False,skip_accept_encoding=False):
                assert method=='GET';s.path=path
            def putheader(s,key,value):s.headers[key]=value
            def endheaders(s):calls.append(s)
            def getresponse(s):
                status,data=answers[len(calls)-1];return Reply(status,data)
            def close(s):pass
        with patch.object(cli,'_proxy_for',return_value=None), \
             patch.object(cli.http.client,'HTTPSConnection',Conn):
            return cli.download()
    def paths(self):return [c.path for c in self.calls]
    def test_transient_503_reuses_installation_then_fetches_complete_servers(self):
        data=(FIX/'servers.json').read_bytes()
        result=self.invoke([(503,b'private'),(200,(FIX/'preflight.json').read_bytes()),(200,data)])
        self.assertEqual(result,data)
        preflight='/xjvpn/mobile/public/app-update?app_key=pussy_vpn&current_version_code=29'
        self.assertEqual(self.paths(),[preflight,preflight,'/xjvpn/mobile/public/servers'])
        self.assertEqual({c.host for c in self.calls},{'pussyvpn.com'})
        self.assertEqual(len({c.headers['X-XJ-Installation-Id'] for c in self.calls}),1)
        for c in self.calls:self.assertTrue(0<c.timeout<=30)
    def test_persistent_outage_stops_after_two_requests(self):
        with self.assertRaises(ValueError):self.invoke([(503,b'private'),(503,b'private')])
        self.assertEqual(len(self.calls),2)
    def test_authorization_and_rate_limits_do_not_retry(self):
        for n in [401,403,429]:
            with self.subTest(status=n),self.assertRaises(ValueError):self.invoke([(n,b'private')])
            self.assertEqual(len(self.calls),1)
    def test_redirect_is_denied_without_retry(self):
        with self.assertRaises(ValueError):self.invoke([(302,b'')])
        self.assertEqual(len(self.calls),1)
if __name__=='__main__':unittest.main()
