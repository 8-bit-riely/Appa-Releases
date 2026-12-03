"""Verify WinHTTP inputs, return values and limits with a deterministic API double."""
import ctypes as C
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(sys.argv.pop(1)).resolve()))
from engine.appa import win_resolver as w


class WindowsAPI:
    def __init__(self):
        self.status, self.media, self.body = 200, "application/dns-json", b'{"Status":0}'
        self.seen, self.options, self.closed = [], [], []
        self.error, self.flags, self.sent = 0, 0, 0

    def WinHttpOpen(self, agent, access, proxy, bypass, flags):
        self.seen.append(("open", access, proxy, bypass, flags))
        return 11
    def WinHttpConnect(self, session, host, port, flags):
        self.seen.append(("connect", session,host,port,flags))
        return 12
    def WinHttpOpenRequest(self, connection, verb, path, version, referrer, accepts, flags):
        self.seen.append(("request", connection,verb,path,version,referrer,accepts,flags))
        return 13
    def WinHttpSetOption(self, handle, num, buf, size):
        self.options.append((handle,num,None if not buf else C.cast(buf,w.PDWORD)[0],size))
        return 1
    def WinHttpSetTimeouts(self,handle,*values):
        assert len(values)==4 and all(0<n<=2500 for n in values)
        return 1
    def WinHttpSetStatusCallback(self,req,callback,mask,reserved):
        self.seen.append(("status-callback",req,mask,reserved))
        return None
    def WinHttpSendRequest(self,req,headers,n,body,size,total,key):
        self.seen.append(("send",headers,n,body,size,total))
        self.key = key
        return 1
    def WinHttpReceiveResponse(self,req,reserved):
        if self.error:
            bits=w.DWORD(self.flags)
            w._record_failure(req,self.key,w.SECURE_FAILURE,C.byref(bits),4)
            return 0
        return 1
    def WinHttpQueryHeaders(self,req,kind,name,output,length,index):
        if kind == (0x20000000|19):
            C.cast(output,w.PDWORD)[0] = self.status
        else:
            output.value = self.media
        return 1
    def WinHttpReadData(self,req,output,length,count):
        chunk=self.body[self.sent:self.sent+length]
        C.memmove(output,chunk,len(chunk))
        self.sent += len(chunk)
        C.cast(count,w.PDWORD)[0]=len(chunk)
        return 1
    def WinHttpCloseHandle(self,handle):
        self.closed.append(handle)
        return 1


class TestWindowsTLS(unittest.TestCase):
    def setUp(self):
        self.api = WindowsAPI()
        self.enterContext(patch.object(w,'_api',return_value=self.api))
        self.enterContext(patch.object(w.os,'name','nt'))
        self.enterContext(patch.object(sys,'getwindowsversion',create=True,return_value=SimpleNamespace(build=26100)))
        self.enterContext(patch.object(C,'get_last_error',create=True,side_effect=lambda:self.api.error))

    def test_direct_and_explicit_proxy_keep_tls_and_private_request(self):
        for endpoint,access,expected in ((None,1,None),(('localhost',8000),3,'localhost:8000'),(('::1',8090),3,'[::1]:8090')):
            self.api.__init__()
            self.assertEqual(w.query('www.google.com','A',proxy=endpoint), (200,self.api.media,self.api.body))
            self.assertIn(('open',access,expected,None,0),self.api.seen)
            self.assertIn(('connect',11,w.PROVIDER,443,0),self.api.seen)
            self.assertIn(('request',12,'GET','/dns-query?name=www.google.com&type=A',None,None,None,0x800000),self.api.seen)
            self.assertIn(('status-callback',13,0x10000,0),self.api.seen)
            self.assertEqual(set(self.api.options),{(11,84,0x2800,4),(11,4,1,4),(13,63,7,4),(13,47,None,0),(13,77,2,4),(13,79,1,4),(13,91,16384,4)})
            self.assertEqual(self.api.closed,[13,12,11])
            self.assertEqual(w._requests,{})

    def test_certificate_and_diagnostic_details_close_all_handles(self):
        for code,flags,label in [(12175,4,'resolver-win-cert-revoked'),(12175,8,'resolver-win-cert-authority'),
                                  (12175,16,'resolver-win-cert-name'),(12175,0,'resolver-win-tls'),
                                  (12037,0,'resolver-win-cert-date'),(12002,0,'resolver-win-timeout')]:
            self.api.__init__();self.api.error,self.api.flags=code,flags
            with self.assertRaises(w.WinResolverError) as got: w.query('www.youtube.com','AAAA')
            self.assertEqual(got.exception.verdict,label)
            self.assertEqual(self.api.closed,[13,12,11])
            self.assertEqual(w._requests,{})
            bits=w.DWORD(8)
            w._record_failure(13,self.api.key,w.SECURE_FAILURE,C.byref(bits),4)
            self.assertEqual(w._requests,{})

    def test_redirects_bad_type_and_oversize_payload(self):
        self.api.status=302
        self.assertEqual(w.query('example.org','A'), (302,'',b''))
        self.api.status=200; self.api.media='text/html'
        with self.assertRaises(ValueError): w.query('example.org','A')
        self.api.media='application/dns-json'; self.api.body=b'a'*(w.MAX_BODY+2)
        with self.assertRaises(ValueError): w.query('example.org','A')
        self.assertEqual(self.api.sent,w.MAX_BODY+1)

    def test_scope_and_early_timeout(self):
        for name,qtype,proxy in [('foo&x=1.org','A',None),('corp.local','A',None),('test.org','TXT',None),
                                 ('test.org','A',('name@proxy',80)),('test.org','A',('127.0.0.1',0))]:
            with self.assertRaises(ValueError): w.query(name,qtype,proxy)
        with self.assertRaises(w.WinResolverError): w.query('example.org','A',timeout=0)
        self.assertEqual(self.api.seen,[])

    def test_slow_platform_validation_has_a_bounded_caller(self):
        unblock = threading.Event()
        released = threading.Event()
        def slow(*args):
            unblock.wait(2);released.set()
            return 200,'application/dns-json',b'{}'
        with patch.object(w,'_request',side_effect=slow):
            start=time.monotonic()
            try:
                with self.assertRaises(w.WinResolverError) as got: w.query('example.org','A',timeout=0.03)
                self.assertEqual(got.exception.verdict,'resolver-win-timeout')
                self.assertLess(time.monotonic()-start,0.5)
            finally:
                unblock.set()
                self.assertTrue(released.wait(1))


if __name__ == '__main__':
    unittest.main()
