"""Offline CONNECT/TLS tests. Pass an alternate runtime/app directory to check another desktop source tree. Local test certificates require the openssl CLI."""
import http.client
import json
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

runtime = (Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith('-')
           else Path(__file__).resolve().parents[1] / 'release-files/runtime/app')
sys.path.insert(0, str(runtime))
from engine.appa import threat_dns as dns


class Endpoint(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        outer = self.read_headers(self.rfile)
        self.server.outer.append(outer)
        self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        self.wfile.flush()
        try:
            with self.server.tls.wrap_socket(self.connection, server_side=True) as secure:
                with secure.makefile('rb') as f:
                    self.server.inner.append(self.read_headers(f))
                status, data = self.server.reply
                secure.sendall((f'HTTP/1.1 {status}\r\nContent-Type: application/dns-json\r\n'
                                f'Content-Length: {len(data)}\r\nConnection: close\r\n\r\n').encode() + data)
        except ssl.SSLError:
            pass  # An untrusted or wrong-name test certificate is expected to be rejected.

    @staticmethod
    def read_headers(stream):
        lines = []
        while len(lines) < 50:
            line = stream.readline(4096)
            if not line.strip():
                return lines
            lines.append(line.decode('ascii').strip())
        raise ValueError('Too many test headers')


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.enabled = patch.object(dns, "_desktop_proxy_enabled", True)
        self.enabled.start()
        self.addCleanup(self.enabled.stop)
        dns._direct_retry_at = 0.0

    @contextmanager
    def endpoint(self, *, name=dns.PROVIDER, status='200 OK', address='1.1.1.1'):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = (str(Path(tmp) / f) for f in ('cert.pem', 'key.pem'))
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes',
                            '-subj',f'/CN={name}','-addext',f'subjectAltName=DNS:{name}',
                            '-keyout',key,'-out',cert,'-days','1'],capture_output=True, check=True)
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(cert,key)
            client_tls = ssl.create_default_context(cafile=cert)
            with socketserver.TCPServer(('127.0.0.1',0), Endpoint) as server:
                server.outer, server.inner, server.tls = [], [], server_tls
                body = {'Status':0, 'TC':False, 'Question':[{'name':'example.com','type':1}],
                        'Answer':[{'name':'example.com','type':1,'data':address,'TTL':45}]}
                server.reply = status, json.dumps(body).encode()
                worker=threading.Thread(target=server.serve_forever,kwargs={'poll_interval':0.02})
                worker.start()
                try:
                    proxy = 'http://127.0.0.1:' + str(server.server_address[1])
                    original = http.client.HTTPSConnection.connect
                    server.direct_attempts = 0
                    def connect(conn):
                        if conn.host == dns.PROVIDER:
                            server.direct_attempts += 1
                            raise socket.gaierror("Test direct DNS unavailable")
                        return original(conn)
                    with (patch.object(http.client.HTTPSConnection,'connect',new=connect),
                          patch.object(dns,'getproxies',return_value={'https':proxy}),
                          patch.object(dns,'proxy_bypass',return_value=False),
                          patch.object(dns.ssl,'create_default_context',return_value=client_tls)):
                        yield server
                finally:
                    server.shutdown()
                    worker.join()

    def test_only_fixed_authority_visible_to_proxy(self):
        with self.endpoint() as server:
            self.assertEqual(dns._lookup('example.com'),('unlisted',45))
            outer = '\n'.join(server.outer[0])
            self.assertRegex(outer, r'^CONNECT security\.cloudflare-dns\.com:443 HTTP/1\.[01]')
            self.assertNotIn('example.com',outer)
            inner = '\n'.join(server.inner[0])
            self.assertIn('GET /dns-query?name=example.com&type=A ',inner)
            self.assertIn('Host: '+dns.PROVIDER,inner)
            self.assertNotIn('Authorization:',outer+'\n'+inner)
            self.assertEqual(dns._lookup('example.com'),('unlisted',45))
            self.assertEqual(server.direct_attempts,1)

    def test_authenticates_tunnel_destination(self):
        with self.endpoint(name='wrong.example') as server:
            self.assertEqual(dns._lookup('example.com')[0],'unavailable')
            self.assertFalse(server.inner)

    def test_redirect_rejected(self):
        with self.endpoint(status='302 Found'):
            self.assertEqual(dns._lookup('example.com')[0],'unavailable')

    def test_private_answer_remains_blocked(self):
        with self.endpoint(address='10.0.0.1'):
            self.assertEqual(dns._lookup('example.com')[0],'unclassified')

    def test_filtered_answer_remains_blocked(self):
        with self.endpoint(address='0.0.0.0'):
            self.assertEqual(dns._lookup('example.com')[0],'listed')

    def test_worker_never_consults_or_connects_to_proxy(self):
        with (patch.object(dns,'_desktop_proxy_enabled',False),
              patch.object(dns,'getproxies',side_effect=AssertionError("Worker consulted proxy")),
              patch.object(http.client.HTTPSConnection,'connect',side_effect=socket.gaierror()) as connect):
            self.assertEqual(dns._lookup('example.com')[0],'unavailable')
            connect.assert_called_once()

    def test_successful_direct_ignores_all_configurations(self):
        with (patch.object(dns,'getproxies',side_effect=AssertionError("Unexpected proxy lookup")),
              patch.object(http.client.HTTPSConnection,'connect',autospec=True) as connect):
            conn = dns._resolver_connection()
            self.assertEqual((conn.host,conn.port,conn._tunnel_host),(dns.PROVIDER,443,None))
            connect.assert_called_once()
            conn.close()

    def test_direct_certificate_failure_never_uses_proxy(self):
        with (patch.object(dns,'getproxies',side_effect=AssertionError("Unexpected proxy lookup")),
              patch.object(http.client.HTTPSConnection,'connect',side_effect=ssl.SSLCertVerificationError())):
            self.assertEqual(dns._lookup('example.com')[0],'unavailable')

    def test_direct_response_never_uses_proxy(self):
        ordinary={'Status':0,'TC':False,'Question':[{'name':'example.com','type':1}],
                  'Answer':[{'name':'example.com','type':1,'data':'1.1.1.1','TTL':45}]}
        filtered={**ordinary,'Answer':[{**ordinary['Answer'][0],'data':'0.0.0.0'}]}
        for code,content_type,body,expected in (
                (200,'application/dns-json',json.dumps(ordinary).encode(),'unlisted'),
                (200,'application/dns-json',json.dumps(filtered).encode(),'listed'),
                (200,'application/dns-json',b'{','unavailable'),
                (200,'application/dns-json',b'{}','unavailable'),
                (200,'text/plain',b'{}','unavailable'),
                (302,'application/dns-json',b'{}','unavailable')):
            with self.subTest(code=code,expected=expected):
                reply=Mock(status=code)
                reply.getheader.return_value=content_type
                reply.read.return_value=body
                conn=Mock();conn.getresponse.return_value=reply
                with (patch.object(dns,'getproxies',side_effect=AssertionError("Unexpected proxy lookup")),
                      patch.object(http.client,'HTTPSConnection',return_value=conn)):
                    self.assertEqual(dns._lookup('example.com')[0],expected)

    def test_unsupported_or_bypassed_routes_never_connect_to_proxy(self):
        cases=[(s,False) for s in (None, 'https://proxy.example', 'socks5://proxy.example',
                    'http://name:pass@proxy.example', 'http://proxy.example:0',
                    'http://proxy.example:bad', 'http://proxy.example/path')]
        cases.append(('http://proxy.example',True))
        for route,bypass in cases:
            with (self.subTest(route=route,bypass=bypass),
                  patch.object(dns,'getproxies',return_value={'https':route}),
                  patch.object(dns,'proxy_bypass',return_value=bypass),
                  patch.object(http.client.HTTPSConnection,'connect',side_effect=socket.gaierror()) as connect):
                self.assertEqual(dns._lookup('example.com')[0],'unavailable')
                connect.assert_called_once()


if __name__ == '__main__':
    unittest.main(verbosity=2)
