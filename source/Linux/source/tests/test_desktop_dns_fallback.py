"""Offline regression tests for temporary system DNS failures in desktop Live Web."""
from contextlib import ExitStack
from pathlib import Path
import ipaddress
import os
import socket
import sys
import time
import unittest
from unittest.mock import patch

runtime = (Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith('-')
           else Path(__file__).resolve().parents[1] / 'release-files/runtime/app')
sys.path.insert(0, str(runtime))
from engine import browser_proxy
from engine.appa import net_lists, network, threat_dns


HOST = 'www.google.com'
OTHER = 'www.youtube.com'
CLEAN = '8.8.8.8'
LISTED = '1.1.1.1'
TEMPORARY = socket.gaierror(socket.EAI_AGAIN, 'temporary test failure')


def record(ip):
    return (socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 443))


class DesktopFallback(unittest.TestCase):
    def setUp(self):
        self.resources = ExitStack()
        self.addCleanup(self.resources.close)
        enter = self.resources.enter_context
        self.fallback = enter(patch.object(threat_dns, 'desktop_public_addresses', return_value=(CLEAN,)))
        self.native = enter(patch.object(network.socket, 'getaddrinfo'))
        self.native.side_effect = TEMPORARY
        self.host_guard = enter(patch.object(network, 'require_unlisted'))
        enter(patch.object(net_lists, '_peers', (int(time.time()), {ipaddress.ip_address(LISTED)})))

    def test_only_desktop_recovers_temporary_system_errors(self):
        with self.assertRaises(network.BanappPolicyError):
            network.resolve_public_host(HOST, 443)
        self.fallback.assert_not_called()
        for host in (HOST, OTHER):
            with self.subTest(host=host):
                self.assertEqual(browser_proxy.public_addresses(host, 443), [CLEAN])
                self.fallback.assert_called_with(host)
                self.host_guard.assert_called_with(host, network.BanappPolicyError)

    def test_native_success_empty_authority_and_policy_decisions_are_final(self):
        self.native.side_effect = None
        self.native.return_value = [record(CLEAN)]
        self.assertEqual(browser_proxy.public_addresses(HOST, 443), [CLEAN])
        self.native.return_value = []
        with self.assertRaises(network.BanappPolicyError):
            browser_proxy.public_addresses(HOST, 443)
        self.native.return_value = [record(CLEAN), record('10.0.0.1')]
        with self.assertRaises(network.BanappPolicyError):
            browser_proxy.public_addresses(HOST, 443)
        for code in (socket.EAI_NONAME, socket.EAI_FAIL):
            self.native.side_effect = socket.gaierror(code, 'authoritative or non-temporary failure')
            with self.assertRaises(network.BanappPolicyError):
                browser_proxy.public_addresses(HOST, 443)
        self.fallback.assert_not_called()

    def test_hostname_blocks_and_unavailable_protective_data_stop(self):
        for module, attr in ((network.phish_hosts, 'is_listed'), (network, 'is_ad')):
            with patch.object(module, attr, return_value=True), self.assertRaises(network.BanappPolicyError):
                browser_proxy.public_addresses(HOST, 443)
        self.fallback.assert_not_called()
        self.fallback.side_effect = ValueError('provider unavailable')
        with self.assertRaises(network.BanappPolicyError):
            browser_proxy.public_addresses(HOST, 443)
        self.fallback.side_effect = None
        self.host_guard.side_effect = network.BanappPolicyError('site was denied')
        with self.assertRaises(network.BanappPolicyError):
            browser_proxy.public_addresses(HOST, 443)

    def test_mixed_or_invalid_fallback_never_produces_a_peer(self):
        bad_sets = [
            (), (CLEAN, '127.0.0.1'), ('10.0.0.1', CLEAN), (CLEAN, LISTED), (LISTED, CLEAN),
            ('64:ff9b::a00:1', CLEAN), ('64:ff9b::101:101', CLEAN), ('::ffff:127.0.0.1',),
            ('2002:0808:0808::1',), ('2606:4700::1111%0',), ('www.example.com',),
            ('224.0.0.1',), ('::1',),
        ]
        for peers in bad_sets:
            with self.subTest(peers=peers):
                self.fallback.return_value = peers
                with self.assertRaises((network.BanappPolicyError, browser_proxy.ProxyPolicyError)):
                    browser_proxy.public_addresses(HOST, 443)

    def test_dial_remains_numeric_and_confirms_connected_peer(self):
        self.fallback.return_value = ('2606:4700:4700::1111',)
        with patch.object(browser_proxy.socket, 'socket') as socket_factory:
            stream = socket_factory.return_value
            stream.getpeername.return_value = ('2606:4700:4700::1111',443,0,0)
            self.assertIs(browser_proxy.dial_public(HOST,443),stream)
            stream.connect.assert_called_once_with(('2606:4700:4700::1111',443))
            self.assertEqual(self.native.call_count, 1)
            stream.getpeername.return_value = ('2606:4700:4700::1001',443,0,0)
            with self.assertRaises(browser_proxy.ProxyPolicyError):
                browser_proxy.dial_public(HOST,443)
            stream.close.assert_called_once()

    def test_authenticated_local_connect_runs_admission_before_resolution(self):
        if os.name != 'nt' and 'Windows' in runtime.parts:
            self.skipTest('The packaged Windows listener requires Windows SO_EXCLUSIVEADDRUSE')
        # Only local socket pairs carry test bytes. No connection leaves the machine.
        proxy = browser_proxy.BrowserProxy()
        self.addCleanup(proxy.close)
        peer_client, peer_server = socket.socketpair()
        self.addCleanup(peer_server.close)
        self.addCleanup(peer_client.close)
        peer_server.settimeout(4)
        def fixture_dial(host, port):
            self.assertEqual(browser_proxy.public_addresses(host,port), [CLEAN])
            return peer_client
        def local_request(credential):
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(client.close)
            client.settimeout(4)
            client.connect(proxy.server.server_address)
            request = f'CONNECT {OTHER}:443 HTTP/1.1\r\nHost: {OTHER}:443\r\n'
            if credential:
                request += 'Proxy-Authorization: ' + credential + '\r\n'
            client.sendall((request + '\r\n').encode('ascii'))
            response = b''
            while b'\r\n\r\n' not in response:
                part = client.recv(2048)
                if not part: break
                response += part
            return client, response.split(b'\r\n',1)[0]
        with patch.object(browser_proxy,'dial_public',side_effect=fixture_dial):
            _, response = local_request(None)
            self.assertIn(b'407',response)
            self.fallback.assert_not_called()
            client, response = local_request(proxy.authorization)
            self.assertIn(b'200',response)
            self.fallback.assert_called_once_with(OTHER)
            client.sendall(b'Appa fixture request')
            self.assertEqual(peer_server.recv(100),b'Appa fixture request')
            peer_server.sendall(b'Appa fixture response')
            self.assertEqual(client.recv(100),b'Appa fixture response')


if __name__ == '__main__':
    unittest.main()
