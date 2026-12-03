"""Loopback-only plaintext transport for owner-configured optional services.

HTTPS uses endpoint-scoped verified contexts from service_tls; system trust
remains the default when no private CA has been explicitly configured.
No proxy or redirect is enabled by this handler. Loopback does not authenticate
another local process; it only keeps plaintext off the network path.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
from urllib.request import HTTPHandler


class LoopbackHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        if self._tunnel_host:
            raise OSError("A plaintext connection cannot use a tunnel proxy")
        addresses = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
        if not addresses:
            raise OSError("The local service has no loopback address")
        # Validate the complete answer before opening any socket. Connect to the
        # approved numeric tuple, so no second DNS lookup can select a new peer.
        for family, kind, proto, _name, address in addresses:
            if family not in (socket.AF_INET, socket.AF_INET6) or not ipaddress.ip_address(address[0]).is_loopback:
                raise OSError("Plaintext service resolution must remain on loopback")
        last_error = None
        for family, kind, proto, _name, address in addresses:
            connection = None
            try:
                connection = socket.socket(family, kind, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    connection.settimeout(self.timeout)
                if self.source_address:
                    connection.bind(self.source_address)
                connection.connect(address)
                peer = ipaddress.ip_address(connection.getpeername()[0])
                if not peer.is_loopback or peer != ipaddress.ip_address(address[0]):
                    raise OSError("The plaintext service did not connect to its approved loopback peer")
                self.sock = connection
                return
            except OSError as exc:
                last_error = exc
                if connection is not None:
                    connection.close()
        raise last_error or OSError("The local service could not be reached")


class LoopbackHTTPHandler(HTTPHandler):
    def http_open(self, request):
        return self.do_open(LoopbackHTTPConnection, request)
