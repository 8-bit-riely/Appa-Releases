"""Public web policy for Appa's native browser controller."""
import base64
import http.client
import ipaddress
import json
import re
import threading
import time
from urllib.parse import urlsplit

from engine.appa.idn import ascii_host
from engine.appa.path_threats import MAX_AGE, MAX_HASHES, Snapshot


MESSAGES = {
    "phish-host": "Appa blocked a host reported for phishing or scams.",
    "ad": "Appa blocked this advertising or tracking host.",
    "ip-listed": "Appa blocked a network address on its threat list.",
    "listed": "The phishing and malware protection service blocked this domain.",
    "url-listed": "This exact address was reported as a verified phishing page.",
    "path-unavailable": "Appa could not refresh phishing protection. Try again later.",
    "resolver-tls": "Appa could not verify the secure connection to its online domain check.",
    "resolver-invalid": "The online domain check returned a response Appa could not verify.",
    "resolver-offline": "Appa could not reach its online domain check.",
    "unavailable": "Appa could not verify the site's protection status.",
    "unknown": "The site address could not be resolved.",
    "unclassified": "Site protection needs a public domain name to check this address.",
}
# Each result identifies a failure of the domain check, separate from site TLS.
WINDOWS_DOMAIN_ERRORS = {
    "resolver-win-cert-date": "Windows says the domain-check certificate is expired or not yet valid. Check the Windows date and time.",
    "resolver-win-cert-name": "Windows says the domain-check certificate does not match the service name.",
    "resolver-win-cert-authority": "Windows does not trust the issuer of the domain-check certificate.",
    "resolver-win-cert-revocation": "Windows could not check whether the domain-check certificate was revoked.",
    "resolver-win-cert-revoked": "Windows reports that the domain-check certificate was revoked.",
    "resolver-win-cert-usage": "Windows says the domain-check certificate is not valid for a secure server.",
    "resolver-win-cert-invalid": "Windows rejected the certificate for Appa’s online domain check.",
    "resolver-win-client-cert": "The connection to the online domain check requested a client certificate.",
    "resolver-win-channel": "Windows could not negotiate TLS with the online domain check (WinHTTP 12157).",
    "resolver-win-tls": "Windows could not validate the secure connection to the online domain check (WinHTTP 12175).",
    "resolver-win-timeout": "Windows timed out connecting to the online domain check (WinHTTP 12002).",
    "resolver-win-dns": "Windows could not resolve the domain-check service name (WinHTTP 12007).",
    "resolver-win-connect": "Windows could not connect to the online domain check (WinHTTP 12029).",
}
MESSAGES.update(WINDOWS_DOMAIN_ERRORS)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
AGES = {"phish-host": 0, "ad": 180, "listed": 60, "ip-listed": 60, "unlisted": 180, "unknown": 10,
        "unclassified": 30, "unavailable": 3, "resolver-offline": 3, "resolver-tls": 3, "resolver-invalid": 3, "local-only": 0, "path-unavailable": 0}
AGES.update(dict.fromkeys(WINDOWS_DOMAIN_ERRORS, 3))


def parse_address(url, socket=False):
    if not isinstance(url, str) or len(url) > 8192 or any(c == "\\" or c.isspace() or ord(c)<32 or ord(c)==127 for c in url):
        return None
    try:
        parts = urlsplit(url)
        if parts.scheme not in (("https", "wss") if socket else ("https",)) or parts.username is not None or parts.password is not None:
            return None
        if parts.port is not None and not 0 < parts.port <= 65535:
            return None
        host = (parts.hostname or "").lower().removesuffix(".")
        if not host or "%" in host:
            return None
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            host = ascii_host(host)
            labels = host.split(".")
            if len(host)>253 or len(labels)<2 or labels[-1] in {"invalid","internal","local","localhost"} or not all(LABEL.fullmatch(x) for x in labels):
                return None
            # Chromium interprets a numeric final label as a possible IPv4
            # address. Only explicit canonical literals are accepted above.
            if labels[-1].isdigit() or re.fullmatch(r"0x[0-9a-f]*",labels[-1]):
                return None
        else:
            if not address.is_global or address.is_multicast or address.is_reserved:
                return None
            host=address.compressed
        return parts, host
    except (OSError, AttributeError, ValueError, UnicodeError):
        return None


def canonical_address(url, parsed):
    parts, host=parsed
    authority="["+host+"]" if ":" in host else host
    if parts.port is not None and parts.port!=443:
        authority+=":"+str(parts.port)
    result=parts.scheme+"://"+authority+(parts.path or "/")
    if "?" in url.partition("#")[0]:
        result+="?"+parts.query
    if "#" in url:
        result+="#"+parts.fragment
    return result


class WebGuard:
    def __init__(self, settings):
        self.port = urlsplit(settings["origin"]).port
        self.headers = {"Cookie": "appa_session=" + settings["session_token"],
                        "X-Appa-CSRF": settings["csrf_token"], "Content-Type":"application/json"}
        self.snapshot = None
        self.next_check = 0
        self.path_lock = threading.Lock()
        self.host_lock = threading.Lock()
        self.hosts = {}
        self.local_protection = False
        self.protection_revision = 0

    def local(self, route, data, limit, timeout):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            connection.request("POST", route, json.dumps(data), self.headers)
            response = connection.getresponse()
            if response.status != 200:
                return None
            raw = response.read(limit + 1)
            return json.loads(raw) if len(raw) <= limit else None
        except (OSError, ValueError, http.client.HTTPException):
            return None
        finally:
            connection.close()

    def set_local_protection(self, enabled):
        reply = self.local("/api/live-web-local-protection", {"enabled": enabled}, 256, 3)
        accepted = isinstance(reply, dict) and reply.get("enabled") is enabled
        with self.host_lock:
            # A lost response may leave the service and controller temporarily out
            # of sync. The controller always requires online checks in that case.
            self.local_protection = enabled and accepted
            self.protection_revision += 1
            self.hosts.clear()
        return accepted

    def fresh(self):
        return self.snapshot is not None and 0 <= time.time() - self.snapshot.version < MAX_AGE

    def path_verdict(self, url):
        now = time.monotonic()
        if now >= self.next_check or not self.fresh():
            # When a fresh snapshot is already in memory other checks can use it
            # while a single worker checks for a newer generation.
            acquired = self.path_lock.acquire(blocking=not self.fresh())
            if acquired:
                try:
                    if time.monotonic() >= self.next_check:
                        version = self.snapshot.version if self.snapshot else 0
                        self.next_check = time.monotonic() + 3
                        value = self.local("/api/phishing-hashes", {"version":version}, 11*1024**2, 25)
                        if isinstance(value,dict) and type(value.get("version")) is int:
                            received = value["version"]
                            if version <= received <= time.time() < received + MAX_AGE:
                                if received > version and isinstance(value.get("hashes"),str):
                                    packed = base64.b64decode(value["hashes"],validate=True)
                                    if len(packed) <= 32*MAX_HASHES:
                                        candidate = Snapshot(received,packed)
                                        self.snapshot = candidate
                                if self.snapshot and received == self.snapshot.version:
                                    self.next_check = time.monotonic() + min(300, received+MAX_AGE-time.time())
                except ValueError:
                    pass
                finally:
                    self.path_lock.release()
        if not self.fresh():
            return "path-unavailable"
        return "url-listed" if self.snapshot.matches(url) else "unlisted"

    def check(self, url, resource):
        if resource in {"image","font","media"}:
            if isinstance(url,str) and url.startswith("data:") and len(url)<=1024**2:
                return "unlisted"
            if isinstance(url,str) and url.startswith("blob:") and parse_address(url[5:]):
                return "unlisted"
        dest = parse_address(url, resource == "webSocket")
        if not dest:
            return "policy"
        parts, host = dest
        if parts.scheme == "https":
            verdict = self.path_verdict(canonical_address(url,dest))
            if verdict != "unlisted":
                return verdict
        with self.host_lock:
            revision = self.protection_revision
            hit = self.hosts.get(host)
            if hit and time.monotonic() < hit[1]:
                return hit[0]
        # Allow for a direct connection attempt plus tunneled A and AAAA queries.
        reply = self.local("/api/site-verdict", {"host":host}, 1024, 19)
        if not isinstance(reply,dict) or reply.get("verdict") not in AGES:
            return "unavailable"
        verdict, age = reply["verdict"], reply.get("max_age")
        if type(age) is not int or not 0 <= age <= AGES[verdict]:
            return "unavailable"
        with self.host_lock:
            if revision != self.protection_revision or (verdict == "local-only" and not self.local_protection):
                return "unavailable"
            if not age:
                return verdict
            if len(self.hosts)>=1024:
                self.hosts.pop(next(iter(self.hosts)))
            self.hosts[host] = verdict, time.monotonic()+age
        return verdict
