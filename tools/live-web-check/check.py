"""Check Google and YouTube through the verified Appa Alpha 1 desktop service."""
import base64
import hashlib
import http.client
import json
from pathlib import Path
import os
import queue
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from urllib.parse import quote, urljoin, urlsplit

HERE = Path(__file__).resolve().parent
SITES = (("Google", "https://www.google.com/"), ("YouTube", "https://www.youtube.com/"))
MAX_REDIRECTS = 3


class Problem(Exception):
    pass


def say(label, message):
    print(f"[{label}] {message}", flush=True)


def verified_copy(root, work):
    platform = "windows" if os.name == "nt" else "linux"
    pins = json.loads((HERE / "package-files.json").read_text(encoding="ascii"))[platform]
    destination = work / "runtime"
    for name, expected in pins.items():
        source = root / "runtime" / name
        copy = destination / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        try:
            if not source.is_file() or source.resolve() != source:
                raise Problem("The package is incomplete or contains redirected files. Extract the official Alpha 1 download again.")
            shutil.copyfile(source, copy)
            if hashlib.sha256(copy.read_bytes()).hexdigest() != expected:
                raise Problem("The package differs from the official Alpha 1 files. This check supports the original Alpha 1 release.")
        except OSError:
            raise Problem("The selected directory does not contain a readable, complete Alpha 1 installation.") from None
    return destination / "app"


def local_port(value):
    parts = urlsplit(value)
    if parts.scheme != "http" or parts.hostname != "127.0.0.1" or not parts.port or parts.username or parts.password:
        raise Problem("The launcher did not provide its expected loopback service.")
    return parts.port


def https_get(settings, url):
    parts = urlsplit(url)
    host = parts.hostname
    port = parts.port or 443
    host_label = f"[{host}]" if ":" in host else host
    peer = f"{host_label}:{port}"
    authority = host_label if port == 443 else peer
    request_target = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parts.query:
        request_target += "?" + quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")
    username, password = settings["proxy_username"], settings["proxy_password"]
    credential = base64.b64encode(f"{username}:{password}".encode("ascii")).decode("ascii")
    phase = "connecting to the local Appa proxy"
    try:
        with socket.create_connection(("127.0.0.1", local_port(settings["proxy_url"])), timeout=18) as stream:
            phase = "waiting for Appa to establish the public tunnel"
            head = (f"CONNECT {peer} HTTP/1.1\r\nHost: {peer}\r\n"
                    f"Proxy-Authorization: Basic {credential}\r\n\r\n")
            stream.sendall(head.encode("ascii"))
            with http.client.HTTPResponse(stream, method="CONNECT") as response:
                response.begin()
                code = response.status
            if code != 200:
                raise Problem(f"Appa's proxy returned HTTP {code} for CONNECT. The request stopped before TLS and GET.")
            say("PASS", f"Appa's authenticated proxy opened a tunnel to {peer}.")
            phase = "negotiating TLS"
            with ssl.create_default_context().wrap_socket(stream, server_hostname=host) as tls:
                say("PASS", f"The certificate and hostname verified for {host_label}.")
                phase = "waiting for the HTTPS response"
                tls.sendall((f"GET {request_target} HTTP/1.1\r\nHost: {authority}\r\n"
                             "User-Agent: Appa-Live-Web-Check/2\r\nConnection: close\r\n\r\n").encode("ascii"))
                with http.client.HTTPResponse(tls, method="GET") as response:
                    response.begin()
                    status = response.status
                    if 300 <= status < 400:
                        locations = response.headers.get_all("Location", [])
                        say("HTTP", f"{host_label} returned HTTP {status}. This response was not rendered.")
                        if status not in (301, 302, 303, 307, 308) or len(locations) != 1:
                            raise Problem("This response does not supply a single supported redirect.")
                        return locations[0]
                    if not 200 <= status < 300:
                        raise Problem(f"{host_label} returned HTTP {status}. No page was rendered.")
                    if not response.read(1):
                        raise Problem(f"{host_label} returned HTTP {status} with an empty response body.")
                    say("PASS", f"{host_label} returned HTTP {status} and a response body through Appa's proxy.")
                    return None
    except ssl.SSLCertVerificationError:
        raise Problem("The tunnel opened, but the HTTPS certificate or hostname could not be verified.") from None
    except (OSError, http.client.HTTPException):
        raise Problem(f"Network or protocol error while {phase}.") from None


def report_check(source, verdict, host, messages):
    if verdict == "unlisted":
        say("PASS", f"{source} allowed {host}.")
    else:
        say("STOP", source + ": " + messages.get(verdict, "Appa could not return a usable verdict."))


def check_site(start, guard, settings):
    from desktop_policy import AGES, MESSAGES, canonical_address, parse_address
    url = start
    visited = set()
    for hops in range(MAX_REDIRECTS + 1):
        parsed = parse_address(url)
        if not parsed:
            raise Problem("The destination is outside Appa's public HTTPS document policy.")
        url = canonical_address(url, parsed)
        host = parsed[1]
        request_key = url.partition("#")[0]
        if request_key in visited:
            raise Problem("A repeated redirect destination prevented a final response.")
        visited.add(request_key)
        if hops:
            say("REDIRECT", f"Checking destination {host} ({hops} of {MAX_REDIRECTS}).")
        path = guard.path_verdict(url)
        report_check("Exact-page phishing check", path, host, MESSAGES)
        reply = guard.local("/api/site-verdict", {"host":host}, 1024, 8)
        if not isinstance(reply, dict):
            raise Problem("The local service did not return an authenticated domain check response.")
        verdict = reply.get("verdict")
        age = reply.get("max_age")
        if not isinstance(verdict, str) or verdict not in AGES or type(age) is not int or not 0 <= age <= AGES[verdict]:
            raise Problem("The local service returned an invalid domain check response.")
        report_check("Hostname protection", verdict, host, MESSAGES)
        if path != "unlisted" or verdict != "unlisted":
            say("SKIP", "Appa stopped this request before the proxy tunnel or HTTPS GET.")
            return False
        final = guard.check(url, "document")
        if final != "unlisted":
            report_check("Final navigation check", final, host, MESSAGES)
            return False
        location = https_get(settings, url)
        if location is None:
            return True
        if hops == MAX_REDIRECTS:
            raise Problem("The three-redirect limit was reached before a final response.")
        if (not location or len(location) > 8192 or not location.isascii()
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\\" for c in location)):
            raise Problem("The server returned an invalid redirect location.")
        try:
            url = urljoin(url, location)
        except ValueError:
            raise Problem("The server returned an invalid redirect location.") from None


def run_guard(app, work):
    sys.path.insert(0, str(app))
    from desktop_policy import WebGuard
    profile = work / "run-diagnostic"
    state = profile / "state"
    state.mkdir(parents=True, mode=0o700)
    proc = subprocess.Popen([sys.executable, "-I", "-B", str(app / "launcher_service.py")],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=work)
    try:
        config = {"profile":str(profile), "site_profile":"", "state_dir":str(state), "smoke":False}
        proc.stdin.write((json.dumps(config) + "\n").encode("utf-8"))
        proc.stdin.flush()
        pending = queue.Queue()
        reader = threading.Thread(target=lambda: pending.put(proc.stdout.readline(16385)), daemon=True)
        reader.start()
        try:
            line = pending.get(timeout=30)
        except queue.Empty:
            raise Problem("The temporary local service did not start within 30 seconds.") from None
        if not line.endswith(b"\n") or len(line) > 16384:
            raise Problem("The local Appa service exited or sent an incomplete startup response.")
        settings = json.loads(line)
        if settings.get("protocol") != 3:
            raise Problem("The release does not use the expected service protocol.")
        local_port(settings["origin"])
        local_port(settings["proxy_url"])
        guard = WebGuard(settings)
        say("PASS", "The packaged service started in a fresh temporary profile.")
        results = []
        for name, target in SITES:
            say("SITE", f"{name}: {target}")
            try:
                passed = check_site(target, guard, settings)
            except Problem as exc:
                say("STOP", str(exc))
                passed = False
            except (OSError, ValueError, KeyError, TypeError):
                say("STOP", "The package or network returned an unexpected response for this site.")
                passed = False
            results.append(passed)
        say("RESULT", ", ".join(name + ": " + ("HTTPS response received" if passed else "incomplete")
                                for (name, _), passed in zip(SITES, results)))
        return 0 if all(results) else 2
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def main():
    if len(sys.argv) != 2:
        print("Choose the extracted Appa installation directory.")
        return 1
    root = Path(sys.argv[1]).resolve()
    print("Appa Alpha 1 desktop Live Web check for Google and YouTube", flush=True)
    with tempfile.TemporaryDirectory(prefix="appa-web-check-") as folder:
        work = Path(folder).resolve()
        app = verified_copy(root, work)
        say("PASS", "Verified the release service, policy and rule files against the Alpha 1 SHA-256 hashes.")
        return run_guard(app, work)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Problem as exc:
        say("STOP", str(exc))
    except (OSError, ValueError, KeyError, TypeError, ImportError):
        say("STOP", "The check could not complete with this system or installation.")
    except KeyboardInterrupt:
        say("STOP", "Check cancelled.")
    sys.exit(1)
