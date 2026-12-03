"""Check a fixed HTTPS site through the verified Appa Alpha 1 desktop service."""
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
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
HOST = "example.com"
URL = "https://example.com/"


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


def tunnel(settings):
    username, password = settings["proxy_username"], settings["proxy_password"]
    credential = base64.b64encode(f"{username}:{password}".encode("ascii")).decode("ascii")
    phase = "connecting to the local Appa proxy"
    try:
        with socket.create_connection(("127.0.0.1", local_port(settings["proxy_url"])), timeout=18) as stream:
            phase = "waiting for Appa to establish the public tunnel"
            head = (f"CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n"
                    f"Proxy-Authorization: Basic {credential}\r\n\r\n")
            stream.sendall(head.encode("ascii"))
            response = http.client.HTTPResponse(stream, method="CONNECT")
            response.begin()
            code = response.status
            response.close()
            if code != 200:
                raise Problem(f"Appa's proxy returned HTTP {code} for CONNECT. The TLS connection and example page were never reached.")
            say("PASS", "Appa's authenticated proxy opened a tunnel to example.com on port 443.")
            phase = "negotiating TLS for example.com"
            with ssl.create_default_context().wrap_socket(stream, server_hostname=HOST) as tls:
                say("PASS", "The HTTPS certificate and hostname verified with Python's default trust store.")
                phase = "requesting the example.com home page"
                tls.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Appa-Live-Web-Check/1\r\nConnection: close\r\n\r\n")
                http_response = http.client.HTTPResponse(tls, method="GET")
                with http_response:
                    http_response.begin()
                    status = http_response.status
                    if not 200 <= status < 300:
                        raise Problem(f"The HTTPS origin replied with HTTP {status}; this check does not follow redirects.")
                    if not http_response.read(1):
                        raise Problem("The HTTPS response body was empty.")
                    say("PASS", f"The example page returned HTTP {status} and a response body through Appa's proxy.")
    except ssl.SSLCertVerificationError:
        raise Problem("The tunnel opened, but the HTTPS certificate or hostname could not be verified.") from None
    except (OSError, http.client.HTTPException):
        raise Problem(f"Network or protocol error while {phase}.") from None


def report_check(source, verdict, messages):
    if verdict == "unlisted":
        say("PASS", source + " allowed example.com.")
    else:
        say("STOP", source + ": " + messages.get(verdict, "Appa could not return a usable verdict."))


def run_guard(app, work):
    sys.path.insert(0, str(app))
    from desktop_policy import AGES, MESSAGES, WebGuard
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
        path = guard.path_verdict(URL)
        report_check("Exact-page phishing check", path, MESSAGES)
        reply = guard.local("/api/site-verdict", {"host":HOST}, 1024, 8)
        if not isinstance(reply, dict):
            raise Problem("The local service did not return an authenticated domain check response.")
        host = reply.get("verdict")
        age = reply.get("max_age")
        if host not in AGES or type(age) is not int or not 0 <= age <= AGES[host]:
            raise Problem("The local service returned an invalid domain check response.")
        report_check("Hostname protection", host, MESSAGES)
        if path != "unlisted" or host != "unlisted":
            say("SKIP", "Appa's checks stopped this request before the proxy tunnel or HTTPS page load.")
            return 2
        final = guard.check(URL, "document")
        if final != "unlisted":
            report_check("Final navigation check", final, MESSAGES)
            return 2
        tunnel(settings)
        return 0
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
    print("Appa Alpha 1 desktop Live Web check for https://example.com/", flush=True)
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
