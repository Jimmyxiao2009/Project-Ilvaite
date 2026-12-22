"""Run the production proxy pipeline against anytls-go. Loopback fixtures only."""
import os
import ssl
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
import subprocess
import sys
import tempfile
import threading
import time
import socket
from contextlib import ExitStack
from interop import endpoint, serve, stop
from vless_interop import make_tls


def run(pinned):
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cert = make_tls(folder)
        with endpoint() as tmp:
            address = tmp.getsockname()
        targets = [stack.enter_context(endpoint(v6, udp))
                   for udp in (False, True) for v6 in (False, True)]
        server = subprocess.Popen([sys.argv[1], "-l", "%s:%d" % address, "-p", "test-pass"], cwd=folder)
        stack.callback(stop, server)
        for _ in range(80):
            if server.poll() is not None:
                raise RuntimeError("server startup failed")
            try:
                socket.create_connection(address, timeout=2).close()
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise RuntimeError("anytls server timeout")
        for i, sock in enumerate(targets):
            sock.settimeout(90)
            threading.Thread(target=serve, args=(sock, i >= 2), daemon=True).start()
        env = dict(os.environ, SSL_CERT_FILE=cert["certificateFile"], ANY_PORT=str(address[1]),
                   ANY_DB=str(folder/"fixture.db"),
                   ANY_TARGETS=",".join(str(s.getsockname()[1]) for s in targets))
        if pinned:
            # A different trusted certificate ensures the node needs its own leaf.
            other = folder / "other"
            other.mkdir()
            env["SSL_CERT_FILE"] = make_tls(other)["certificateFile"]
            for key, path in [("LEAF", cert["certificateFile"]), ("OTHER", env["SSL_CERT_FILE"])]:
                der = folder / (key + ".der")
                der.write_bytes(x509.load_pem_x509_certificate(Path(path).read_bytes()).public_bytes(Encoding.DER))
                env[key] = str(der)
        subprocess.run(["cargo", "test", "--locked", "--target", "x86_64-unknown-linux-gnu",
                        "-p", "ytflow-app-util", "--features", "ytflow/plugins",
                        "--test", "native_anytls", "--", "--nocapture"], env=env, check=True, timeout=110)


def mixed():
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        origins = folder / "origins"
        origins.mkdir()
        trusted = make_tls(origins)
        certs, ports, servers = [], [], []
        for i in range(2):
            node = folder / str(i)
            node.mkdir()
            cert = make_tls(node)
            certs.append(cert)
            (node / "leaf.der").write_bytes(x509.load_pem_x509_certificate(
                Path(cert["certificateFile"]).read_bytes()).public_bytes(Encoding.DER))
            with endpoint() as tmp:
                address = tmp.getsockname()
            ports.append(address[1])
            server = subprocess.Popen([sys.argv[1], "-l", "%s:%d" % address,
                                       "-p", "test-pass"], cwd=node)
            stack.callback(stop, server)
            servers.append(server)
            for _ in range(80):
                if server.poll() is not None:
                    raise RuntimeError("test server exited")
                try:
                    socket.create_connection(address, timeout=1).close()
                    break
                except ConnectionRefusedError:
                    time.sleep(.05)
            else:
                raise TimeoutError("test server startup")

        def origin(listener, cert):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert["certificateFile"], cert["keyFile"])
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                try:
                    with conn, ctx.wrap_socket(conn, server_side=True) as stream:
                        stream.settimeout(5)
                        req = stream.makefile("rb")
                        if req.readline() == b"GET /check HTTP/1.1\r\n":
                            while req.readline() not in (b"", b"\r\n"):
                                pass
                            stream.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass

        # Deliberately reuse the first node leaf on the untrusted destination.
        # A leak of proxy pins into target verification would make this succeed.
        for cert in [trusted, certs[0]]:
            listener = stack.enter_context(endpoint())
            ports.append(listener.getsockname()[1])
            threading.Thread(target=origin, args=(listener, cert), daemon=True).start()
        for _ in range(2):
            echo = stack.enter_context(endpoint())
            ports.append(echo.getsockname()[1])
            threading.Thread(target=serve, args=(echo, False), daemon=True).start()
        for _ in range(3):
            dns = stack.enter_context(endpoint(udp=True))
            ports.append(dns.getsockname()[1])
            threading.Thread(target=serve, args=(dns, True), daemon=True).start()
        # Dedicated one-shot fixtures for the compatibility round: the later
        # strict/pinned regression and restart each keep their original sockets.
        for udp in (False, False, True, True):
            target = stack.enter_context(endpoint(udp=udp))
            ports.append(target.getsockname()[1])
            threading.Thread(target=serve, args=(target, udp), daemon=True).start()
        env = dict(os.environ, SSL_CERT_FILE=trusted["certificateFile"],
                   BATCH_ROOT=str(folder), BATCH_PORTS=",".join(map(str, ports)))
        test = ["cargo", "test", "--locked", "--target", "x86_64-unknown-linux-gnu",
                "-p", "ytflow-app-util", "--features", "ytflow/plugins",
                "--test", "native_anytls", "--", "--nocapture"]
        subprocess.run(test, env=env, check=True, timeout=110)
        # Start a fresh core with the same database and reviewed leaves but
        # take the preferred server offline before testing fallback again.
        stop(servers[0])
        subprocess.run(test, env=dict(env, BATCH_RESTART="1"), check=True, timeout=60)


if __name__ == "__main__":
    run(False)
    run(True)
    mixed()
