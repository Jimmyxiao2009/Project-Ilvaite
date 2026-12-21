"""Run the production proxy pipeline against anytls-go. Loopback fixtures only."""
import os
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


if __name__ == "__main__":
    run(False)
    run(True)
