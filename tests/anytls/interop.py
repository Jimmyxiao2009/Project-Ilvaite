"""Local only. Usage: python interop.py anytls-server.exe ilvaite-interop.exe"""
import os, queue, select, socket, ssl, subprocess, sys, threading, time
from contextlib import ExitStack

def endpoint(v6=False, udp=False):
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,
                      socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.bind(("::1" if v6 else "127.0.0.1", 0))
    if not udp:
        s.listen()
    s.settimeout(32)
    return s

def serve(s, udp):
    if udp:
        data, peer = s.recvfrom(4096)
        assert data[12:] == b"\x03www\x07example\x03org\x00\x00\x01\x00\x01"
        s.sendto(data[:2]+bytes.fromhex("818000010001")+data[8:]+
                 bytes.fromhex("c00c000100010000001e0004c000020a"), peer)
    else:
        conn, _ = s.accept()
        with conn:
            while data := conn.recv(8192):
                conn.sendall(data)

def stop(p):
    if p.poll() is None:
        p.terminate()
    p.wait(timeout=5)

def run(wrong=False):
    with ExitStack() as stack:
        with endpoint() as tmp:
            address = tmp.getsockname()
        server = subprocess.Popen([sys.argv[1], "-l", "%s:%s" % address, "-p",
                                   "wrong" if wrong else "ilvaite-local-test"])
        stack.callback(stop, server)
        for _ in range(60):
            try:
                sock = socket.create_connection(address, timeout=3)
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise RuntimeError("server not ready")
        stack.enter_context(sock)
        # The reference server generates an ephemeral self-signed certificate.
        # Verify default rejection separately, then confine the exception to this loopback test.
        try:
            ssl.create_default_context().wrap_socket(sock, server_hostname="localhost")
        except ssl.SSLCertVerificationError:
            print("PASS untrusted certificate rejected by Python TLS")
        else:
            raise AssertionError("unexpected trusted certificate")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        stream = stack.enter_context(ctx.wrap_socket(socket.create_connection(address, timeout=4),
                                                     server_hostname="localhost"))
        print(stream.version(), "loopback")
        ports = []
        for i in range(4):
            s = stack.enter_context(endpoint(i % 2, i >= 2))
            ports.append(str(s.getsockname()[1]))
            if not wrong:
                threading.Thread(target=serve, args=(s, i >= 2), daemon=True).start()
        client = subprocess.Popen([sys.argv[2], *ports],stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE,bufsize=0)
        stack.callback(stop, client)
        out = queue.Queue()
        def consume():
            while payload := os.read(client.stdout.fileno(), 16384):
                out.put(payload)
        threading.Thread(target=consume, daemon=True).start()
        end = time.monotonic()+31
        while client.poll() is None and time.monotonic() < end:
            while not out.empty():
                stream.sendall(out.get())
            if stream.pending() or select.select([stream],[],[],.005)[0]:
                try:
                    stream.settimeout(.05)
                    data = stream.recv(16384)
                except TimeoutError:
                    continue
                finally:
                    stream.settimeout(4)
                if not data:
                    client.stdin.close()
                    break
                client.stdin.write(data)
        status = client.wait(timeout=16)
        assert status == int(wrong), status
        if wrong:
            print("PASS incorrect password rejected")
        else:
            print("PASS four sequential streams on one TLS connection")

if __name__ == "__main__":
    run()
    run(True)
