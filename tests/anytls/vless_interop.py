"""Local-only Xray reference test. See docs/Build.md. No system trust changes."""
import datetime
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from interop import endpoint, serve, stop


def make_tls(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=2))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.DNSName("probe.test")]), False)
            .sign(key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    certfile, keyfile = folder/"cert.pem", folder/"key.pem"
    certfile.write_bytes(cert.public_bytes(pem))
    keyfile.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return {"certificateFile": str(certfile), "keyFile": str(keyfile)}


def run(tls, ss=False, ws=False, extra_ws=None):
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        with endpoint() as tmp:
            address = tmp.getsockname()
        stream = {"network": "tcp", "security": "none"}
        if tls:
            cert = make_tls(folder)
            stream.update(security="tls", tlsSettings={"certificates": [cert]})
        if ws:
            stream.update(network="ws", wsSettings={"path":"/r2","host":"localhost"})
            stream["tlsSettings"]["alpn"] = ["http/1.1"]
        inbound = {"listen": address[0], "port": address[1], "protocol": "vless",
                   "settings": {"clients": [{"id": "11111111-1111-1111-1111-111111111111"}],
                                "decryption": "none"}, "streamSettings": stream}
        if ss:
            inbound = {"listen": address[0], "port": address[1], "protocol": "shadowsocks",
                       "settings": {"method": "aes-128-gcm", "password": "test-pass", "network": "tcp,udp"}}
        if extra_ws:
            client = ({"password":"test-pass"} if extra_ws == "trojan" else
                      {"id":"11111111-1111-1111-1111-111111111111", "alterId":0})
            inbound.update(protocol=extra_ws, settings={"clients":[client]})
        targets = {(udp, v6): stack.enter_context(endpoint(v6, udp))
                   for udp in ((False,) if extra_ws else (False, True)) for v6 in (False, True)}
        rules = [{"action": "allow", "ip": [s.getsockname()[0]], "port": s.getsockname()[1],
                  "network": "udp" if udp else "tcp"} for (udp, _), s in targets.items()]
        if ws and not extra_ws:
            extra = stack.enter_context(endpoint(False, True))
            extra.settimeout(180)
            rules.append({"action":"allow","ip":["127.0.0.1"],"port":extra.getsockname()[1],"network":"udp"})
            def reply_udp():
                for _ in range(4):
                    serve(extra, True)
            threading.Thread(target=reply_udp,daemon=True).start()
        rules.append({"action":"block", "ip":["0.0.0.0/0","::/0"]})
        cfg = folder/"config.json"
        config = {"inbounds": [inbound], "outbounds": [{"protocol":"freedom","settings":{"finalRules":rules}}]}
        if ws and not extra_ws:
            check = stack.enter_context(endpoint())
            check.settimeout(180)
            port = check.getsockname()[1]
            config["routing"] = {"rules": [{"type": "field", "domain": ["full:probe.test"],
                                              "port": port, "outboundTag": "loopback"}]}
            config["outbounds"].append({"tag": "loopback", "protocol": "freedom", "settings": {
                "redirect": f"127.0.0.1:{port}",
                "finalRules": [{"action":"allow", "ip":["127.0.0.1"],"port":port,"network":"tcp"},
                               {"action":"block","ip":["0.0.0.0/0","::/0"]}]}})
            def reply():
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert["certificateFile"],cert["keyFile"])
                for _ in range(2):
                    with check.accept()[0] as raw, ctx.wrap_socket(raw, server_side=True) as stream:
                        stream.settimeout(5)
                        request = stream.makefile("rb")
                        assert request.readline() == b"GET /check HTTP/1.1\r\n"
                        assert request.readline() == f"Host: probe.test:{port}\r\n".encode()
                        stream.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            threading.Thread(target=reply, daemon=True).start()
        cfg.write_text(json.dumps(config))
        server = subprocess.Popen([sys.argv[1],"run","-c",str(cfg)])
        stack.callback(stop,server)
        for _ in range(80):
            if server.poll() is not None:
                raise RuntimeError("Xray startup failed")
            try:
                socket.create_connection(address,timeout=2).close()
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        if tls:
            context = ssl.create_default_context(cafile=cert["certificateFile"])
            try:
                with socket.create_connection(address,timeout=5) as raw:
                    context.wrap_socket(raw,server_hostname="wrong.example")
            except ssl.SSLCertVerificationError:
                print("PASS TLS hostname mismatch rejected (Python)")
            else:
                raise AssertionError("mismatched hostname accepted")
        if sys.argv[2] == "--native" or ss or ws:
            def serve_route(dest, udp, times):
                for _ in range(times):
                    serve(dest, udp)
            for (udp, v6), dest in targets.items():
                dest.settimeout(180)
                count = (3 if v6 else 5) if ss else 1
                threading.Thread(target=serve_route,args=(dest,udp,count),daemon=True).start()
            env = dict(os.environ, XRAY_PORT=str(address[1]), XRAY_TLS=str(int(tls)),
                       XRAY_TARGETS=",".join(str(s.getsockname()[1]) for s in targets.values()))
            if tls:
                env["SSL_CERT_FILE"] = cert["certificateFile"]
            if extra_ws:
                env["WS_EXTRA"] = extra_ws
            elif ws:
                env["PROBE_PORT"] = str(port)
                env["XUDP_ECHO"] = str(extra.getsockname()[1])
            if ss or ws:
                env["WS_TEST" if ws else "SS_TEST"] = "1"
                env.update(ANY_DB=str(folder/"nodes.db"),
                           ANY_PORT=env["XRAY_PORT"], ANY_TARGETS=env["XRAY_TARGETS"])
            subprocess.run(["cargo", "test", "--locked", "--target", "x86_64-unknown-linux-gnu",
                            "-p", "ytflow-app-util" if ss or ws else "ytflow",
                            "--features", "ytflow/plugins" if ss or ws else "plugins",
                            "--test", "native_anytls" if ss or ws else "native_vless",
                            "--", "--nocapture"], env=env, check=True,timeout=240)
            return
        for udp in (False,True):
            for v6 in (False,True):
                dest = targets[udp,v6]
                thread = threading.Thread(target=serve,args=(dest,udp),daemon=True)
                thread.start()
                client = subprocess.Popen([sys.argv[2],str(dest.getsockname()[1]),"udp" if udp else "tcp",
                                           "6" if v6 else "4"],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
                stack.callback(stop,client)
                sock = stack.enter_context(socket.create_connection(address,timeout=6))
                if tls:
                    sock = stack.enter_context(context.wrap_socket(sock,server_hostname="localhost"))
                sent = client.stdout.read((38 if v6 else 26) + (35 if udp else 70000))
                assert len(sent) == (38 if v6 else 26) + (35 if udp else 70000)
                sock.sendall(sent)
                size = 2 + (2+49 if udp else 70000)
                reply = bytearray()
                while len(reply)<size:
                    data = sock.recv(size-len(reply))
                    if not data:
                        raise EOFError("Xray closed connection")
                    reply.extend(data)
                client.stdin.write(reply)
                client.stdin.close()
                assert client.wait(timeout=6)==0
                sock.close()
                thread.join(timeout=2)
                print("PASS", "TLS" if tls else "plain", "UDP DNS" if udp else "TCP 70000 bytes",
                      "IPv6" if v6 else "IPv4")


if __name__ == "__main__":
    if sys.argv[2] == "--native-ss":
        run(False, ss=True)
        run(True, ws=True)
        for proto in ("trojan", "vmess"):
            run(True, ws=True, extra_ws=proto)
    else:
        run(False)
        run(True)
