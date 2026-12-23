"""Compile the exact WinRT provider download loop from the phone app on Windows.
Loopback only. Plain HTTP is injected below the Rust URL policy for transport
tests. The untrusted HTTPS endpoint must fail. No changes to system trust.
"""
import http.server
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading
from contextlib import ExitStack

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "anytls"))
from vless_interop import make_tls

SOURCE = r"""
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Web.Http.h>
#include <winrt/Windows.Web.Http.Filters.h>
#include <winrt/Windows.Web.Http.Headers.h>
#include <winrt/Windows.Storage.Streams.h>
#include <string>
#include <vector>
#include <iostream>
using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Web::Http;
using namespace Windows::Web::Http::Filters;
using namespace Windows::Storage::Streams;

IAsyncAction run(std::vector<std::string> plan) {
    std::string resStr="parent";
    // DOWNLOAD
    if (bodies.size()!=2 || bodies[0]!=std::string(83009,'x') || bodies[1]!="payload: []")
        throw hresult_error(E_UNEXPECTED);
}
int main(int argc,char **argv) {
    init_apartment(apartment_type::multi_threaded);
    std::string root=argv[1];
    try {
        run({root+"/large",root+"/verify"}).get();
    } catch(hresult_error const& e) {
        std::wcerr<<e.message().c_str()<<std::endl;
        return 1;
    }
    for (auto url : {root+"/redirect",root+"/too-big",std::string(argv[2])}) {
        try {run({url,root+"/verify"}).get();return 2;}
        catch(hresult_error const& e) {
            if (e.code()==E_UNEXPECTED) return 3;
        }
    }
    std::cout<<"PASS WinRT download, no cookies, redirect refusal, byte limit, untrusted HTTPS rejection\n";
}
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.paths.append(self.path)
        if self.headers.get("Cookie") or self.headers.get("Authorization"):
            self.send_error(403)
            return
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/large")
            self.end_headers()
            return
        body = {"/large": b"x"*83009, "/verify": b"payload: []",
                "/too-big": b"x"*(4*1024*1024)}[self.path]
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "test=1; Path=/")
        self.end_headers()
        self.wfile.write(body)


def serve(stack, tls=None):
    server = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler))
    server.paths = []
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls["certificateFile"], tls["keyFile"])
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return server


with ExitStack() as stack:
    tmp = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
    page = (ROOT / "YtFlowApp/LibraryPage.cpp").read_text(encoding="utf-8-sig")
    start = page.index("HttpBaseProtocolFilter filter;")
    end = page.index("co_await resume_background();", start)
    (tmp/"probe.cpp").write_text(SOURCE.replace("// DOWNLOAD", page[start:end]), encoding="utf8")
    subprocess.run(["cl", "/nologo", "/EHsc", "/utf-8", "/std:c++20", "probe.cpp", "windowsapp.lib"],
                   cwd=tmp, check=True)
    http_server = serve(stack)
    https_server = serve(stack, make_tls(tmp))
    subprocess.run([str(tmp/"probe.exe"), f"http://127.0.0.1:{http_server.server_port}",
                    f"https://localhost:{https_server.server_port}/large"], timeout=45, check=True)
    assert http_server.paths == ["/large", "/verify", "/redirect", "/too-big"]
    assert not https_server.paths
