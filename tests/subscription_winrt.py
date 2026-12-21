"""Windows desktop only. Probe the UWP HTTP APIs with a synthetic loopback feed."""
import base64
import http.server
from pathlib import Path
import re
import subprocess
import threading


# Exercise the same User-Agent strings and WinRT request sequence as LibraryPage.
# This checks the platform APIs. It does not run the XAML application.
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "YtFlowApp/LibraryPage.cpp").read_text(encoding="utf-8-sig")
PRIMARY, COMPAT = re.findall(r'UserAgent\(\)\.ParseAdd\(L"([^"]+)"', SOURCE)
BODY = base64.b64encode(
    b"anytls://pw@server.example:443?insecure=1&fp=chrome&type=tcp&sni=server.example#A\n"
    b"ss://YWVzLTEyOC1nY206YWJjZA@ss.example:8388#SS\n"
)


class Feed(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ua = self.headers.get("User-Agent", "")
        primary, compat = PRIMARY in ua, COMPAT in ua
        self.server.events.append((self.path, primary, compat))
        status = 200
        if self.path == "/forbidden":
            status = 403
        elif self.path == "/retry" and not compat:
            status = 406
        body = BODY if status == 200 else b"error"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


PROBE = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$client = [Windows.Web.Http.HttpClient,Windows.Web.Http,ContentType=WindowsRuntime]::new()
$code = [Windows.Web.Http.HttpStatusCode,Windows.Web.Http,ContentType=WindowsRuntime]::NotAcceptable
$response = [Windows.Web.Http.HttpResponseMessage,Windows.Web.Http,ContentType=WindowsRuntime]
$progress = [Windows.Web.Http.HttpProgress,Windows.Web.Http,ContentType=WindowsRuntime]
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperationWithProgress`2'
})[0]
$send = $asTask.MakeGenericMethod($response,$progress)
$read = $asTask.MakeGenericMethod([string],[uint64])
$client.DefaultRequestHeaders.UserAgent.Clear()
$client.DefaultRequestHeaders.UserAgent.ParseAdd($env:ILVAITE_PRIMARY)
foreach ($path in 'regular','retry','retry','forbidden','regular') {
    $uri = [uri]("http://127.0.0.1:$env:ILVAITE_PORT/" + $path)
    $r = $send.Invoke($null,@($client.GetAsync($uri))).GetAwaiter().GetResult()
    if ($r.StatusCode -eq $code) {
        $get = [Windows.Web.Http.HttpMethod,Windows.Web.Http,ContentType=WindowsRuntime]::Get
        $req = [Windows.Web.Http.HttpRequestMessage,Windows.Web.Http,ContentType=WindowsRuntime]::new($get,$uri)
        $req.Headers.UserAgent.ParseAdd($env:ILVAITE_COMPAT)
        $r = $send.Invoke($null,@($client.SendRequestAsync($req))).GetAwaiter().GetResult()
    }
    if ($r.IsSuccessStatusCode) {
        $read.Invoke($null,@($r.Content.ReadAsStringAsync())).GetAwaiter().GetResult()
    } else {
        [int]$r.StatusCode
    }
}
"""


def main():
    import os
    with http.server.HTTPServer(("127.0.0.1", 0), Feed) as server:
        server.events = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", PROBE],
                env=dict(os.environ, ILVAITE_PORT=str(server.server_port),
                         ILVAITE_PRIMARY=PRIMARY, ILVAITE_COMPAT=COMPAT),
                stdout=subprocess.PIPE, check=True, timeout=30,
            )
        finally:
            server.shutdown()
        assert result.stdout.split() == [BODY, BODY, BODY, b"403", BODY]
        regular = [("/regular", True, False)]
        retry = [("/retry", True, False), ("/retry", False, True)]
        assert server.events == regular + retry * 2 + [("/forbidden", True, False)] + regular
        print("PASS WinRT HTTP: default, 406 retry on import and refresh, 403, isolated headers")


if __name__ == "__main__":
    main()
