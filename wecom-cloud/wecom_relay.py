#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""企业微信 API 出站中转（纯标准库，云服务器上不用装依赖）。

只干一件事：/qyapi/xxx  ->  https://qyapi.weixin.qq.com/xxx
面板把「API 代理地址」指向 http://<本机IP>:8080/qyapi，
调用企业微信的出口 IP 就固定成这台云服务器，家宽换 IP 也不影响。

回调不经过这里（走家里的 Lucky），所以不需要隧道、不需要动 80 端口。

环境变量：
  RELAY_PORT     监听端口，默认 8080
  QYAPI_TARGET   上游，默认 https://qyapi.weixin.qq.com

自检：
  curl http://127.0.0.1:8080/health
  curl -X POST http://127.0.0.1:8080/qyapi/cgi-bin/gettoken \
       -H 'Content-Type: application/json' -d '{"corpid":"x","corpsecret":"y"}'
"""
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("RELAY_PORT", "8080"))
QYAPI = os.environ.get("QYAPI_TARGET", "https://qyapi.weixin.qq.com").rstrip("/")

HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length"}


def forward(url, method, headers, body, timeout=60):
    req = urllib.request.Request(url, data=body if body else None, method=method)
    for k, v in headers.items():
        if k.lower() not in HOP_HEADERS:
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(), resp.status, dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.read(), e.code, dict(e.headers)
    except Exception as e:
        return f"relay forward error: {e}".encode(), 502, {"Content-Type": "text/plain"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stdout.write("[relay] %s\n" % (fmt % args))
        sys.stdout.flush()

    def _relay(self):
        body = b""
        n = self.headers.get("Content-Length")
        if n:
            body = self.rfile.read(int(n))
        path = self.path
        if path.startswith("/qyapi/"):
            url = QYAPI + path[len("/qyapi"):]
            out, status, headers = forward(url, self.command, dict(self.headers), body)
        elif path in ("/", "/health"):
            out, status, headers = b"ok", 200, {"Content-Type": "text/plain"}
        else:
            out, status, headers = b"not found", 404, {"Content-Type": "text/plain"}
        self.send_response(status)
        for k, v in headers.items():
            if k.lower() not in HOP_HEADERS and k.lower() not in ("server", "date"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        try:
            self.wfile.write(out)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = _relay
    do_POST = _relay
    do_PUT = _relay
    do_DELETE = _relay


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[relay] qyapi proxy listening :{PORT}  ->  {QYAPI}")
    sys.stdout.flush()
    srv.serve_forever()
