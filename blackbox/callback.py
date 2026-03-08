"""Callback server for detecting blind/out-of-band vulnerabilities.

Runs a lightweight HTTP server that logs all incoming connections.
When a scan payload triggers a blind vuln (SSRF, XXE, blind XSS),
the target server makes a request to this callback, confirming the vulnerability.
"""

import json
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from datetime import datetime, timezone
from dataclasses import dataclass, field


@dataclass
class CallbackHit:
    timestamp: str
    source_ip: str
    method: str
    path: str
    headers: dict
    body: str
    token: str  # extracted from path to correlate with payload


@dataclass
class CallbackServer:
    host: str = "0.0.0.0"
    port: int = 9999
    hits: list = field(default_factory=list)
    _server: HTTPServer | None = None
    _thread: threading.Thread | None = None
    external_url: str = ""

    def start(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self._handle()

            def do_POST(self):
                self._handle()

            def do_PUT(self):
                self._handle()

            def do_OPTIONS(self):
                self._handle()

            def _handle(self):
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length).decode("utf-8", errors="replace") if content_length else ""

                # Extract token from path: /callback/{token}/anything
                parts = self.path.strip("/").split("/")
                token = parts[0] if parts else "unknown"

                hit = CallbackHit(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    source_ip=self.client_address[0],
                    method=self.command,
                    path=self.path,
                    headers=dict(self.headers),
                    body=body,
                    token=token,
                )
                server.hits.append(hit)

                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format, *args):
                pass  # Suppress default logging

        self._server = HTTPServer((self.host, self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        if self._server:
            self._server.shutdown()

    def get_hits(self, token: str = "") -> list[dict]:
        hits = self.hits if not token else [h for h in self.hits if h.token == token]
        return [
            {
                "timestamp": h.timestamp,
                "source_ip": h.source_ip,
                "method": h.method,
                "path": h.path,
                "token": h.token,
                "headers": h.headers,
                "body": h.body[:500] if h.body else "",
            }
            for h in hits
        ]

    def get_payload_url(self, token: str) -> str:
        base = self.external_url or f"http://localhost:{self.port}"
        return f"{base}/{token}"

    def clear(self):
        self.hits.clear()


# Global singleton
_callback_server: CallbackServer | None = None


def get_callback_server() -> CallbackServer | None:
    return _callback_server


def start_callback_server(port: int = 9999, external_url: str = "") -> CallbackServer:
    global _callback_server
    if _callback_server:
        return _callback_server
    _callback_server = CallbackServer(port=port, external_url=external_url)
    _callback_server.start()
    return _callback_server


def stop_callback_server():
    global _callback_server
    if _callback_server:
        _callback_server.stop()
        _callback_server = None
