"""Test fixtures for baysoz-authzgate by Baysöz Labs (baysozlabs@proton.me)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest


class _Handler(BaseHTTPRequestHandler):
    routes: dict[tuple[str, str], dict[str, Any]] = {}

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {"_raw": raw.decode("utf-8", errors="replace")}

    def _serve(self) -> None:
        key = (self.command, self.path.split("?", 1)[0])
        spec = self.routes.get(key)
        if spec is None:
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"not found"}')
            return

        auth = self.headers.get("Authorization", "")
        required = spec.get("required_auth")
        if required and auth != required:
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"unauthorized"}')
            return

        # optional role gate
        required_role = spec.get("required_role")
        if required_role:
            role = self.headers.get("X-Role", "")
            if role != required_role:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"forbidden"}')
                return

        # owner gate for object-level checks
        owner_map = spec.get("owner_map")  # {resource_id: owner_token}
        if owner_map is not None:
            # extract last path segment as id
            rid = self.path.rstrip("/").split("/")[-1]
            expected = owner_map.get(rid)
            if expected is None:
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"missing"}')
                return
            if auth != expected and auth != spec.get("admin_auth"):
                # vulnerable mode can bypass this
                if not spec.get("vulnerable_bola", False):
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"forbidden-owner"}')
                    return

        # BOPLA simulation
        if spec.get("check_mass_assignment"):
            body = self._read_json()
            if "role" in body and not spec.get("vulnerable_bopla", False):
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"role is not assignable"}')
                return
            if "role" in body and spec.get("vulnerable_bopla", False):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "role": body["role"]}).encode())
                return

        status = int(spec.get("status", 200))
        body = spec.get("body", {"ok": True})
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in spec.get("headers", {}).items():
            self.send_header(k, v)
        self.end_headers()
        if isinstance(body, (dict, list)):
            self.wfile.write(json.dumps(body).encode())
        else:
            self.wfile.write(str(body).encode())

    def do_GET(self) -> None:  # noqa: N802
        self._serve()

    def do_POST(self) -> None:  # noqa: N802
        self._serve()

    def do_PUT(self) -> None:  # noqa: N802
        self._serve()

    def do_PATCH(self) -> None:  # noqa: N802
        self._serve()

    def do_DELETE(self) -> None:  # noqa: N802
        self._serve()


@pytest.fixture()
def api_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    try:
        yield base_url, _Handler.routes
    finally:
        server.shutdown()
        thread.join(timeout=2)
        _Handler.routes = {}
