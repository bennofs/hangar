"""Loopback HTTPS fixture for the CLI's OAuth device flow."""
import json
import os
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

root = Path(os.environ["PASIV_ROOT"])
code = "opaque+/=& value"
refresh = "refresh+/=& value"


class Issuer(BaseHTTPRequestHandler):
    def reply(self, body, status=200):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        assert self.path == "/.well-known/openid-configuration"
        self.reply(dict(issuer=issuer, device_authorization_endpoint=issuer + "/device",
                        token_endpoint=issuer + "/token"))

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        assert form["client_id"] == [os.environ["PASIV_CLIENT_ID"]]
        if self.path == "/device":
            assert form["audience"] == [os.environ["PASIV_AUDIENCE"]]
            assert form["scope"] == ["openid offline_access"]
            self.reply(dict(device_code=code, user_code="TEST-CODE",
                            verification_uri=issuer + "/verify", interval=1, expires_in=30))
            return
        assert self.path == "/token"
        if form["grant_type"] == ["refresh_token"]:
            count = root / "refresh-count"
            n = int(count.read_text()) if count.exists() else 0
            count.write_text(str(n + 1))
            if form["refresh_token"] != [refresh if n == 0 else "rotated"] or n >= 2:
                self.reply(dict(error="invalid_grant"), 400)
                return
            result = dict(token_type="Bearer", access_token=(root / "renewed").read_text(),
                          expires_in=2)
            if n == 0:
                result["refresh_token"] = "rotated"
            self.reply(result)
            return
        assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:device_code"]
        assert form["device_code"] == [code]
        if (root / "deny").exists():
            self.reply(dict(error="access_denied"), 400)
        elif not (root / "pending").exists():
            (root / "pending").touch()
            self.reply(dict(error="authorization_pending"), 400)
        else:
            result = dict(token_type="Bearer", access_token=(root / "access").read_text())
            if not (root / "no-refresh").exists():
                result.update(refresh_token=refresh, expires_in=1)
            self.reply(result)


server = HTTPServer(("127.0.0.1", 0), Issuer)
issuer = f"https://127.0.0.1:{server.server_port}"
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.environ["CURL_CA_BUNDLE"], root / "tls.key")
server.socket = ctx.wrap_socket(server.socket, server_side=True)
(root / "issuer").write_text(issuer)
server.serve_forever()
