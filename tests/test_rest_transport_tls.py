"""Loopback-only HTTPS smoke with ephemeral fixture certificates."""
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nettwin.collect.rest_transport import RestTransport
from nettwin.collect.transport import ReadStatus


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        data = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args):
        pass


@unittest.skipUnless(shutil.which("openssl"), "requires openssl for temporary fixture certificates")
class TestRestTransportTLS(unittest.TestCase):
    def test_trust_and_ip_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def openssl(*args):
                subprocess.run(
                    ["openssl", *args], cwd=root, check=True, timeout=15,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )

            openssl(
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=fixture-ca", "-keyout", "ca.key", "-out", "ca.pem",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash",
            )
            for label, ip in (("matching", "127.0.0.1"), ("mismatch", "127.0.0.2")):
                openssl(
                    "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={label}",
                    "-keyout", f"{label}.key", "-out", f"{label}.csr",
                )
                (root / f"{label}.ext").write_text(
                    "basicConstraints=critical,CA:FALSE\n"
                    "keyUsage=critical,digitalSignature,keyEncipherment\n"
                    "subjectKeyIdentifier=hash\n"
                    "authorityKeyIdentifier=keyid:always\n"
                    f"subjectAltName=IP:{ip}\nextendedKeyUsage=serverAuth\n",
                    encoding="ascii",
                )
                openssl(
                    "x509", "-req", "-in", f"{label}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-CAcreateserial", "-days", "1", "-extfile", f"{label}.ext",
                    "-out", f"{label}.pem",
                )

            for label, trusted, expected in (
                ("matching", True, ReadStatus.OK),
                ("matching", False, ReadStatus.TLS_FAILED),
                ("mismatch", True, ReadStatus.TLS_FAILED),
            ):
                with self.subTest(label=label, trusted=trusted):
                    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
                    try:
                        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        context.load_cert_chain(root / f"{label}.pem", root / f"{label}.key")
                        server.socket = context.wrap_socket(server.socket, server_side=True)
                        worker = threading.Thread(target=server.serve_forever, daemon=True)
                        worker.start()
                        try:
                            result = RestTransport(
                                host="127.0.0.1",
                                allowed_cidrs=("127.0.0.1/32",),
                                port=server.server_port,
                                resources={"identity": "/api/v1/status"},
                                ca_file=root / "ca.pem" if trusted else None,
                            ).read("identity")
                            assert result.status == expected
                            assert result.body == (b'{"ok":true}' if trusted and label == "matching" else None)
                        finally:
                            server.shutdown()
                            worker.join(timeout=5)
                    finally:
                        server.server_close()
