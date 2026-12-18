import http.client
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from wsgiref.util import setup_testing_defaults

import pytest

from guard import Guard, protect, refused

OWN = {"192.168.1.10", "localhost", "::1"}
HERE = "192.168.1.10:8080"
CASES = [
    # method, headers, refused?
    ("GET", {"Host": HERE}, False),
    ("POST", {"Host": HERE}, False),                                                    # curl
    ("POST", {"Host": HERE, "Origin": f"http://{HERE}"}, False),                        # the tool's own page
    ("POST", {"Host": "[::1]:8080", "Origin": "http://[::1]:8080"}, False),
    ("POST", {"Host": "LOCALHOST:8080", "Origin": "http://localhost:8080"}, False),
    ("POST", {"Host": HERE, "Origin": "https://evil.example"}, True),
    ("POST", {"Host": HERE, "Origin": "null"}, True),                                   # sandboxed frame
    ("POST", {"Host": HERE, "Origin": f"http://{HERE}.evil.example"}, True),
    ("POST", {"Host": HERE, "Origin": "http://192.168.1.10:9999"}, True),               # another tool, other port
    ("DELETE", {"Host": HERE, "Sec-Fetch-Site": "cross-site"}, True),
    ("POST", {"Host": HERE, "Sec-Fetch-Site": "same-origin"}, False),
    ("GET", {"Host": "evil.example"}, True),                                            # DNS rebinding
    ("POST", {"Host": "evil.example", "Origin": "http://evil.example"}, True),
    ("GET", {"Host": HERE, "Upgrade": "websocket", "Origin": "https://evil.example"}, True),
    ("GET", {"Host": HERE, "Upgrade": "websocket", "Origin": f"http://{HERE}"}, False),
    ("GET", {"Host": "[bad"}, True),
]


@pytest.mark.parametrize("method,headers,expected", CASES)
def test_rules(method, headers, expected):
    assert refused(method, headers, OWN) is expected


def test_http_server():
    hits = []

    class Handler(Guard, BaseHTTPRequestHandler):
        own = {"127.0.0.1"}

        def do_POST(self):
            hits.append(self.path)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(**headers):
        c = http.client.HTTPConnection(*server.server_address)
        c.request("POST", "/off", headers=headers)
        r = c.getresponse()
        return r.status, r.getheader("X-Frame-Options")
    assert post() == (204, "SAMEORIGIN")
    assert post(Origin="https://evil.example") == (403, "SAMEORIGIN")
    assert hits == ["/off"]
    server.shutdown()


def test_wsgi():
    def call(**extra):
        environ, got = {"REQUEST_METHOD": "POST", "HTTP_HOST": "localhost:5000", **extra}, []
        setup_testing_defaults(environ)
        app = protect(lambda e, s: (s("200 OK", []), [b"done"])[1], OWN)
        body = b"".join(app(environ, lambda status, headers, *_: got.append((status, dict(headers)))))
        return got[0][0], body == b"done", got[0][1].get("X-Frame-Options")
    assert call() == ("200 OK", True, "SAMEORIGIN")
    assert call(HTTP_ORIGIN="https://evil.example")[:2] == ("403 Forbidden", False)
