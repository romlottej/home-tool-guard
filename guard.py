"""Guard for small web tools without a login on a home network.

Every website open in your browser can send commands to http://192.168.x.x too. This refuses them.

    from guard import Guard, protect

    class Handler(Guard, BaseHTTPRequestHandler):       # Python's own http.server
        own = {"192.168.1.10", "localhost", "127.0.0.1"}

    app = protect(app, {"192.168.1.10", "localhost"})   # Flask and everything else that speaks WSGI

Rules:
- The address in the request must be one of your own. This stops a foreign name that points at your server.
- A command (anything but GET and HEAD) from a browser must come from the tool's own page. So must a WebSocket.
- Programs without a browser (curl, scripts) send no Origin and keep working.
- Other pages cannot show the tool inside a frame.
"""
from urllib.parse import urlsplit

MESSAGE = b'{"error": "refused: this request did not come from the tool\'s own page"}'
HEADERS = [("Content-Type", "application/json"), ("Content-Length", str(len(MESSAGE))), ("Connection", "close")]


def refused(method, headers, own):
    """headers: anything with .get(name). own: the names and addresses of this tool, without the port."""
    host = (headers.get("Host") or "").strip().lower()
    try:
        name = urlsplit("//" + host).hostname
        origin = headers.get("Origin")
        sender = None if origin is None else urlsplit(origin.strip().lower())
    except ValueError:
        return True
    if host and name not in {o.lower().strip("[]") for o in own}:
        return True
    if method in ("GET", "HEAD") and (headers.get("Upgrade") or "").lower() != "websocket":
        return False
    if sender is not None:
        return sender.scheme not in ("http", "https") or sender.netloc != host
    return (headers.get("Sec-Fetch-Site") or "none").lower() not in ("same-origin", "none")


class Guard:
    """Put it before BaseHTTPRequestHandler in the list of parents."""
    own = {"localhost", "127.0.0.1", "::1"}

    def parse_request(self):
        if not super().parse_request():
            return False
        if not refused(self.command, self.headers, self.own):
            return True
        self.close_connection = True        # the rest of a refused request is never read
        self.send_response(403)
        for name, value in HEADERS:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(MESSAGE)
        return False

    def end_headers(self):
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        super().end_headers()


def protect(app, own):
    """The same for a WSGI app."""
    def guarded(environ, start_response):
        headers = {"Host": environ.get("HTTP_HOST"), "Origin": environ.get("HTTP_ORIGIN"),
                   "Upgrade": environ.get("HTTP_UPGRADE"), "Sec-Fetch-Site": environ.get("HTTP_SEC_FETCH_SITE")}
        if refused(environ["REQUEST_METHOD"], headers, own):
            start_response("403 Forbidden", [h for h in HEADERS if h[0] != "Connection"])
            return [MESSAGE]

        def start(status, response_headers, *rest):
            return start_response(status, [*response_headers, ("X-Frame-Options", "SAMEORIGIN")], *rest)
        return app(environ, start)
    return guarded
