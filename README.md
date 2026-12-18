# home-tool-guard

You have a small web tool at home, on something like `http://192.168.1.10:8080`, without a login, because only your own network can reach it. But any website you open runs in a browser **inside** that network, and it can send commands to your tool without you noticing.

This is one file that refuses them. No packages needed.

## Use it

Copy `guard.py` next to your tool.

Python's own `http.server`:

    from guard import Guard

    class Handler(Guard, BaseHTTPRequestHandler):
        own = {"192.168.1.10", "localhost", "127.0.0.1"}

Flask, or anything else that speaks WSGI:

    from guard import protect

    app.wsgi_app = protect(app.wsgi_app, {"192.168.1.10", "localhost", "127.0.0.1"})

List every name and address you use to open the tool, without the port.

## What it does

| Request | Result |
|---|---|
| The tool's own page sends a command | works |
| curl or a script sends a command | works |
| Another website sends a command | refused |
| Another website opens a WebSocket | refused |
| A foreign name points at your server (DNS rebinding) | refused |
| Another website shows your tool in a frame, to steal clicks | the browser blocks it |

## What it does not do

- It is not a login. Anybody on your network can still use the tool.
- GET requests from other sites get through, so a GET must never change anything.
- It trusts the `Host` header. Behind a reverse proxy, make sure the original one is passed on.
- Do not put a tool on the open internet with only this in front of it.

Tests: `pip install pytest`, then `pytest`.

Idea and testing: Bence Gregus. The code was written with Claude Code. MIT licence.
