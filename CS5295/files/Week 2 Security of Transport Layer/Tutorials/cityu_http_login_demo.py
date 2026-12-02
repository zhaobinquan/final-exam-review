#!/usr/bin/env python3
"""CityU plaintext HTTP login demo for Wireshark.

Run:
    python3 cityu_http_login_demo.py

The server listens only on 127.0.0.1:8000. It is intentionally plain HTTP so
students can observe an application/x-www-form-urlencoded POST in Wireshark.
Use synthetic credentials only.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Timer
import sys
import webbrowser


HOST = "127.0.0.1"
PORT = 8000
URL = f"http://{HOST}:{PORT}/"

LOGIN_PAGE = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CityU HTTP Login Demo</title>
</head>
<body>
  <h1>CityU HTTP Login Demo</h1>
  <p>This page intentionally uses plain HTTP. Use test credentials only.</p>
  <form method="POST" action="/login">
    <p>
      <label>Username:
        <input name="username" type="text" autocomplete="off" required>
      </label>
    </p>
    <p>
      <label>Password:
        <input name="password" type="password" autocomplete="new-password" required>
      </label>
    </p>
    <button type="submit">Log in</button>
  </form>
  <p>Suggested test values: <code>student@cityu.test</code> and
     <code>topsecretpassword</code>.</p>
</body>
</html>
"""

RESULT_PAGE = b"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Login Result</title>
</head>
<body>
  <h1>Login failed (demo only)</h1>
  <p>The form was submitted. Return to Wireshark and stop the capture.</p>
  <p><a href="/">Return to the login page</a></p>
</body>
</html>
"""


class LoginDemoHandler(BaseHTTPRequestHandler):
    def send_page(self, content: bytes, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        if self.path == "/":
            self.send_page(LOGIN_PAGE)
        elif self.path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        if self.path != "/login":
            self.send_error(404)
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return

        # Consume the submitted form but never print or store its contents.
        self.rfile.read(content_length)
        self.send_page(RESULT_PAGE)

    def log_message(self, _format: str, *_args: object) -> None:
        # Suppress request logs so credentials cannot appear in the terminal.
        return


def open_browser() -> None:
    try:
        webbrowser.open(URL)
    except Exception:
        # The URL is printed below, so environments without a GUI still work.
        pass


def main() -> int:
    try:
        server = ThreadingHTTPServer((HOST, PORT), LoginDemoHandler)
    except OSError as exc:
        print(f"Could not start the demo server on {HOST}:{PORT}: {exc}", file=sys.stderr)
        print("Close any program already using port 8000, then run this file again.", file=sys.stderr)
        return 1

    print("CityU plaintext HTTP login demo")
    print(f"Open: {URL}")
    print("Use test credentials only.")
    print("Press Control-C to stop the server.")

    Timer(0.8, open_browser).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
