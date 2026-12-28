"""Minimaler HTTP-204-Responder als offline-fähiges Probe-Ziel.

Ersetzt für die Docker-Probe das externe ``https://www.google.com/generate_204``:
Die E2E-Prüfung bleibt damit reproduzierbar und ohne Internetzugang lauffähig
(z. B. in CI). Nur Testpfad – nicht Teil des Agentenpakets.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_args) -> None:
        pass


HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
