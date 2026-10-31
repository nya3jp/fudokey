#!/usr/bin/env python3
"""A local relying party for testing FudoKey on an emulator or device, without any real site.

Serves index.html on http://localhost:PORT (a secure context, so WebAuthn works) and appends every
result that the page POSTs to /log to results.jsonl. Forward the port to the device with
`adb reverse tcp:PORT tcp:PORT`, then open http://localhost:PORT in Chrome. See docs/MANUAL_TEST.md.
"""
import http.server
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
LOG = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "results.jsonl"


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(HERE), **kwargs)

    def do_POST(self):
        if self.path != "/log":
            self.send_error(404)
            return
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        entry = json.loads(body)
        with LOG.open("a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        self.send_response(204)
        self.end_headers()


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
