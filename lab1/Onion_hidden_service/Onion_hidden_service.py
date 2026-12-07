from http.server import BaseHTTPRequestHandler, HTTPServer

last_token = b""


class CHandler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(200, b"Onion service running")
        elif self.path == "/claim":
            self.reply(200, last_token)
        else:
            self.reply(404, b"Not found")

    def do_POST(self):
        global last_token

        if self.path != "/claim":
            self.reply(404, b"Not found")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0:
                raise ValueError
        except ValueError:
            self.reply(400, b"Invalid Content-Length")
            return

        last_token = self.rfile.read(length)
        self.reply(200, b"OK")


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8090), CHandler)
    print("Server avviato sulla porta 8090. Ctrl+C per arrestarlo.")
    server.serve_forever()
