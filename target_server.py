import http.server, socketserver, time, threading, sys
request_count = 0
start_time = time.time()
import threading
lock = threading.Lock()

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        global request_count
        with lock:
            request_count += 1
            count = request_count
        uptime = time.time() - start_time
        rps = round(count / uptime if uptime > 0 else 0, 2)
        html = f"<html><body><h1>Server Running</h1><p>Requests: {count}</p><p>Per second: {rps}</p></body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", len(html))
        self.end_headers()
        self.wfile.write(html)
    def log_message(self, format, *args):
        print("[SERVER] Request received")
port = 8080
socketserver.TCPServer.allow_reuse_address = True
print("[SERVER RUNNING] Port 8080")
print("Leave this running!")
with socketserver.TCPServer(("", port), Handler) as httpd:
    httpd.serve_forever()
