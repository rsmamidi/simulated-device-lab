#!/usr/bin/env python3
"""cvebanner.py - banner-only CVE marker for one device port (used by start-real-lan.sh --cve).

  python3 cvebanner.py http PORT "Server header"   static page, custom Server: header
  python3 cvebanner.py ssh  PORT "SSH-2.0-..."     sends the SSH greeting, then closes
  python3 cvebanner.py upnp PORT "SERVER" FILE.xml  serves FILE.xml at /<its name> with that Server:
                                                  header (SSDP for it is sent by announce.py)

Only a version string is exposed, so scanners can match it. There is no real service and
nothing exploitable behind it.
"""
import http.server
import os
import socket
import socketserver
import sys
import threading


def http_banner(port, server):
    class H(http.server.BaseHTTPRequestHandler):
        server_version = server
        sys_version = ""

        def do_GET(self):
            body = b"<html><head><title>Web Configuration</title></head><body></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_HEAD = do_GET

        def log_message(self, *a):
            pass

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("", port), H) as s:
        s.serve_forever()


def upnp_description(port, server, xml_file):
    """UPnP description XML at /<file name>; ##URLBASE## becomes the address it was fetched on."""
    path = "/" + os.path.basename(xml_file)
    xml = open(xml_file, encoding="utf-8").read()

    class H(http.server.BaseHTTPRequestHandler):
        server_version = server
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.path.split("?")[0] != path:
                self.send_error(404)
                return
            body = xml.replace("##URLBASE##", self.connection.getsockname()[0]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/xml; charset=\"utf-8\"")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)

        do_HEAD = do_GET

        def log_message(self, *a):
            pass

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("", port), H) as s:
        s.serve_forever()


def ssh_banner(port, banner):
    line = (banner.rstrip("\r\n") + "\r\n").encode("latin1")
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.listen(16)

    def handle(c):
        try:
            c.sendall(line)
            c.settimeout(5)
            c.recv(256)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "upnp":
        upnp_description(int(sys.argv[2]), sys.argv[3], sys.argv[4])
        sys.exit(0)
    if len(sys.argv) != 4 or sys.argv[1] not in ("http", "ssh"):
        raise SystemExit(__doc__)
    (http_banner if sys.argv[1] == "http" else ssh_banner)(int(sys.argv[2]), sys.argv[3])
